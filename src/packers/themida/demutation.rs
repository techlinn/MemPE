use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{Instruction, Mnemonic};

use super::mutated_function::{Body, End};
use super::original_instruction::{Simplified, simplify};
use super::reassembly::{Piece, encode, lay_out, nops, retarget_all};
use super::{FUNCTION_ALIGNMENT, Functions, Packed, aligned_or_after_int3, jumps_into};
use crate::unpack::tables::{SectionKind, append, next_section_rva};
use crate::unpack::x86::branches::{
    Branch, REL32_LEN, is_near_immediate, retarget, set_rel32_target,
};
use crate::unpack::x86::opcodes::{INT3, RET};
use crate::unpack::x86::{Probe, same_behaviour};
use crate::unpack::{PackerReport, Part};

const MAX_REGIONS: usize = 4_096;
const MAX_REGION: usize = 0x1_0000;
const MAX_STRETCH: usize = 64;
const UNMUTATED_SECTION: &[u8; 8] = b".unmut\0\0";

pub(super) struct Rewrite {
    site: usize,
    entry: u64,
    limit: usize,
    exact: bool,
    code: Vec<Instruction>,
    padding: BTreeSet<u64>,
    chunks: usize,
    unproven: usize,
}

pub(super) struct UnmutatedRegions {
    rewrites: Vec<Rewrite>,
    trampolines: BTreeSet<usize>,
    unexamined: usize,
}

impl UnmutatedRegions {
    pub(super) fn leads_to_mutated_code(&self, site: usize) -> bool {
        self.trampolines.contains(&site)
    }

    pub(super) fn handbacks(&self) -> impl Iterator<Item = usize> + '_ {
        self.rewrites
            .iter()
            .filter(|rewrite| rewrite.exact)
            .map(|rewrite| rewrite.limit)
    }
}

pub(super) fn analyse(restored: &[u8], packed: &Packed<'_>) -> UnmutatedRegions {
    let runner = packed.runner();
    let functions = Functions::read(restored, packed.model());
    let mut regions = found(restored, packed, &functions);

    let moved: BTreeMap<u64, u64> = regions
        .rewrites
        .iter()
        .map(|rewrite| (rewrite.entry, runner.base + rewrite.site as u64))
        .collect();
    for insn in regions
        .rewrites
        .iter_mut()
        .flat_map(|rewrite| rewrite.code.iter_mut())
    {
        let start = is_near_immediate(insn)
            .then(|| moved.get(&insn.near_branch_target()))
            .flatten();
        if let Some(start) = start {
            retarget(insn, *start);
        }
    }

    let mut scratch = restored.to_vec();
    regions
        .rewrites
        .retain(|rewrite| verified(restored, &mut scratch, packed, rewrite));
    regions
}

pub(super) fn apply(
    restored: &mut Vec<u8>,
    packed: &Packed<'_>,
    unmutated: &UnmutatedRegions,
    report: &mut PackerReport,
) {
    let base = packed.origin.base as u64;
    let bits = packed.kind().bits();
    let mut placed = Vec::new();
    let mut moved = Vec::new();

    for rewrite in &unmutated.rewrites {
        let written = in_place(rewrite, bits, base).and_then(|bytes| {
            let end = rewrite.site.checked_add(bytes.len())?;
            restored.get_mut(rewrite.site..end)?.copy_from_slice(&bytes);
            Some(())
        });
        match written {
            Some(()) => placed.push(rewrite),
            None => moved.push(rewrite),
        }
    }
    placed.extend(place_elsewhere(restored, packed, &moved));

    if unmutated.unexamined > 0 {
        report.fact("mutated_unexamined", unmutated.unexamined);
    }

    let left = unmutated.trampolines.len().saturating_sub(placed.len());
    if left > 0 {
        report.fact("mutated_left", left);
    }
    if placed.is_empty() {
        if left > 0 {
            report.failed_with(Part::MutatedCode, "none_proven");
        }
        return;
    }

    let chunks: usize = placed.iter().map(|rewrite| rewrite.chunks).sum();
    let unproven: usize = placed.iter().map(|rewrite| rewrite.unproven).sum();
    report.inferred(Part::MutatedCode, "same_on_test_inputs");
    if left > 0 {
        report.partly_failed(Part::MutatedCode, "unproven_regions");
    }
    report.fact("mutated_rebuilt", placed.len());
    report.fact("chunks", chunks);
    report.fact("chunks_unproven", unproven);
}

fn found(restored: &[u8], packed: &Packed<'_>, functions: &Functions) -> UnmutatedRegions {
    let runner = packed.runner();
    let probe = Probe {
        image: runner.image,
        base: runner.base,
        bits: runner.bits,
    };
    let tail = packed.va(&packed.tail());
    let branches = packed.branches(restored);
    let entries = entries(restored, packed, &branches);
    let starts = referenced_starts(restored, &branches, &entries);

    let mut regions = UnmutatedRegions {
        rewrites: Vec::new(),
        trampolines: BTreeSet::new(),
        unexamined: entries.len().saturating_sub(MAX_REGIONS),
    };
    for site in entries.into_iter().take(MAX_REGIONS) {
        let at = runner.base + site as u64;
        let Some(entry) = runner.trampoline_target(at, &tail) else {
            continue;
        };
        regions.trampolines.insert(site);

        let body = super::mutated_function::recover_blocks(
            runner.image,
            runner.base,
            runner.bits,
            entry,
            &tail,
        );
        let rewrite = body.and_then(|body| {
            let extent = extent(packed, &body, site, &starts, functions);
            rewrite(&probe, &body, site, extent)
        });
        regions.rewrites.extend(rewrite);
    }

    regions
}

pub(super) fn entries(
    restored: &[u8],
    packed: &Packed<'_>,
    branches: &[Branch],
) -> BTreeSet<usize> {
    let tail = packed.tail();
    let swept = branches
        .iter()
        .filter(|branch| !branch.call && tail.contains(&branch.target))
        .map(|branch| branch.site);

    let starts_with_jump =
        |at: &usize| aligned_or_after_int3(restored, *at) && jumps_into(restored, *at, &tail);
    let starting = packed
        .code
        .iter()
        .cloned()
        .flatten()
        .filter(starts_with_jump);

    swept.chain(starting).collect()
}

fn rewrite(probe: &Probe<'_>, body: &Body, site: usize, extent: Extent) -> Option<Rewrite> {
    let loop_heads = body.loop_heads();
    let fall_throughs = body.fall_throughs();
    let mut pieces = BTreeMap::new();
    let mut unproven = 0;
    for (start, block) in &body.blocks {
        let simplified = simplify_block(probe, &block.code);
        let piece = match (simplified, &block.end) {
            (Some(clean), End::Next(next)) if clean.is_empty() => {
                match (loop_heads.contains(next), fall_throughs.contains(start)) {
                    (true, _) if !block.code.is_empty() => Piece::Padding,
                    (_, false) => Piece::Jump(*next),
                    (_, true) => Piece::Code(clean),
                }
            }
            (Some(clean), _) => Piece::Code(clean),
            (None, _) => {
                unproven += 1;
                Piece::Code(block.code.clone())
            }
        };
        pieces.insert(*start, piece);
    }

    let laid = lay_out(body, &pieces, probe.bits)?;
    Some(Rewrite {
        site,
        entry: body.entry,
        limit: extent.end,
        exact: extent.exact,
        code: laid.code,
        padding: laid.padding,
        chunks: body.blocks.len(),
        unproven,
    })
}

fn simplify_block(probe: &Probe<'_>, code: &[Instruction]) -> Option<Vec<Instruction>> {
    let is_call = |insn: &Instruction| insn.is_call_near() || insn.is_call_near_indirect();
    let mut clean = Vec::new();

    for piece in code.split_inclusive(is_call) {
        let (call, around) = match piece.split_last() {
            Some((last, rest)) if is_call(last) => (Some(*last), rest),
            _ => (None, piece),
        };

        for simplified in segmented(probe, around)? {
            clean.extend(simplified.code);
        }
        clean.extend(call);
    }

    Some(clean)
}

#[derive(Default)]
struct Reached {
    cost: (usize, usize),
    from: usize,
    stretch: Simplified,
}

fn segmented(probe: &Probe<'_>, code: &[Instruction]) -> Option<Vec<Simplified>> {
    if let Some(whole) = simplify(probe, code) {
        return Some(vec![whole]);
    }

    let mut best: Vec<Option<Reached>> = Vec::with_capacity(code.len() + 1);
    best.push(Some(Reached::default()));
    let settled = probe.settled(code);
    for end in 1..=code.len() {
        if end < code.len() && !settled[end - 1] {
            best.push(None);
            continue;
        }
        let mut found: Option<Reached> = None;
        for start in end.saturating_sub(MAX_STRETCH)..end {
            let Some(before) = best[start].as_ref().map(|reached| reached.cost) else {
                continue;
            };
            let Some(stretch) = simplify(probe, &code[start..end]) else {
                continue;
            };
            let cost = (
                before.0 + stretch.code.len(),
                before.1 + usize::from(stretch.flags_dead),
            );
            if found.as_ref().is_none_or(|known| cost < known.cost) {
                found = Some(Reached {
                    cost,
                    from: start,
                    stretch,
                });
            }
        }
        best.push(found);
    }

    let mut stretches = Vec::new();
    let mut end = code.len();
    while end > 0 {
        let reached = best.get_mut(end)?.take()?;
        stretches.push(reached.stretch);
        end = reached.from;
    }
    stretches.reverse();
    Some(stretches)
}

fn in_place(rewrite: &Rewrite, bits: u32, base: u64) -> Option<Vec<u8>> {
    let room = rewrite.limit.checked_sub(rewrite.site)?;
    let (mut bytes, continues) = trimmed(rewrite, bits, base)?;
    if bytes.len() > room {
        return None;
    }

    let rest = room - bytes.len();
    match (continues, rewrite.exact) {
        (true, _) => bytes.extend(nops(rest)),
        (false, true) => bytes.resize(room, INT3),
        (false, false) => {}
    }
    Some(bytes)
}

fn trimmed(rewrite: &Rewrite, bits: u32, base: u64) -> Option<(Vec<u8>, bool)> {
    let site = base + rewrite.site as u64;
    let end = base + rewrite.limit as u64;

    let mut code = rewrite.code.clone();
    let continues = rewrite.exact
        && code.last().is_some_and(|last| {
            last.mnemonic() == Mnemonic::Jmp
                && is_near_immediate(last)
                && last.near_branch_target() == end
        });
    if continues {
        let jump = code.pop()?;
        retarget_all(&mut code, jump.ip(), end);
    }

    let bytes = encode(&code, &rewrite.padding, bits, site)?;
    Some((bytes, continues))
}

fn place_elsewhere<'a>(
    restored: &mut Vec<u8>,
    packed: &Packed<'_>,
    rewrites: &[&'a Rewrite],
) -> Vec<&'a Rewrite> {
    let model = packed.model();
    let base = packed.origin.base as u64;
    let bits = packed.kind().bits();
    let Some(start) = next_section_rva(restored, model) else {
        return Vec::new();
    };

    let mut section = Vec::new();
    let mut jumps = Vec::new();
    for rewrite in rewrites {
        let at = start + section.len();
        let Some(bytes) = encode(&rewrite.code, &rewrite.padding, bits, base + at as u64) else {
            continue;
        };
        section.extend_from_slice(&bytes);
        jumps.push((*rewrite, at));
    }
    if section.is_empty()
        || append(
            restored,
            model,
            UNMUTATED_SECTION,
            SectionKind::Code,
            &section,
        ) != Some(start)
    {
        return Vec::new();
    }

    jumps
        .into_iter()
        .filter(|(rewrite, at)| set_rel32_target(restored, rewrite.site, *at).is_some())
        .map(|(rewrite, _)| rewrite)
        .collect()
}

fn verified(restored: &[u8], patched: &mut [u8], packed: &Packed<'_>, rewrite: &Rewrite) -> bool {
    let base = packed.origin.base as u64;
    let bits = packed.kind().bits();
    let tail = packed.tail();
    let mut touched = Vec::with_capacity(3);
    touched.push(rewrite.site..rewrite.limit);

    let written = match in_place(rewrite, bits, base) {
        Some(bytes) => patched
            .get_mut(rewrite.site..rewrite.site + bytes.len())
            .map(|area| area.copy_from_slice(&bytes)),
        None => {
            let at = tail.start;
            encode(&rewrite.code, &rewrite.padding, bits, base + at as u64).and_then(|bytes| {
                touched.push(at..at + bytes.len());
                touched.push(rewrite.site..rewrite.site + REL32_LEN);
                patched
                    .get_mut(at..at + bytes.len())?
                    .copy_from_slice(&bytes);
                set_rel32_target(patched, rewrite.site, at)
            })
        }
    };

    let private = packed.va(&tail);
    let same = written.is_some()
        && same_behaviour(
            restored,
            patched,
            base,
            bits,
            base + rewrite.site as u64,
            &private,
        );

    for range in touched {
        if let (Some(to), Some(from)) = (patched.get_mut(range.clone()), restored.get(range)) {
            to.copy_from_slice(from);
        }
    }
    same
}

#[derive(Clone, Copy)]
struct Extent {
    end: usize,
    exact: bool,
}

fn extent(
    packed: &Packed<'_>,
    body: &Body,
    site: usize,
    starts: &BTreeSet<usize>,
    functions: &Functions,
) -> Extent {
    let base = packed.origin.base;
    let continuation = body
        .blocks
        .values()
        .filter_map(|block| match &block.end {
            End::Exit(exit) if is_near_immediate(exit) => {
                usize::try_from(exit.near_branch_target())
                    .ok()?
                    .checked_sub(base)
            }
            _ => None,
        })
        .filter(|target| *target > site)
        .min();

    let bound = region(packed.image.bytes(), site, starts, functions);
    match continuation {
        Some(end) if end <= bound => Extent { end, exact: true },
        _ => Extent {
            end: bound,
            exact: false,
        },
    }
}

pub(super) fn region(
    image: &[u8],
    site: usize,
    starts: &BTreeSet<usize>,
    functions: &Functions,
) -> usize {
    let function = functions.containing(site).map(|function| function.end);
    let next = starts.range(site + 1..).next().copied();
    let padding = function
        .is_none()
        .then(|| padding_after(image, site))
        .flatten();
    [function, next, padding]
        .into_iter()
        .flatten()
        .fold(site + MAX_REGION, usize::min)
}

fn padding_after(image: &[u8], site: usize) -> Option<usize> {
    (site + REL32_LEN..site + MAX_REGION).find(|at| is_padding(image, *at))
}

fn is_padding(image: &[u8], at: usize) -> bool {
    let aligned = at.next_multiple_of(FUNCTION_ALIGNMENT);
    let Some(run) = image.get(at..aligned).filter(|run| !run.is_empty()) else {
        return false;
    };

    let after_return = at.checked_sub(1).and_then(|before| image.get(before)) == Some(&RET);
    run.iter().all(|byte| *byte == INT3) && (run.len() > 1 || after_return) // a lone 0xcc may be random fill
}

pub(super) fn referenced_starts(
    restored: &[u8],
    branches: &[Branch],
    entries: &BTreeSet<usize>,
) -> BTreeSet<usize> {
    let filled: BTreeMap<usize, usize> = entries
        .iter()
        .map(|site| {
            (
                *site,
                padding_after(restored, *site).unwrap_or(site + REL32_LEN),
            )
        })
        .collect();
    let in_fill = |at: usize| {
        filled
            .range(..=at)
            .next_back()
            .is_some_and(|(_, end)| at < *end)
    };

    let referenced = branches
        .iter()
        .filter(|branch| !in_fill(branch.site))
        .map(|branch| branch.target);

    referenced.chain(entries.iter().copied()).collect()
}
