use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::{Range, RangeInclusive};

use iced_x86::{FlowControl, Instruction};

use super::demutation::Payload;
use super::freed_code::FreedCode;
use super::layout::Layout;
use super::{IAT_SECTION, THUNK_SECTION};
use crate::pe::bytes::write_pointer;
use crate::pe::exports::ExportIndex;
use crate::pe::{IAT_DIRECTORY, PeKind, PeModel};
use crate::unpack::tables::{SectionKind, append, next_section_rva};
use crate::unpack::wrapped_imports::wrapped_import;
use crate::unpack::x86::branches::{
    Branch, CALL_REL32, JUMP_REL32, REL32_LEN, direct_branches, is_near_immediate, rel32_sites,
    rel32_target,
};
use crate::unpack::x86::opcodes::{
    CALL_MODRM, GROUP_FF, INDIRECT_LEN, INT3, JUMP_MODRM, MODRM_DISP32, MOV_EAX_MOFFS32, MOV_LOAD,
    NOP, POP_REG, PUSH_REG, PUSHF, REX_W,
};
use crate::unpack::x86::{self, Flow, SEEDS, StubExit, StubRunner, WrappedCall};
use crate::unpack::{NameHints, Origin, PackerImports, PackerReport};

const MAX_STUB_SITES: usize = 200_000;
const CRT_CONTRACT: &str = "api-ms-win-crt-";

const PUSH_OR_POP: RangeInclusive<u8> = PUSH_REG..=POP_REG + 7;
const REX: RangeInclusive<u8> = 0x40..=0x4F;
const LOAD_EAX_LEN: usize = 5;
const REX_LEN: usize = 1;
const EAX: u8 = 0;
const THUNK_LEN: usize = 8; // jmp [slot] and two int3

#[derive(Clone)]
pub(super) struct Import {
    site: usize,
    len: usize,
    flow: Flow,
    target: u64,
    wrapper: bool,
    thunk: bool,
}

pub(super) struct Rebuilt {
    pub(super) imports: PackerImports,
    pub(super) thunked: usize,
    pub(super) stranded: usize,
    pub(super) unpatched: usize,
}

#[derive(Clone)]
enum Reading {
    Import(Import),
    NopOrJunk { call: Import, nop: Import },
    Unresolved(Why),
    Stray,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Why {
    PackerCode,
    SmallSection,
    Budget,
    Unmodelled,
    NotAnExport,
    NoReading,
    Mixed,
    Conflict,
    Overlap,
    Stray,
}

impl Why {
    fn key(self) -> &'static str {
        match self {
            Self::PackerCode => "sites_left_packer_code",
            Self::SmallSection => "sites_left_small_section",
            Self::Budget => "sites_left_emulator_budget",
            Self::Unmodelled => "sites_left_unmodelled",
            Self::NotAnExport => "sites_left_not_an_export",
            Self::NoReading => "sites_left_no_stub_reading",
            Self::Mixed => "sites_left_mixed_failures",
            Self::Conflict => "sites_left_readings_conflict",
            Self::Overlap => "sites_left_overlap",
            Self::Stray => "sites_left_stray",
        }
    }
}

#[derive(Default)]
pub(super) struct Unresolved {
    counts: BTreeMap<Why, usize>,
    truncated: bool,
}

impl Unresolved {
    fn add(&mut self, why: Why, count: usize) {
        if count > 0 {
            *self.counts.entry(why).or_default() += count;
        }
    }

    pub(super) fn total(&self) -> usize {
        self.counts.values().sum()
    }

    pub(super) fn enters_packer_code(&self) -> bool {
        self.counts.contains_key(&Why::PackerCode)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.counts.is_empty() && !self.truncated
    }

    pub(super) fn describe(&self, report: &mut PackerReport) {
        for (why, count) in &self.counts {
            report.fact(why.key(), count);
        }
        if self.truncated {
            report.fact("site_scan_truncated", 1);
        }
    }
}

pub(super) struct Found {
    pub(super) resolved: Vec<Import>,
    pub(super) virtualized: Vec<u64>,
    pub(super) vm_entries: BTreeSet<usize>,
    linked: HashSet<String>,
    pub(super) unresolved: Unresolved,
    pub(super) sites: usize,
    pub(super) placed_by_branches: usize,
}

#[derive(Clone, Copy)]
pub(super) struct StubReading {
    pub(super) is_stub: bool,
    pub(super) api: Option<u64>,
}

pub(super) fn read_stub(
    bytes: &[u8],
    origin: &Origin<'_>,
    bits: u32,
    site: usize,
    bare: bool,
) -> StubReading {
    match read_site(bytes, origin, bits, site, bare) {
        Reading::Import(import) => StubReading {
            is_stub: true,
            api: Some(import.target),
        },
        Reading::NopOrJunk { call, .. } => StubReading {
            is_stub: true,
            api: Some(call.target),
        },
        Reading::Unresolved(Why::Conflict) => StubReading {
            is_stub: true,
            api: None,
        },
        _ => StubReading {
            is_stub: false,
            api: None,
        },
    }
}

pub(super) fn site_exit(bytes: &[u8], origin: &Origin<'_>, bits: u32, at: usize) -> StubExit {
    let exit = agreed_exit(
        candidate_starts(bytes, at, bits)
            .into_iter()
            .map(|start| exit_from(bytes, origin, bits, start, at)),
    );
    if exit != StubExit::Unknown {
        return exit;
    }

    let back = (origin.base + at + REL32_LEN) as u64;
    match wrapper_called(bytes, origin, bits, at) {
        Some(_) => StubExit::Returns(back),
        None => StubExit::Unknown,
    }
}

type WrapperKey = (usize, usize, u64);

thread_local! {
    static WRAPPERS: RefCell<HashMap<WrapperKey, Option<WrappedCall>>> = RefCell::new(HashMap::new());
}

pub(super) fn forget_wrappers() {
    WRAPPERS.with(|wrappers| wrappers.borrow_mut().clear());
}

fn wrapper_called(bytes: &[u8], origin: &Origin<'_>, bits: u32, at: usize) -> Option<WrappedCall> {
    (bytes.get(at) == Some(&CALL_REL32)).then_some(())?;
    let base = origin.base as u64;
    let wrapper = base + rel32_target(bytes, at)? as u64;
    let key = (bytes.as_ptr() as usize, bytes.len(), wrapper);
    if let Some(known) = WRAPPERS.with(|wrappers| wrappers.borrow().get(&key).cloned()) {
        return known;
    }

    let runner = StubRunner {
        image: bytes,
        base,
        bits,
        memory: origin.memory,
    };
    let found = runner.wrapped_call(wrapper, base + (at + REL32_LEN) as u64);
    WRAPPERS.with(|wrappers| wrappers.borrow_mut().insert(key, found.clone()));
    found
}

fn agreed_exit(exits: impl Iterator<Item = StubExit>) -> StubExit {
    let mut known = exits.filter(|exit| *exit != StubExit::Unknown);
    let Some(first) = known.next() else {
        return StubExit::Unknown;
    };

    match known.all(|other| other == first) {
        true => first,
        false => StubExit::Unknown,
    }
}

fn exit_from(bytes: &[u8], origin: &Origin<'_>, bits: u32, start: usize, at: usize) -> StubExit {
    let base = origin.base as u64;
    let (start, site) = (base + start as u64, base + at as u64);
    x86::stub_exit(bytes, base, bits, start, site, Some(origin.memory))
}

fn unresolved_reason(failure: x86::Failure) -> Option<Why> {
    match failure {
        x86::Failure::Coincidence => None,
        x86::Failure::Budget => Some(Why::Budget),
        x86::Failure::Unmodelled => Some(Why::Unmodelled),
        x86::Failure::Mismatch => Some(Why::NoReading),
    }
}

pub(super) fn recover_imports(
    bytes: &[u8],
    layout: &Layout,
    freed: &FreedCode,
    mutated: &[Range<usize>],
    payload: &Payload<'_>,
    origin: &Origin<'_>,
    mut linked: HashSet<String>,
) -> Found {
    let code = &freed.live;
    let bits = payload.bits;
    let base = origin.base as u64;
    let reader = SiteReader {
        bytes,
        origin,
        bits,
        mutated,
        known: RefCell::default(),
    };
    let stubs = layout.stubs.clone().unwrap_or(layout.block.clone());
    let into_stub = |target: usize| stubs.contains(&target) && !covers(mutated, target);

    let after_stub = |insn: &Instruction| {
        let site = usize::try_from(insn.ip().checked_sub(base)?).ok()?;
        let target = usize::try_from(insn.near_branch_target().checked_sub(base)?).ok()?;
        let branch = matches!(
            insn.flow_control(),
            FlowControl::UnconditionalBranch | FlowControl::Call
        );
        let stub_site = branch
            && is_near_immediate(insn)
            && into_stub(target)
            && reader.known.borrow().len() < MAX_STUB_SITES;

        match stub_site.then(|| reader.read(site))? {
            Reading::Import(import) => Some(base + (import.site + import.len) as u64),
            _ => None,
        }
    };
    let resume = |insn: &Instruction| payload.resume_after(insn).or_else(|| after_stub(insn));

    let mut branches = direct_branches(bytes, base, bits, code, &resume);
    branches.sort_by_key(|branch| branch.site);
    branches.dedup_by_key(|branch| branch.site);
    let mut sweep = StubSweep {
        targets: branches.iter().map(|branch| branch.target).collect(),
        ..StubSweep::default()
    };

    let mut decoded = Vec::new();
    let mut vm_entries = BTreeSet::new();
    for branch in branches {
        if covers(mutated, branch.target) {
            continue;
        }
        if !into_stub(branch.target) {
            vm_entries.extend(sweep.left_in_packer(layout, &branch));
            continue;
        }
        if !sweep.count_site() {
            break;
        }

        sweep.read.insert(branch.site);
        decoded.extend(sweep.take(reader.read(branch.site), None));
    }
    let decoded_sites = sweep.sites;
    let mut kept = drop_overlaps(decoded, &mut sweep.unresolved);

    let missed: Vec<usize> = rel32_sites(bytes, code, &[CALL_REL32, JUMP_REL32])
        .filter(|(at, target)| !sweep.read.contains(at) && into_stub(*target))
        .map(|(at, _)| at)
        .collect();
    let mut recovered = Vec::new();
    for at in missed {
        if !sweep.count_site() {
            break;
        }
        recovered.extend(sweep.take(reader.fresh(at, covers(mutated, at)), Some(&kept)));
    }
    kept.extend(drop_overlaps(recovered, &mut sweep.unresolved));

    let parked_calls = reader.parked_calls(freed, &sweep.read, &kept);
    kept.extend(drop_overlaps(parked_calls, &mut sweep.unresolved));

    // and from mutated code
    let in_program = |target: usize| layout.code.iter().any(|range| range.contains(&target));
    let from_mutated = direct_branches(bytes, base, bits, mutated, &resume)
        .into_iter()
        .filter(|branch| in_program(branch.target) && !covers(mutated, branch.target))
        .filter(|branch| !sweep.read.contains(&branch.site))
        .map(|branch| (branch.site, true));
    let from_mutated = reader.unclaimed(from_mutated, &kept);
    kept.extend(drop_overlaps(from_mutated, &mut sweep.unresolved));
    kept.sort_by_key(|site| site.site);

    let kept = keep_linked(kept, origin, &mut linked, &mut sweep.unresolved);

    Found {
        placed_by_branches: kept
            .iter()
            .filter(|site| sweep.placed.contains(&site.site))
            .count(),
        resolved: kept,
        virtualized: Vec::new(),
        vm_entries,
        linked,
        unresolved: sweep.unresolved,
        sites: decoded_sites,
    }
}

struct SiteReader<'a> {
    bytes: &'a [u8],
    origin: &'a Origin<'a>,
    bits: u32,
    mutated: &'a [Range<usize>],
    known: RefCell<HashMap<usize, Reading>>,
}

impl SiteReader<'_> {
    // cached: its size is the budget the branch walk checks
    fn read(&self, at: usize) -> Reading {
        if let Some(known) = self.known.borrow().get(&at) {
            return known.clone();
        }
        let fresh = self.fresh(at, covers(self.mutated, at));
        self.known.borrow_mut().insert(at, fresh.clone());
        fresh
    }

    fn fresh(&self, at: usize, bare: bool) -> Reading {
        read_site(self.bytes, self.origin, self.bits, at, bare)
    }

    // x64 vmp parks stubs in the bodies it freed, called from program code
    fn parked_calls(
        &self,
        freed: &FreedCode,
        read: &HashSet<usize>,
        kept: &[Import],
    ) -> Vec<Import> {
        let mut parking: Vec<Range<usize>> = freed
            .parking
            .iter()
            .filter(|body| {
                let entry = body.start - REL32_LEN;
                !matches!(
                    self.read(entry),
                    Reading::Import(_) | Reading::NopOrJunk { .. }
                )
            })
            .cloned()
            .collect();
        parking.sort_by_key(|body| body.start);

        let into_parked = |target: usize| covers(&parking, target) && !covers(self.mutated, target);
        let calls = rel32_sites(self.bytes, &freed.live, &[CALL_REL32, JUMP_REL32])
            .filter(|(at, target)| !read.contains(at) && into_parked(*target))
            .map(|(at, _)| (at, covers(self.mutated, at)));
        self.unclaimed(calls, kept)
    }

    fn unclaimed(
        &self,
        sites: impl Iterator<Item = (usize, bool)>,
        kept: &[Import],
    ) -> Vec<Import> {
        sites
            .filter_map(|(at, bare)| match self.fresh(at, bare) {
                Reading::Import(site) if !overlaps_any(&site, kept) => Some(site),
                _ => None,
            })
            .collect()
    }
}

// the calls into the stub section, read one by one under a shared budget
#[derive(Default)]
struct StubSweep {
    targets: HashSet<usize>,
    read: HashSet<usize>,
    placed: HashSet<usize>,
    unresolved: Unresolved,
    sites: usize,
}

impl StubSweep {
    // a branch past the stubs: into the vm, or into a section too small to hold stubs
    fn left_in_packer(&mut self, layout: &Layout, branch: &Branch) -> Option<usize> {
        let into_vm = layout.block.contains(&branch.target);
        let undersized = layout.undersized.as_ref().is_some_and(|section| {
            section.contains(&branch.target) && !section.contains(&branch.site)
        });
        self.unresolved.add(Why::PackerCode, usize::from(into_vm));
        self.unresolved
            .add(Why::SmallSection, usize::from(undersized));

        into_vm.then_some(branch.target)
    }

    fn count_site(&mut self) -> bool {
        if self.sites >= MAX_STUB_SITES {
            self.unresolved.truncated = true;
            return false;
        }
        self.sites += 1;
        true
    }

    // a later sweep skips what overlaps the kept sites, and what reads as nothing at all
    fn take(&mut self, reading: Reading, claimed: Option<&[Import]>) -> Option<Import> {
        let free = |site: &Import| claimed.is_none_or(|kept| !overlaps_any(site, kept));

        match reading {
            Reading::Import(site) => free(&site).then_some(site),
            Reading::NopOrJunk { call, nop } => {
                let Some(site) = choose_by_landing(&call, &nop, &self.targets) else {
                    self.unresolved.add(Why::Conflict, 1);
                    return None;
                };
                self.placed.insert(site.site);
                free(&site).then_some(site)
            }
            Reading::Unresolved(why) => {
                self.unresolved.add(why, 1);
                None
            }
            Reading::Stray => {
                self.unresolved
                    .add(Why::Stray, usize::from(claimed.is_none()));
                None
            }
        }
    }
}

pub(super) fn virtualized_calls<'a>(
    bytes: &[u8],
    bits: u32,
    layout: &Layout,
    origin: &Origin<'_>,
    found: &Found,
    entries: impl Iterator<Item = &'a usize>,
) -> Vec<u64> {
    let base = origin.base as u64;
    let runner = StubRunner {
        image: bytes,
        base,
        bits,
        memory: origin.memory,
    };
    let packer = base + layout.block.start as u64..base + layout.block.end as u64;
    let called: BTreeSet<u64> = entries
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|entry| runner.virtualized_calls(base + *entry as u64, &packer))
        .flatten()
        .collect();

    let stubbed: HashSet<u64> = found.resolved.iter().map(|site| site.target).collect();
    called
        .into_iter()
        .filter(|api| !stubbed.contains(api) && from_linked(origin, &found.linked, *api))
        .collect()
}

// a wrapper counts only when its api lives in a dll the program links or a plain stub calls
fn keep_linked(
    kept: Vec<Import>,
    origin: &Origin<'_>,
    linked: &mut HashSet<String>,
    unresolved: &mut Unresolved,
) -> Vec<Import> {
    linked.extend(
        kept.iter()
            .filter(|site| !site.wrapper)
            .filter_map(|site| module_of(origin, site.target)),
    );

    let before = kept.len();
    let kept: Vec<Import> = kept
        .into_iter()
        .filter(|site| !site.wrapper || from_linked(origin, linked, site.target))
        .collect();
    unresolved.add(Why::NotAnExport, before - kept.len());
    kept
}

fn from_linked(origin: &Origin<'_>, linked: &HashSet<String>, api: u64) -> bool {
    module_of(origin, api).is_some_and(|module| linked.contains(&module))
}

fn module_of(origin: &Origin<'_>, api: u64) -> Option<String> {
    origin
        .exports
        .resolve(usize::try_from(api).ok()?)
        .map(|resolved| resolved.symbol.module.to_ascii_lowercase())
}

fn overlaps_any(site: &Import, sites: &[Import]) -> bool {
    let range = site.site..site.site + site.len;
    sites
        .iter()
        .any(|other| other.site < range.end && range.start < other.site + other.len)
}

pub(super) fn rebuild(
    restored: &mut Vec<u8>,
    model: &PeModel,
    found: &Found,
    msvc: bool,
    origin: &Origin<'_>,
    landings: &HashSet<usize>,
    live_slots: Vec<u32>,
) -> Option<Rebuilt> {
    let targets: Vec<u64> = found
        .resolved
        .iter()
        .map(|site| site.target)
        .chain(found.virtualized.iter().copied())
        .collect();
    (!targets.is_empty()).then_some(())?;

    let base = origin.base;
    let kind = model.kind;
    let width = kind.pointer_width();
    let table = table_layout(&targets, msvc, origin.exports);

    let iat_size = table.slots.len().checked_mul(width)?;
    let mut slots = vec![0u8; iat_size];
    for (index, target) in table.slots.iter().enumerate() {
        if let Some(target) = target {
            write_pointer(&mut slots, index * width, kind, *target).ok()?;
        }
    }

    let keeps_landing = |site: &Import| {
        (site.site + REL32_LEN..site.site + site.len).any(|at| landings.contains(&at))
    };
    let starts_with_branch =
        |site: &Import| matches!(restored.get(site.site), Some(&(CALL_REL32 | JUMP_REL32)));
    let (patchable, landing_kept): (Vec<&Import>, Vec<&Import>) = found
        .resolved
        .iter()
        .partition(|site| !keeps_landing(site) || starts_with_branch(site));
    let (thunked, direct): (Vec<&Import>, Vec<&Import>) = patchable
        .into_iter()
        .partition(|site| site.thunk || keeps_landing(site));

    let image_len = restored.len();
    let iat_rva = append(restored, model, IAT_SECTION, SectionKind::Data, &slots)?;
    let patches: Vec<(Range<usize>, Vec<u8>)> = direct
        .iter()
        .filter_map(|site| {
            let slot_rva = iat_rva + table.slot_of.get(&site.target)? * width;
            let end = site.site.checked_add(site.len)?;
            let encoded = encode(
                site.flow,
                site.len,
                kind,
                slot_disp(kind, base, slot_rva, end)?,
            );
            (encoded.len() == site.len && end <= image_len).then_some((site.site..end, encoded))
        })
        .collect();
    let unpatched = landing_kept.len() + direct.len() - patches.len();
    for (range, encoded) in patches {
        restored[range].copy_from_slice(&encoded);
    }

    let rva = u32::try_from(iat_rva).ok()?;
    let size = u32::try_from(iat_size).ok()?;
    if model.directory_offset(IAT_DIRECTORY).is_some() {
        model.set_directory(restored, IAT_DIRECTORY, iat_rva, iat_size)?;
    }

    let slot_of = |target: u64| Some(iat_rva + table.slot_of.get(&target)? * width);
    let placed =
        !thunked.is_empty() && through_thunks(restored, model, base, &thunked, slot_of).is_some();
    Some(Rebuilt {
        imports: PackerImports::FilledIat {
            rva,
            size,
            names: NameHints::new(),
            live_slots,
        },
        thunked: if placed { thunked.len() } else { 0 },
        stranded: if placed { 0 } else { thunked.len() },
        unpatched,
    })
}

fn through_thunks(
    restored: &mut Vec<u8>,
    model: &PeModel,
    base: usize,
    sites: &[&Import],
    slot_of: impl Fn(u64) -> Option<usize>,
) -> Option<()> {
    let mut targets: Vec<u64> = sites.iter().map(|site| site.target).collect();
    targets.sort_unstable();
    targets.dedup();

    let thunks_rva = next_section_rva(restored, model)?;
    let thunk = |index: usize| thunks_rva + index * THUNK_LEN;
    let mut code = Vec::with_capacity(targets.len() * THUNK_LEN);
    for (index, target) in targets.iter().enumerate() {
        let disp = slot_disp(
            model.kind,
            base,
            slot_of(*target)?,
            thunk(index) + INDIRECT_LEN,
        )?;
        code.extend(encode(Flow::Jump, INDIRECT_LEN, model.kind, disp));
        code.resize(thunk(index + 1) - thunks_rva, INT3);
    }

    let patches = sites
        .iter()
        .map(|site| {
            let index = targets.binary_search(&site.target).ok()?;
            let opcode = match site.flow {
                Flow::Jump => JUMP_REL32,
                _ => CALL_REL32,
            };
            let next = site.site + REL32_LEN;
            let rel = i32::try_from(thunk(index) as i64 - next as i64).ok()?;
            Some((site.site, opcode, rel))
        })
        .collect::<Option<Vec<_>>>()?;

    let placed = append(restored, model, THUNK_SECTION, SectionKind::Code, &code)?;
    (placed == thunks_rva).then_some(())?;
    for (site, opcode, rel) in patches {
        restored[site] = opcode;
        restored[site + 1..site + REL32_LEN].copy_from_slice(&rel.to_le_bytes());
    }
    Some(())
}

fn slot_disp(kind: PeKind, base: usize, slot_rva: usize, end: usize) -> Option<i32> {
    match kind {
        PeKind::Pe32Plus => i32::try_from(slot_rva as i64 - end as i64).ok(),
        PeKind::Pe32 => Some(i32::from_ne_bytes(
            u32::try_from(base + slot_rva).ok()?.to_ne_bytes(),
        )),
    }
}

struct Table {
    slots: Vec<Option<u64>>,
    slot_of: HashMap<u64, usize>,
}

fn table_layout(targets: &[u64], msvc: bool, exports: &ExportIndex) -> Table {
    let contract = |target: u64| {
        let mut contracts = exports
            .modules_at(target as usize)
            .map(|(module, _)| module.to_ascii_lowercase())
            .filter(|module| module.starts_with(CRT_CONTRACT));
        let first = contracts.next()?;
        contracts.all(|other| other == first).then_some(first)
    };
    let module = |target: u64| {
        msvc.then(|| contract(target)).flatten().or_else(|| {
            exports
                .resolve(target as usize)
                .map(|resolved| resolved.symbol.module.to_ascii_lowercase())
        })
    };
    let mut targets: Vec<(Option<String>, u64)> = targets
        .iter()
        .map(|target| (module(*target), *target))
        .collect();
    targets.sort_unstable();
    targets.dedup();

    let mut table = Table {
        slots: Vec::new(),
        slot_of: HashMap::new(),
    };
    let mut previous: Option<Option<String>> = None;
    for (module, target) in targets {
        if previous
            .as_ref()
            .is_some_and(|previous| *previous != module)
        {
            table.slots.push(None);
        }

        table.slot_of.insert(target, table.slots.len());
        table.slots.push(Some(target));
        previous = Some(module);
    }
    table
}

fn covers(ranges: &[Range<usize>], at: usize) -> bool {
    let after = ranges.partition_point(|range| range.end <= at);
    ranges.get(after).is_some_and(|range| range.contains(&at))
}

fn read_site(bytes: &[u8], origin: &Origin<'_>, bits: u32, at: usize, bare: bool) -> Reading {
    let starts = match bare {
        true => vec![at],
        false => candidate_starts(bytes, at, bits),
    };
    let readings: Vec<_> = starts
        .into_iter()
        .map(|start| place(bytes, origin, bits, start, at, bare))
        .collect();
    let no_stub = readings.iter().all(Result::is_err);
    if let Some(site) = no_stub
        .then(|| wrapper_site(bytes, origin, bits, at, bare))
        .flatten()
    {
        return Reading::Import(site);
    }

    match choose(readings.iter().cloned()) {
        Reading::Unresolved(Why::Conflict) => {
            nop_or_junk(bytes, &readings).unwrap_or(Reading::Unresolved(Why::Conflict))
        }
        reading => reading,
    }
}

fn nop_or_junk(bytes: &[u8], readings: &[Result<Import, Option<Why>>]) -> Option<Reading> {
    let [call, nop] = readings
        .iter()
        .filter_map(|reading| reading.as_ref().ok())
        .collect::<Vec<_>>()
        .try_into()
        .ok()?;
    let same = call.target == nop.target && call.flow == Flow::Jump && nop.flow == Flow::Jump;
    let nop_in_front =
        nop.site.checked_add(1) == Some(call.site) && bytes.get(nop.site) == Some(&NOP);

    (same && nop_in_front).then(|| Reading::NopOrJunk {
        call: call.clone(),
        nop: nop.clone(),
    })
}

fn choose_by_landing(call: &Import, nop: &Import, targets: &HashSet<usize>) -> Option<Import> {
    let after = call.site + REL32_LEN;
    match (targets.contains(&after), targets.contains(&call.site)) {
        (false, _) => Some(call.clone()),
        (true, false) => Some(nop.clone()),
        (true, true) => None,
    }
}

fn choose(readings: impl Iterator<Item = Result<Import, Option<Why>>>) -> Reading {
    let mut chosen: Option<Import> = None;
    let mut conflict = false;
    let mut refusals = BTreeSet::new();

    for reading in readings {
        let site = match reading {
            Ok(site) => site,
            Err(why) => {
                refusals.extend(why);
                continue;
            }
        };

        let against = chosen.as_ref().map(|kept| {
            let same = kept.target == site.target && kept.flow == site.flow;
            (same, site.len.cmp(&kept.len))
        });
        match against {
            None | Some((true, Ordering::Less)) => chosen = Some(site),
            Some((true, Ordering::Greater)) => {}
            Some(_) => conflict = true,
        }
    }

    let mut reasons = refusals.into_iter();
    match (chosen, conflict) {
        (Some(site), false) => Reading::Import(site),
        (Some(_), true) => Reading::Unresolved(Why::Conflict),
        (None, _) => match (reasons.next(), reasons.next()) {
            (None, _) => Reading::Stray,
            (Some(only), None) => Reading::Unresolved(only),
            (Some(_), Some(_)) => Reading::Unresolved(Why::Mixed),
        },
    }
}

fn candidate_starts(bytes: &[u8], at: usize, bits: u32) -> Vec<usize> {
    let before = |back: usize| {
        at.checked_sub(back)
            .and_then(|position| bytes.get(position))
            .copied()
    };
    let neutral = |byte: u8| PUSH_OR_POP.contains(&byte) || byte == PUSHF || byte == NOP;

    let mut starts = vec![at];
    if before(1).is_some_and(neutral) {
        starts.push(at - 1);
        if bits == 64 && before(2).is_some_and(|byte| REX.contains(&byte)) {
            starts.push(at - 2);
        }
    }
    starts
}

fn place(
    bytes: &[u8],
    origin: &Origin<'_>,
    bits: u32,
    start: usize,
    at: usize,
    bare: bool,
) -> Result<Import, Option<Why>> {
    let base = origin.base as u64;
    let address = |offset: usize| base + offset as u64;
    let resolve = |seed| {
        x86::run_import_stub(
            bytes,
            base,
            bits,
            address(start),
            address(at),
            seed,
            Some(origin.memory),
        )
        .map_err(unresolved_reason)
    };
    let first = resolve(SEEDS[0])?;
    let others = SEEDS[1..]
        .iter()
        .map(|seed| resolve(*seed))
        .collect::<Result<Vec<_>, _>>()?;

    let target = usize::try_from(first.target).map_err(|_| None)?;
    if origin.exports.resolve(target).is_none() {
        return Err(Some(Why::NotAnExport));
    }
    let agree = others.iter().all(|other| {
        first.target == other.target && first.flow == other.flow && first.end == other.end
    });
    if !agree {
        return Err(Some(Why::NoReading));
    }

    let len = match (first.end, bare) {
        (Some(end), _) => end
            .checked_sub(address(start))
            .and_then(|len| usize::try_from(len).ok())
            .ok_or(Some(Why::NoReading))?,
        (None, true) => REL32_LEN,
        (None, false) => (at - start + REL32_LEN).max(INDIRECT_LEN),
    };
    let thunk = bare && len == REL32_LEN && matches!(first.flow, Flow::Call | Flow::Jump);
    if !(thunk || fits(first.flow, len, bits)) || start + len > bytes.len() {
        return Err(Some(Why::NoReading));
    }

    Ok(Import {
        site: start,
        len,
        flow: first.flow,
        target: first.target,
        wrapper: false,
        thunk,
    })
}

fn wrapper_site(
    bytes: &[u8],
    origin: &Origin<'_>,
    bits: u32,
    at: usize,
    bare: bool,
) -> Option<Import> {
    let padded = bytes.get(at + REL32_LEN) == Some(&NOP);
    (bare || padded).then_some(())?;
    let wrapped = wrapper_called(bytes, origin, bits, at)?;

    Some(Import {
        site: at,
        len: REL32_LEN + usize::from(!bare),
        flow: Flow::Call,
        target: wrapped_import(origin, bits, &wrapped)?,
        wrapper: true,
        thunk: bare,
    })
}

fn fits(flow: Flow, len: usize, bits: u32) -> bool {
    let wide = bits == 64;
    match flow {
        Flow::Call | Flow::Jump => len == INDIRECT_LEN || (wide && len == INDIRECT_LEN + REX_LEN),
        Flow::Load(_) if wide => len == INDIRECT_LEN + REX_LEN,
        Flow::Load(reg) => len == INDIRECT_LEN || (len == LOAD_EAX_LEN && reg.number() == EAX),
    }
}

fn drop_overlaps(mut sites: Vec<Import>, unresolved: &mut Unresolved) -> Vec<Import> {
    sites.sort_by_key(|site| site.site);

    let mut clash = vec![false; sites.len()];
    let mut reach: Option<(usize, usize)> = None;
    for (index, site) in sites.iter().enumerate() {
        if let Some((end, owner)) = reach
            && site.site < end
        {
            clash[index] = true;
            clash[owner] = true;
        }

        let end = site.site + site.len;
        if reach.is_none_or(|(furthest, _)| end > furthest) {
            reach = Some((end, index));
        }
    }

    let before = sites.len();
    let kept: Vec<Import> = sites
        .into_iter()
        .zip(clash)
        .filter_map(|(site, clashed)| (!clashed).then_some(site))
        .collect();
    unresolved.add(Why::Overlap, before - kept.len());
    kept
}

fn encode(flow: Flow, len: usize, kind: PeKind, disp: i32) -> Vec<u8> {
    let mut bytes = match flow {
        Flow::Call | Flow::Jump => {
            let modrm = match flow {
                Flow::Call => CALL_MODRM,
                _ => JUMP_MODRM,
            };
            match len == INDIRECT_LEN + REX_LEN {
                true => vec![REX_W, GROUP_FF, modrm],
                false => vec![GROUP_FF, modrm],
            }
        }
        Flow::Load(reg) if kind == PeKind::Pe32Plus => {
            let reg = reg.number();
            let extended = (reg >> 3) << 2; // rex.r
            vec![REX_W | extended, MOV_LOAD, ((reg & 7) << 3) | MODRM_DISP32]
        }
        Flow::Load(_) if len == LOAD_EAX_LEN => vec![MOV_EAX_MOFFS32],
        Flow::Load(reg) => vec![MOV_LOAD, (reg.number() << 3) | MODRM_DISP32],
    };
    bytes.extend_from_slice(&disp.to_le_bytes());
    bytes
}
