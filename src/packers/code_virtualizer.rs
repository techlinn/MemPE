use std::collections::HashMap;
use std::ops::Range;

use iced_x86::{FlowControl, Mnemonic};

use super::{Packer, entry_jumps};
use crate::pe::{EXCEPTION_DIRECTORY, PeImage, PeModel, SectionModel};
use crate::unpack::tables::{point_at_kept_exception_table, restore_kept_exception_table};
use crate::unpack::x86::branches::{REL32_LEN, decode_one, is_near_immediate, rel32_target};
use crate::unpack::x86::opcodes::{CALL_REL32, INT3, JUMP_REL32, MAX_INSTRUCTION, NOP, RET};
use crate::unpack::x86::saves_context;
use crate::unpack::{Origin, PackerId, PackerReport, Part, Unpacked, counted, file_base};

// code virtualizer packs nothing: each block the developer marked becomes a jump into its virtual machine followed
// by garbage, and the machine sits in a section of its own or in a stealth area compiled into the program
const NAME: PackerId = PackerId::CodeVirtualizer;
const MAX_FLAGS_SAVE: usize = 16; // instructions an entry runs before its pushf (4.0 pushes its return slot first)
const PROTECTED_MARKER: [u8; 32] = [
    0x92, 0x8E, 0x46, 0x40, 0xE7, 0x8A, 0x94, 0x37, 0x9C, 0xD8, 0x8C, 0xAF, 0x62, 0x75, 0x2A, 0xFE,
    0x6E, 0xD2, 0xBF, 0x0D, 0xF6, 0xE3, 0x22, 0x5B, 0xA9, 0xAB, 0xB8, 0x56, 0xF4, 0x24, 0xF9, 0x34,
]; // 4.0 leaves it, 16-byte aligned, in its runtime code so it can tell a file it already protected
const MARKER_ALIGN: usize = 16;
const MOV_BYTE: u8 = 0x88;
const MOV: u8 = 0x89;
const REGISTER_FORM: u8 = 0xC0; // modrm mod 11
const MIN_FILLER: usize = 3; // a marked block's end becomes a run of same-register movs
const FILLER_REACH: usize = 0x10000; // how far past its entry jump a block's filler may start
const MIN_STEALTH_CALLS: usize = 256; // the unused rest of a stealth area: one dummy call after another
const STEALTH_CALL_GAP: usize = 16; // argument load, the call, an x86 stack fix
const LISTED_BLOCKS: usize = 16;

const DESTROYED: &str = "each virtualized block's original instructions were overwritten; they run as the machine's bytecode";
const DECRYPTED_ON_USE: &str = "taken out of the program's data; the machine hands each one over only when the code using it runs";
const MARKED: &str =
    "the file carries the marker code virtualizer 4.0 leaves to recognise files it protected";

struct Entry {
    site: usize,
    machine: usize,
}

struct Machine {
    entries: Vec<Entry>,
    strings: usize, // calls that decrypt a string the protection took out of the program's data
    sections: Vec<Range<usize>>, // the sections holding the machine, when it has its own
    marked: bool,
}

fn find(image: &PeImage<'_>) -> Option<Machine> {
    let bytes = image.bytes();
    let model = image.model();
    let bits = model.kind.bits();
    let code: Vec<Range<usize>> = model
        .sections
        .iter()
        .filter(|section| section.is_executable())
        .map(SectionModel::range)
        .collect();
    let section_of = |at: usize| code.iter().find(|range| range.contains(&at));

    let jumps: Vec<(Entry, usize)> = code
        .iter()
        .flat_map(|range| {
            range.clone().filter(|at| {
                matches!(bytes.get(*at), Some(&JUMP_REL32) | Some(&CALL_REL32)) // a compressed machine is called
            })
        })
        .filter_map(|site| {
            let first = rel32_target(bytes, site)?;
            let machine = entry_jumps(bytes, first).last().copied().unwrap_or(first);
            (section_of(machine).is_some() && saves_flags_first(bytes, bits, first))
                .then_some((Entry { site, machine }, first))
        })
        .collect();

    let base = file_base(bytes, model)? as u64;
    let mut contexts: HashMap<usize, bool> = HashMap::new();
    for (_, first) in &jumps {
        contexts
            .entry(*first)
            .or_insert_with(|| saves_context(bytes, base, bits, base + *first as u64));
    }
    let marked = code.iter().any(|range| carries_marker(bytes, range));

    let stealth = stealth_leftover(bytes, &code);
    let elsewhere = |entry: &Entry| section_of(entry.site) != section_of(entry.machine);
    let mut entries: Vec<Entry> = jumps
        .into_iter()
        .filter(|(entry, first)| {
            let section_end = section_of(entry.site).map_or(0, |range| range.end);
            let block_end = filler_after(bytes, entry.site, section_end);
            let whole_function =
                opens_function(bytes, entry.site, &code) && (elsewhere(entry) || stealth);
            // any version's machine keeps the program's whole state; one sharing the code's section must
            // show a stealth area
            let machine_entry =
                (elsewhere(entry) || stealth) && contexts.get(first).copied().unwrap_or(false);
            block_end || whole_function || machine_entry
        })
        .map(|(entry, _)| entry)
        .collect();
    let blocks: Vec<usize> = entries.iter().map(|entry| entry.site).collect();
    entries.retain(|entry| {
        rel32_target(bytes, entry.site).is_none_or(|first| !blocks.contains(&first))
    }); // calls to a virtualized function

    // a compressed machine's block calls the decompressor, which returns into a jump to the block's entry: one
    // block, entered where that jump goes once the machine is unpacked in memory
    let bridged: HashMap<usize, usize> = entries
        .iter()
        .filter(|entry| bytes.get(entry.site) == Some(&JUMP_REL32))
        .map(|entry| (entry.site - REL32_LEN, entry.machine))
        .collect();
    for entry in &mut entries {
        if bytes.get(entry.site) == Some(&CALL_REL32)
            && let Some(machine) = bridged.get(&entry.site)
        {
            entry.machine = *machine;
        }
    }
    let calls: Vec<usize> = entries
        .iter()
        .filter(|entry| bytes.get(entry.site) == Some(&CALL_REL32))
        .map(|entry| entry.site)
        .collect();
    entries.retain(|entry| {
        bytes.get(entry.site) != Some(&JUMP_REL32)
            || entry
                .site
                .checked_sub(REL32_LEN)
                .is_none_or(|call| !calls.contains(&call))
    });

    let sections: Vec<Range<usize>> = code
        .iter()
        .filter(|range| {
            entries
                .iter()
                .any(|entry| elsewhere(entry) && range.contains(&entry.machine))
        })
        .cloned()
        .collect();
    entries.retain(|entry| !sections.iter().any(|range| range.contains(&entry.site))); // the machine's own jumps

    // a string encryption block's start marker becomes filler, then each push of a string a call into the machine
    let (strings, entries): (Vec<Entry>, Vec<Entry>) = entries.into_iter().partition(|entry| {
        entry
            .site
            .checked_sub(MIN_FILLER * 2)
            .is_some_and(|at| filler_at(bytes, at))
    });
    let machine = Machine {
        strings: strings.len(),
        entries,
        sections,
        marked,
    };
    (!machine.entries.is_empty() || machine.strings > 0).then_some(machine)
}

// an entry saves the flags before its own code changes them; only pushes and direct jumps may come first
fn saves_flags_first(bytes: &[u8], bits: u32, start: usize) -> bool {
    let mut at = start;
    for _ in 0..MAX_FLAGS_SAVE {
        let Some(window) = bytes.get(at..bytes.len().min(at + MAX_INSTRUCTION)) else {
            return false;
        };
        let Some(insn) = decode_one(bits, window, at as u64) else {
            return false;
        };

        match insn.mnemonic() {
            Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq => return true,
            _ if insn.rflags_modified() != 0 => return false,
            _ => {}
        }
        at = match insn.flow_control() {
            FlowControl::Next => insn.next_ip() as usize,
            FlowControl::UnconditionalBranch if is_near_immediate(&insn) => {
                insn.near_branch_target() as usize
            }
            _ => return false,
        };
    }

    false
}

fn carries_marker(bytes: &[u8], range: &Range<usize>) -> bool {
    let Some(code) = bytes.get(range.clone()) else {
        return false;
    };
    (0..code.len())
        .step_by(MARKER_ALIGN)
        .any(|at| code[at..].starts_with(&PROTECTED_MARKER))
}

fn same_register_mov(bytes: &[u8], at: usize) -> bool {
    matches!(bytes.get(at..at + 2), Some(&[op, modrm])
        if (op == MOV || op == MOV_BYTE) && modrm >= REGISTER_FORM && (modrm >> 3) & 7 == modrm & 7)
}

fn filler_at(bytes: &[u8], at: usize) -> bool {
    (0..MIN_FILLER).all(|index| same_register_mov(bytes, at + index * 2))
}

fn filler_after(bytes: &[u8], site: usize, end: usize) -> bool {
    let start = site + REL32_LEN;
    (start..end.min(start + FILLER_REACH)).any(|at| filler_at(bytes, at))
}

// a whole function handed to the machine: its first byte is the jump, right after the function before it ends
// or the padding that follows that
fn opens_function(bytes: &[u8], site: usize, code: &[Range<usize>]) -> bool {
    code.iter().any(|range| range.start == site)
        || site
            .checked_sub(1)
            .and_then(|before| bytes.get(before))
            .is_some_and(|before| [INT3, NOP, RET].contains(before))
}

fn stealth_leftover(bytes: &[u8], code: &[Range<usize>]) -> bool {
    let mut calls: HashMap<usize, Vec<usize>> = HashMap::new();
    for range in code {
        for at in range
            .clone()
            .filter(|at| bytes.get(*at) == Some(&CALL_REL32))
        {
            if let Some(target) = rel32_target(bytes, at) {
                calls.entry(target).or_default().push(at);
            }
        }
    }

    calls.values_mut().any(|sites| {
        sites.sort_unstable(); // section headers need not list sections in address order
        let mut run = 1;
        sites.windows(2).any(|pair| {
            run = if pair[1] - pair[0] <= STEALTH_CALL_GAP {
                run + 1
            } else {
                1
            };
            run >= MIN_STEALTH_CALLS
        })
    })
}

fn in_code(model: &PeModel, rva: usize) -> bool {
    model
        .sections
        .iter()
        .any(|section| section.is_executable() && section.range().contains(&rva))
}

fn describe(machine: &Machine, report: &mut PackerReport) {
    if !machine.entries.is_empty() {
        report.lost_with(Part::VirtualizedCode, DESTROYED);
    }
    if machine.strings > 0 {
        report.lost_with(Part::EncryptedStrings, DECRYPTED_ON_USE);
        let strings = counted(
            machine.strings,
            "string decrypted on use",
            "strings decrypted on use",
        );
        report.notes.push(strings);
    }
    if machine.marked {
        report.notes.push(MARKED.to_string());
    }

    let blocks = counted(
        machine.entries.len(),
        "virtualized block",
        "virtualized blocks",
    );
    let place = match machine.sections.is_empty() {
        true => "inside the program's own code (a stealth area)",
        false => "in a section of its own",
    };
    report
        .notes
        .push(format!("{blocks}; the virtual machine runs {place}"));

    for entry in machine.entries.iter().take(LISTED_BLOCKS) {
        report.notes.push(format!(
            "virtualized block at {:#x} enters the virtual machine at {:#x}",
            entry.site, entry.machine
        ));
    }
    if machine.entries.len() > LISTED_BLOCKS {
        report.notes.push(format!(
            "{} more virtualized blocks not listed",
            machine.entries.len() - LISTED_BLOCKS
        ));
    }
}

fn unpack(image: &PeImage<'_>, _origin: &Origin<'_>) -> Option<Unpacked> {
    let machine = find(image)?;
    let model = image.model();

    let mut report = PackerReport::new(NAME, None);
    let mut restored = image.bytes().to_vec();
    let copied_into_code = model
        .directory(&restored, EXCEPTION_DIRECTORY)
        .is_some_and(|table| in_code(model, table.rva().as_usize())); // a linker never puts it there
    if copied_into_code {
        let exceptions = restore_kept_exception_table(&mut restored, model);
        report.record(Part::Exceptions, exceptions);
    } else if let Some(exceptions) = point_at_kept_exception_table(&mut restored, model) {
        report.record(Part::Exceptions, exceptions); // 4.0 copies it into a data section of its own
    }
    describe(&machine, &mut report);

    let mut unpacked = Unpacked::restored(restored, report, None, None).ok()?;
    unpacked.findings.packer_ranges = machine.sections; // the program still enters them
    Some(unpacked)
}

pub(super) struct CodeVirtualizer;

impl Packer for CodeVirtualizer {
    fn unpack(&self, image: &PeImage<'_>, origin: &Origin<'_>) -> Option<Unpacked> {
        unpack(image, origin)
    }

    fn leaves_unpacked(&self, image: &PeImage<'_>) -> bool {
        find(image).is_some()
    }

    fn packs(&self) -> bool {
        false
    }
}
