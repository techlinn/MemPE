mod demutation;
mod freed_code;
mod imports;
mod layout;
mod wiped_tables;

use std::ops::{Range, RangeInclusive};

use iced_x86::{Instruction, OpKind};

use self::freed_code::FreedCode;
use self::layout::Layout;
use self::wiped_tables::WipedTables;
use crate::import_recovery::code_referenced_slots;
use crate::packers::Packer;
use crate::pe::bytes::{read_pointer, read_u32, write_u32};
use crate::pe::exports::{exported_functions, imported_dlls};
use crate::pe::{EXCEPTION_DIRECTORY, PeImage, PeKind, PeModel, RUNTIME_FUNCTION_SIZE};
use crate::unpack::tables::{
    drop_relocation_blocks, evacuate, keep_unwind_within, recover_directories, shed,
    table_references,
};
use crate::unpack::x86::branches::{
    CALL_REL32, JUMP_REL32, REL32_LEN, instructions, is_near_immediate, rel32_target, relative,
};
use crate::unpack::x86::compiler_entry::{compiler_entry, msvc_startup_slots};
use crate::unpack::{
    Origin, PackerFindings, PackerId, PackerImports, PackerReport, Part, Unpacked,
};

const NAME: PackerId = PackerId::VmProtect;
const MOVED_TABLES_SECTION: &[u8; 8] = b".vmptab\0";
const IAT_SECTION: &[u8; 8] = b".vmpiat\0";
const THUNK_SECTION: &[u8; 8] = b".vmpthk\0";
const OWN_SECTIONS: [&[u8; 8]; 3] = [MOVED_TABLES_SECTION, IAT_SECTION, THUNK_SECTION];

const TWO_BYTE_OPCODE: u8 = 0x0F;
const JCC_REL32: RangeInclusive<u8> = 0x80..=0x8F; // second byte of 0f 8x
const JCC_REL32_LEN: usize = 6;
const JCC_OPERAND: usize = 2;

const UNCONFIRMED: &str = "loader_unconfirmed";

fn original_code(image: &PeImage<'_>) -> Option<Vec<Range<usize>>> {
    Layout::of(image)
        .filter(|layout| layout.vmp_marks)
        .map(|layout| layout.code)
}

// vmp fills the import slots it redirected with junk and leaves the ones code reads as data live
fn live_slots(image: &PeImage<'_>, origin: &Origin<'_>, layout: &Layout) -> Vec<u32> {
    let kind = image.model().kind;
    let live = |slot: &usize| {
        read_pointer(image.bytes(), *slot, kind)
            .is_ok_and(|value| origin.exports.resolve(value).is_some())
    };

    code_referenced_slots(image, origin.base, std::slice::from_ref(&layout.block))
        .into_iter()
        .filter(|slot| !layout.block.contains(slot))
        .filter(live)
        .filter_map(|slot| u32::try_from(slot).ok())
        .collect()
}

fn named_code(image: &PeImage<'_>, layout: &Layout, base: usize) -> Vec<usize> {
    let bytes = image.bytes();
    let entry = read_u32(bytes, image.model().entry_point_offset)
        .ok()
        .map(|entry| entry as usize);
    let startup = compiler_entry(bytes, image.model(), &layout.code, base);
    let functions = image
        .directory(EXCEPTION_DIRECTORY)
        .into_iter()
        .flat_map(|table| table.range().step_by(RUNTIME_FUNCTION_SIZE))
        .filter_map(|at| read_u32(bytes, at).ok())
        .map(|begin| begin as usize);

    entry
        .into_iter()
        .chain(startup)
        .chain(functions)
        .chain(exported_functions(image))
        .collect()
}

fn recognised(image: &PeImage<'_>) -> bool {
    Layout::of(image).is_some_and(|layout| layout.vmp_marks || layout.runtime_data)
}

fn unpack(image: &PeImage<'_>, origin: &Origin<'_>) -> Option<Unpacked> {
    imports::forget_wrappers();
    let model = image.model();
    let layout = Layout::of(image)?;
    let bits = model.kind.bits();

    let mut report = PackerReport::new(NAME, None);
    let mut restored = image.bytes().to_vec();
    let payload = demutation::Payload::new(image.bytes(), origin, bits, layout.payload());

    let named = named_code(image, &layout, origin.base);
    let cleaned = demutation::clean_in_place(&mut restored, &layout.code, &payload, &named);
    let code: Vec<Range<usize>> = layout.code.iter().chain(&cleaned.code).cloned().collect();
    let linked = imported_dlls(image);
    let freed = FreedCode::find(&restored, model, &layout.code, &code);
    let mut found = imports::recover_imports(
        &restored,
        &layout,
        &freed,
        &cleaned.code,
        &payload,
        origin,
        linked,
    );

    let stubs_confirmed = !found.resolved.is_empty();
    let mutated = !cleaned.functions.is_empty();
    let live_slots = live_slots(image, origin, &layout);
    let bound = !stubs_confirmed && !mutated && layout.vmp_marks && !live_slots.is_empty();
    let confirmed = stubs_confirmed || (layout.vmp_marks && (mutated || bound));
    if !confirmed {
        return layout.vmp_marks.then(|| {
            let mut detected = Unpacked::detected_only(NAME, None, UNCONFIRMED);
            detected.findings.packer_ranges = vec![layout.block.clone()];
            detected
        });
    }

    for (fired, basis) in [
        (stubs_confirmed, "import_stub_runs"),
        (layout.vmp_marks, "section_marks"),
        (mutated, "mutated_code"),
        (bound, "loader_layout"),
    ] {
        if fired {
            report.recognised_by(basis);
        }
    }
    describe_mutated(&cleaned, &mut report);
    let x64 = model.kind == PeKind::Pe32Plus;
    let msvc = compiler_entry(&restored, model, &layout.code, origin.base)
        .is_some_and(|entry| !msvc_startup_slots(&restored, entry, x64, origin.base).is_empty());
    let entries = found.vm_entries.iter().chain(&cleaned.machine_entries);
    found.virtualized =
        imports::virtualized_calls(&restored, bits, &layout, origin, &found, entries);
    let rebuilt = imports::rebuild(
        &mut restored,
        model,
        &found,
        msvc,
        origin,
        &cleaned.landings,
        live_slots,
    );
    describe_imports(&mut report, &found, rebuilt.as_ref());

    recover_directories(
        &mut restored,
        model,
        origin.base,
        layout.payload(),
        &origin.writable_sections(model),
        &mut report,
    );
    let unwind = drop_vm_unwind(&mut restored, model, &code, &mut report);
    WipedTables {
        model,
        layout: &layout,
        base: origin.base,
    }
    .restore(&mut restored, &mut report);
    restore_entry(&mut restored, model, &layout, origin, &mut report);

    if mutated {
        report.fact("sections_kept", "mutated_code");
    }
    let emptied = !mutated
        && drop_sections(
            &mut restored,
            model,
            &layout,
            origin.base,
            &code,
            &mut report,
        );
    if !emptied && unwind > 0 {
        report.lost_with(Part::Unwind, "packer_code_kept");
    }

    let moved_behind = model
        .sections
        .iter()
        .any(|section| section.range().start >= layout.block.end);
    if moved_behind {
        report.lost(Part::SectionTable);
    }
    if found.unresolved.enters_packer_code() {
        report.lost_with(Part::VirtualizedCode, "still_entered");
    }

    Some(Unpacked {
        image: Some(restored),
        findings: PackerFindings {
            report,
            imports: rebuilt.map_or(PackerImports::Unknown, |rebuilt| rebuilt.imports),
            packer_ranges: match emptied {
                true => Vec::new(),
                false => without(&layout.block, &cleaned.code),
            },
        },
    })
}

fn describe_mutated(cleaned: &demutation::Cleaned, report: &mut PackerReport) {
    if cleaned.functions.is_empty() {
        return;
    }

    report.restored_with(Part::MutatedCode, "in_place");
    report.fact("mutated_functions", cleaned.functions.len());
    report.fact("junk_removed", cleaned.junk);
    report.fact("substitutions_restored", cleaned.restored);
    report.fact("rets_inlined", cleaned.rets_inlined);
    if !cleaned.machine_entries.is_empty() {
        report.fact("vm_entries_from_code", cleaned.machine_entries.len());
    }
    if cleaned.not_compiled > 0 {
        report.fact("entries_not_compiled", cleaned.not_compiled);
    }
    if cleaned.capped > 0 {
        report.fact("functions_capped", cleaned.capped);
    }
    if cleaned.over_budget > 0 {
        report.fact("functions_left_work_budget", cleaned.over_budget);
    }
}

fn without(block: &Range<usize>, code: &[Range<usize>]) -> Vec<Range<usize>> {
    let mut left = Vec::new();
    let mut at = block.start;
    for range in code
        .iter()
        .filter(|range| range.start < block.end && block.start < range.end)
    {
        if range.start > at {
            left.push(at..range.start);
        }
        at = at.max(range.end);
    }
    if at < block.end {
        left.push(at..block.end);
    }
    left
}

fn describe_imports(
    report: &mut PackerReport,
    found: &imports::Found,
    rebuilt: Option<&imports::Rebuilt>,
) {
    match (found.resolved.is_empty(), found.sites, rebuilt.is_some()) {
        (false, _, true) => report.restored(Part::Imports),
        (false, _, false) => report.failed_with(Part::Imports, "no_room"),
        (true, 0, _) => report.failed_with(Part::Imports, "no_stub_calls"),
        (true, _, _) => report.failed_with(Part::Imports, "none_resolved"),
    }

    let unpatched = rebuilt.map_or(0, |rebuilt| rebuilt.unpatched);
    let stranded = rebuilt.map_or(0, |rebuilt| rebuilt.stranded);
    let resolved = found.resolved.len().saturating_sub(unpatched + stranded);
    if unpatched > 0 {
        report.partly_failed(Part::Imports, "sites_unpatched");
        report.fact("sites_left_unpatched", unpatched);
    }
    if found.placed_by_branches > 0 {
        report.fact("tail_jumps_placed", found.placed_by_branches);
    }
    if let Some(rebuilt) = rebuilt.filter(|rebuilt| rebuilt.thunked > 0) {
        report.fact("import_thunks", rebuilt.thunked);
    }
    if let Some(rebuilt) = rebuilt.filter(|rebuilt| rebuilt.stranded > 0) {
        report.partly_failed(Part::Imports, "no_thunk_room");
        report.fact("sites_left_no_thunk_room", rebuilt.stranded);
    }
    if !found.virtualized.is_empty() {
        report.fact("imports_vm_only", found.virtualized.len());
    }
    if found.unresolved.enters_packer_code() {
        report.partly_failed(Part::VmCalls, "sites_left");
    } else if found.unresolved.total() > 0 {
        report.partly_failed(Part::Imports, "sites_left");
    }
    if resolved > 0 || !found.unresolved.is_empty() {
        report.fact("sites_rebuilt", resolved);
        found.unresolved.describe(report);
    }
}

fn drop_vm_unwind(
    restored: &mut [u8],
    model: &PeModel,
    code: &[Range<usize>],
    report: &mut PackerReport,
) -> usize {
    let dropped = keep_unwind_within(restored, model, code).unwrap_or(0);
    if dropped > 0 {
        report.fact("unwind_entries_dropped", dropped);
    }
    dropped
}

fn restore_entry(
    restored: &mut [u8],
    model: &PeModel,
    layout: &Layout,
    origin: &Origin<'_>,
    report: &mut PackerReport,
) {
    let compiled = compiler_entry(restored, model, &layout.code, origin.base)
        .map(|entry| (entry, "compiler_startup"));
    let found = compiled.or_else(|| {
        origin
            .launch_entry(&layout.code)
            .map(|entry| (entry, "first_program_code"))
    });
    let Some((entry, found_by)) = found else {
        report.failed_with(Part::EntryPoint, "no_compiler_entry");
        return;
    };

    let written = u32::try_from(entry)
        .ok()
        .and_then(|entry| write_u32(restored, model.entry_point_offset, entry).ok());
    match written {
        Some(()) => report.inferred(Part::EntryPoint, found_by),
        None => report.failed_with(Part::EntryPoint, "entry_over_field"),
    }
}

struct Reach {
    entry: bool,
    branches: usize,
    operands: usize,
    pointers: usize,
    tables: usize,
}

impl Reach {
    fn of(
        restored: &[u8],
        model: &PeModel,
        layout: &Layout,
        base: usize,
        code: &[Range<usize>],
    ) -> Self {
        let block = &layout.block;
        let kind = model.kind;
        let entry = read_u32(restored, model.entry_point_offset)
            .is_ok_and(|entry| block.contains(&(entry as usize)));

        let program = model
            .sections
            .iter()
            .map(|section| section.range_in(restored))
            .filter(|section| section.start < block.start);
        let added = code
            .iter()
            .filter(|range| range.start >= block.end)
            .cloned();
        let pointers = program
            .chain(added)
            .map(|range| pointers_into(restored, kind, base, &range, block))
            .sum();

        let tables = table_references(restored, model, base)
            .iter()
            .filter(|rva| block.contains(rva))
            .count();

        Self {
            entry,
            branches: code
                .iter()
                .map(|range| branches_into(restored, range, block))
                .sum(),
            operands: operands_into(restored, base as u64, kind.bits(), code, block),
            pointers,
            tables,
        }
    }

    fn is_empty(&self) -> bool {
        !self.entry
            && self.branches == 0
            && self.operands == 0
            && self.pointers == 0
            && self.tables == 0
    }

    fn describe(&self, report: &mut PackerReport) {
        if self.entry {
            report.fact("reach_entry", 1);
        }
        report.fact("reach_branches", self.branches);
        report.fact("reach_operands", self.operands);
        report.fact("reach_pointers", self.pointers);
        report.fact("reach_tables", self.tables);
    }
}

fn branches_into(bytes: &[u8], range: &Range<usize>, block: &Range<usize>) -> usize {
    let target = |at: usize| match bytes.get(at) {
        Some(&CALL_REL32 | &JUMP_REL32) => rel32_target(bytes, at),
        Some(&TWO_BYTE_OPCODE) => bytes
            .get(at + 1)
            .filter(|second| JCC_REL32.contains(*second))
            .and_then(|_| relative(bytes, at + JCC_OPERAND, at + JCC_REL32_LEN)),
        _ => None,
    };

    range
        .clone()
        .filter(|at| target(*at).is_some_and(|target| block.contains(&target)))
        .count()
}

fn pointers_into(
    bytes: &[u8],
    kind: PeKind,
    base: usize,
    range: &Range<usize>,
    block: &Range<usize>,
) -> usize {
    range
        .clone()
        .step_by(kind.pointer_width())
        .filter_map(|at| read_pointer(bytes, at, kind).ok()?.checked_sub(base))
        .filter(|rva| block.contains(rva))
        .count()
}

fn operands_into(
    bytes: &[u8],
    base: u64,
    bits: u32,
    code: &[Range<usize>],
    block: &Range<usize>,
) -> usize {
    let inside = |address: u64| {
        address
            .checked_sub(base)
            .and_then(|rva| usize::try_from(rva).ok())
            .is_some_and(|rva| block.contains(&rva))
    };

    code.iter()
        .flat_map(|range| instructions(bytes, base, bits, range))
        .filter(|insn| !insn.is_invalid() && refers(insn, &inside))
        .count()
}

fn refers(insn: &Instruction, inside: &dyn Fn(u64) -> bool) -> bool {
    let operands = || (0..insn.op_count()).map(|operand| (operand, insn.op_kind(operand)));

    let memory =
        operands().any(|(_, kind)| kind == OpKind::Memory) && inside(insn.memory_displacement64());
    let immediate = operands().any(|(operand, kind)| {
        let wide = matches!(
            kind,
            OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64
        );
        wide && inside(insn.immediate(operand))
    });
    let short = is_near_immediate(insn) && insn.len() < REL32_LEN;
    let branch = short && inside(insn.near_branch_target());

    memory || immediate || branch
}

fn drop_sections(
    restored: &mut Vec<u8>,
    model: &PeModel,
    layout: &Layout,
    base: usize,
    code: &[Range<usize>],
    report: &mut PackerReport,
) -> bool {
    let program = 0..layout.payload();
    if !evacuate(
        restored,
        model,
        &program,
        &layout.block,
        MOVED_TABLES_SECTION,
    ) {
        report.failed_with(Part::PackerSections, "table_unmovable");
        return false;
    }

    let reach = Reach::of(restored, model, layout, base, code);
    if !reach.is_empty() {
        report.failed_with(Part::PackerSections, "still_reached");
        reach.describe(report);
        return false;
    }

    let blocks = drop_relocation_blocks(restored, model, &layout.sections);
    if let Some((dropped, kept)) = blocks.filter(|(dropped, _)| *dropped > 0) {
        if kept == 0 {
            report.lost(Part::Relocations);
        }
        report.fact("reloc_blocks_dropped", dropped);
        report.fact("reloc_blocks_kept", kept);
    }

    let dropped = shed(restored, model, &layout.sections);
    if dropped > 0 {
        report.fact("sections_dropped_kib", dropped / 1024);
    }
    true
}

pub(super) struct Vmprotect;

impl Packer for Vmprotect {
    fn unpack(&self, image: &PeImage<'_>, origin: &Origin<'_>) -> Option<Unpacked> {
        unpack(image, origin)
    }

    fn original_code(&self, image: &PeImage<'_>, _base: usize) -> Option<Vec<Range<usize>>> {
        original_code(image)
    }

    fn checks_debugger_directly(&self, image: &PeImage<'_>) -> bool {
        recognised(image)
    }
}
