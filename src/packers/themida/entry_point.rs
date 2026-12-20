use std::collections::BTreeSet;

use super::{Packed, jumps_into};
use crate::packers::oreans::opens_section_or_follows_padding;
use crate::pe::bytes::{read_pointer, write_u32};
use crate::unpack::tables::unique;
use crate::unpack::x86::branches::{CALL_REL32, JUMP_REL32, rel32_sites};
use crate::unpack::x86::compiler_entry::compiler_entry;
use crate::unpack::{PackerReport, Part};

const MAX_STORED_POINTERS: usize = 16;

pub(super) fn restore(
    restored: &mut [u8],
    packed: &Packed<'_>,
    report: &mut PackerReport,
) -> Option<usize> {
    let model = packed.model();
    let compiled = compiler_entry(restored, model, &packed.code, packed.origin.base);
    let launched = packed.origin.launch_entry(&packed.code);
    let stored = stored_entry(restored, packed);
    let entry = compiled.or(launched).or(stored);

    let written = entry
        .and_then(|entry| u32::try_from(entry).ok())
        .is_some_and(|entry| write_u32(restored, model.entry_point_offset, entry).is_ok());
    let Some(entry) = entry.filter(|_| written) else {
        report.failed_with(Part::EntryPoint, "no_candidate");
        return None;
    };

    let found_by = match (compiled, launched) {
        (Some(_), _) => "compiler_startup",
        (None, Some(_)) => "first_program_code",
        (None, None) => "kept_uncalled_address",
    };
    report.inferred(Part::EntryPoint, found_by);
    if jumps_into(restored, entry, &packed.layout.engine) {
        report.lost_with(Part::EntryCode, "jumps_into_packer");
    }

    Some(entry)
}

fn stored_entry(bytes: &[u8], packed: &Packed<'_>) -> Option<usize> {
    let kind = packed.kind();
    let code = &packed.code;
    let variables = &packed.layout.variables;
    let variables = bytes.get(variables.start..variables.end.min(bytes.len()))?;
    let in_code = |rva: usize| code.iter().any(|range| range.contains(&rva));

    let mut pointed = BTreeSet::new();
    for window in variables.windows(kind.pointer_width()) {
        let Ok(value) = read_pointer(window, 0, kind) else {
            continue;
        };
        let Some(rva) = value
            .checked_sub(packed.origin.base)
            .filter(|rva| in_code(*rva))
        else {
            continue;
        };

        pointed.insert(rva);
        if pointed.len() > MAX_STORED_POINTERS {
            return None;
        }
    }

    let called: BTreeSet<usize> = rel32_sites(bytes, code, &[CALL_REL32, JUMP_REL32])
        .map(|(_, target)| target)
        .collect();

    unique(
        pointed.into_iter().filter(|rva| {
            opens_section_or_follows_padding(bytes, code, *rva) && !called.contains(rva)
        }),
    )
}
