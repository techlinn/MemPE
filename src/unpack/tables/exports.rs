use std::ops::Range;

use super::lost_directories::FOUND_BY_SEARCH;
use super::{Restoration, SCAN_STEP, read_c_string, unique};
use crate::pe::bytes::{read_u16, read_u32, write_u32};
use crate::pe::{
    EXPORT_DIRECTORY, EXPORT_DIRECTORY_SIZE, EXPORT_ENTRY_SIZE, EXPORT_FUNCTION_COUNT_OFFSET,
    EXPORT_FUNCTIONS_OFFSET, EXPORT_NAME_COUNT_OFFSET, EXPORT_NAME_OFFSET, EXPORT_NAMES_OFFSET,
    EXPORT_ORDINAL_BASE_OFFSET, EXPORT_ORDINAL_SIZE, EXPORT_ORDINALS_OFFSET, MAX_EXPORTS, PeModel,
};

pub(super) const EXPORT_RVA_OFFSETS: [usize; 4] = [
    EXPORT_NAME_OFFSET,
    EXPORT_FUNCTIONS_OFFSET,
    EXPORT_NAMES_OFFSET,
    EXPORT_ORDINALS_OFFSET,
];
const MIN_AGREEING_FORWARDERS: usize = 2; // one always agrees with itself
const EXPORT_FLAGS_END: usize = EXPORT_NAME_OFFSET; // characteristics, time stamp, version
const EXPORT_BASE_AND_COUNTS: Range<usize> = EXPORT_ORDINAL_BASE_OFFSET..EXPORT_FUNCTIONS_OFFSET;

pub(crate) fn exports_intact(bytes: &[u8], start: usize) -> bool {
    let read = |offset: usize| read_u32(bytes, start.saturating_add(offset)).ok();
    let (Some(name), Some(functions), Some(table)) = (
        read(EXPORT_NAME_OFFSET),
        read(EXPORT_FUNCTION_COUNT_OFFSET),
        read(EXPORT_FUNCTIONS_OFFSET),
    ) else {
        return false;
    };

    functions > 0
        && table != 0
        && bytes
            .get(name as usize..)
            .and_then(|text| text.first())
            .is_some_and(|first| first.is_ascii_graphic())
}

fn export_functions(bytes: &[u8], start: usize) -> Option<Vec<usize>> {
    let count = read_u32(bytes, start.checked_add(EXPORT_FUNCTION_COUNT_OFFSET)?).ok()? as usize;
    let table = read_u32(bytes, start.checked_add(EXPORT_FUNCTIONS_OFFSET)?).ok()? as usize;
    (0..count.min(MAX_EXPORTS))
        .map(|index| {
            let at = table.checked_add(index.checked_mul(EXPORT_ENTRY_SIZE)?)?;
            Some(read_u32(bytes, at).ok()? as usize)
        })
        .collect()
}

fn export_module(bytes: &[u8], start: usize) -> Option<String> {
    let name = read_u32(bytes, start.checked_add(EXPORT_NAME_OFFSET)?).ok()? as usize;
    Some(read_c_string(bytes, name)?.0)
}

fn named_exports(bytes: &[u8], start: usize) -> Option<Vec<(String, u16)>> {
    let field = |offset: usize| Some(read_u32(bytes, start.checked_add(offset)?).ok()? as usize);
    let count = field(EXPORT_NAME_COUNT_OFFSET)?.min(MAX_EXPORTS);
    let (names, ordinals) = (field(EXPORT_NAMES_OFFSET)?, field(EXPORT_ORDINALS_OFFSET)?);

    (0..count)
        .map(|index| {
            let name = names.checked_add(index.checked_mul(EXPORT_ENTRY_SIZE)?)?;
            let name = read_u32(bytes, name).ok()? as usize;
            let ordinal = ordinals.checked_add(index.checked_mul(EXPORT_ORDINAL_SIZE)?)?;
            Some((
                read_c_string(bytes, name)?.0,
                read_u16(bytes, ordinal).ok()?,
            ))
        })
        .collect()
}

pub(crate) fn restore_linked_exports(
    restored: &mut [u8],
    model: &PeModel,
    end: usize,
    linked: Option<Range<usize>>,
) -> Restoration {
    let copied = model
        .directory(restored, EXPORT_DIRECTORY)
        .is_some_and(|copy| copy.rva().as_usize() >= end);
    if !copied {
        return Restoration::Absent;
    }

    linked
        .and_then(|linked| {
            model.set_directory(restored, EXPORT_DIRECTORY, linked.start, linked.len())
        })
        .map_or(Restoration::Failed, |()| {
            Restoration::Inferred(FOUND_BY_SEARCH)
        })
}

// the linker's export directory a packer left in place after copying the table into its own section
pub(crate) fn linked_export_directory(
    bytes: &[u8],
    copy: Range<usize>,
    within: Range<usize>,
) -> Option<Range<usize>> {
    let header = bytes.get(copy.start..copy.start.checked_add(EXPORT_DIRECTORY_SIZE)?)?;
    let (copied_module, copied_functions, copied_names) = (
        export_module(bytes, copy.start)?,
        export_functions(bytes, copy.start)?,
        named_exports(bytes, copy.start)?,
    );

    let text = |at: usize| read_c_string(bytes, at).map(|(text, _)| text);
    let same_fields = |at: usize| {
        let fields = |range: Range<usize>| bytes.get(at + range.start..at + range.end);
        fields(0..EXPORT_FLAGS_END) == header.get(..EXPORT_FLAGS_END)
            && fields(EXPORT_BASE_AND_COUNTS) == header.get(EXPORT_BASE_AND_COUNTS)
    };
    let same_table = |at: usize| {
        let functions_agree = export_functions(bytes, at)?
            .iter()
            .zip(&copied_functions)
            .all(|(found, copied)| match copy.contains(copied) {
                true => text(*found).is_some_and(|found| text(*copied) == Some(found)),
                false => found == copied,
            }); // a function inside the copy is a forwarder: compare its text

        (functions_agree
            && export_module(bytes, at)? == copied_module
            && named_exports(bytes, at)? == copied_names)
            .then_some(at)
    };

    let start = unique(
        (within.start..within.end.min(copy.start))
            .step_by(SCAN_STEP)
            .filter(|at| same_fields(*at))
            .filter_map(same_table),
    )?;
    let functions = export_functions(bytes, start)?;
    let forwarders: Vec<usize> = functions
        .iter()
        .zip(&copied_functions)
        .filter_map(|(found, copied)| copy.contains(copied).then_some(*found))
        .collect();
    let linked = start..export_extent(bytes, start, &forwarders)?;

    // the loader takes any function inside the directory for a forwarder
    let read_alike = functions
        .iter()
        .zip(&copied_functions)
        .all(|(found, copied)| copy.contains(copied) == linked.contains(found));
    read_alike.then_some(linked)
}

// where the linker's export block ends: past its tables and every string they name
fn export_extent(bytes: &[u8], start: usize, forwarders: &[usize]) -> Option<usize> {
    let field = |offset: usize| Some(read_u32(bytes, start.checked_add(offset)?).ok()? as usize);
    let string_end = |at: usize| Some(read_c_string(bytes, at)?.1);
    let names = field(EXPORT_NAME_COUNT_OFFSET)?.min(MAX_EXPORTS);

    let mut ends = vec![
        start.checked_add(EXPORT_DIRECTORY_SIZE)?,
        field(EXPORT_FUNCTIONS_OFFSET)?.checked_add(
            field(EXPORT_FUNCTION_COUNT_OFFSET)?
                .min(MAX_EXPORTS)
                .checked_mul(EXPORT_ENTRY_SIZE)?,
        )?,
        field(EXPORT_NAMES_OFFSET)?.checked_add(names.checked_mul(EXPORT_ENTRY_SIZE)?)?,
        field(EXPORT_ORDINALS_OFFSET)?.checked_add(names.checked_mul(EXPORT_ORDINAL_SIZE)?)?,
        string_end(field(EXPORT_NAME_OFFSET)?)?,
    ];
    for index in 0..names {
        let name =
            field(EXPORT_NAMES_OFFSET)?.checked_add(index.checked_mul(EXPORT_ENTRY_SIZE)?)?;
        ends.push(string_end(read_u32(bytes, name).ok()? as usize)?);
    }
    for forwarder in forwarders {
        ends.push(string_end(*forwarder)?);
    }

    ends.into_iter().max()
}

pub(crate) fn export_forwarders(
    bytes: &[u8],
    directory: usize,
    keep: impl Fn(usize) -> bool,
) -> Vec<(usize, String)> {
    export_functions(bytes, directory)
        .unwrap_or_default()
        .into_iter()
        .filter(|rva| keep(*rva))
        .filter_map(|rva| Some((rva, read_c_string(bytes, rva)?.0)))
        .collect()
}

pub(crate) fn linker_export_layout(
    bytes: &[u8],
    copy: usize,
    forwarders: &[(usize, String)],
    known_start: Option<usize>,
) -> Option<(usize, Vec<u8>)> {
    let functions = export_functions(bytes, copy)?;
    let module = export_module(bytes, copy)?;

    let exported: Vec<_> = named_exports(bytes, copy)? // name, its function index, its forwarder
        .into_iter()
        .map(|(name, function)| {
            let forwarder = functions
                .get(usize::from(function))
                .and_then(|rva| forwarders.iter().find(|(at, _)| at == rva));
            (name, function, forwarder)
        })
        .collect();
    let name_count = exported.len();

    let placed = exported
        .iter()
        .filter(|(_, _, forwarder)| forwarder.is_some())
        .count();
    (placed == forwarders.len()).then_some(())?;

    let name_table =
        EXPORT_DIRECTORY_SIZE.checked_add(functions.len().checked_mul(EXPORT_ENTRY_SIZE)?)?;
    let ordinal_table = name_table.checked_add(name_count.checked_mul(EXPORT_ENTRY_SIZE)?)?;
    let module_offset = ordinal_table.checked_add(name_count.checked_mul(EXPORT_ORDINAL_SIZE)?)?;
    let mut cursor = module_offset.checked_add(module.len())?.checked_add(1)?;

    let mut name_offsets = Vec::with_capacity(name_count);
    let mut inferred = None;
    let mut forwarder_offsets = Vec::new();
    for (name, function, forwarder) in &exported {
        name_offsets.push(cursor);
        cursor = cursor.checked_add(name.len())?.checked_add(1)?;

        if let Some((rva, target)) = forwarder {
            forwarder_offsets.push((usize::from(*function), cursor));
            if known_start.is_none() {
                let here = rva.checked_sub(cursor)?;
                (*inferred.get_or_insert(here) == here).then_some(())?;
            }
            cursor = cursor.checked_add(target.len())?.checked_add(1)?;
        }
    }

    let agreed = known_start.is_some() || forwarder_offsets.len() >= MIN_AGREEING_FORWARDERS;
    agreed.then_some(())?;

    let start = known_start.or(inferred)?;
    let mut block = bytes
        .get(copy..copy.checked_add(EXPORT_DIRECTORY_SIZE)?)?
        .to_vec();
    for (offset, value) in [
        (EXPORT_NAME_OFFSET, module_offset),
        (EXPORT_FUNCTIONS_OFFSET, EXPORT_DIRECTORY_SIZE),
        (EXPORT_NAMES_OFFSET, name_table),
        (EXPORT_ORDINALS_OFFSET, ordinal_table),
    ] {
        write_u32(
            &mut block,
            offset,
            u32::try_from(start.checked_add(value)?).ok()?,
        )
        .ok()?;
    }

    for (index, rva) in functions.iter().enumerate() {
        let rva = match forwarder_offsets
            .iter()
            .find(|(function, _)| *function == index)
        {
            Some((_, offset)) => start.checked_add(*offset)?,
            None => *rva,
        };
        block.extend_from_slice(&u32::try_from(rva).ok()?.to_le_bytes());
    }

    for offset in &name_offsets {
        block.extend_from_slice(
            &u32::try_from(start.checked_add(*offset)?)
                .ok()?
                .to_le_bytes(),
        );
    }

    for (_, function, _) in &exported {
        block.extend_from_slice(&function.to_le_bytes());
    }

    block.extend_from_slice(module.as_bytes());
    block.push(0);

    for (name, _, forwarder) in &exported {
        block.extend_from_slice(name.as_bytes());
        block.push(0);

        if let Some((_, target)) = forwarder {
            block.extend_from_slice(target.as_bytes());
            block.push(0);
        }
    }

    Some((start, block))
}

pub(crate) fn linker_export_start(bytes: &[u8], copy: usize) -> Option<usize> {
    let field = |offset: usize| Some(read_u32(bytes, copy.checked_add(offset)?).ok()? as usize);
    let tables = field(EXPORT_FUNCTION_COUNT_OFFSET)?
        .checked_mul(EXPORT_ENTRY_SIZE)?
        .checked_add(
            field(EXPORT_NAME_COUNT_OFFSET)?
                .checked_mul(EXPORT_ENTRY_SIZE + EXPORT_ORDINAL_SIZE)?,
        )?
        .checked_add(EXPORT_DIRECTORY_SIZE)?;

    field(EXPORT_NAME_OFFSET)?.checked_sub(tables) // module name follows them
}

pub(crate) fn moved_export_directory(
    bytes: &[u8],
    packed: usize,
    size: usize,
    original: usize,
) -> Option<Vec<u8>> {
    if size < EXPORT_DIRECTORY_SIZE {
        return None;
    }

    let mut block = bytes.get(packed..packed.checked_add(size)?)?.to_vec();
    let packed_range = packed..packed.checked_add(size)?;
    let shift = |value: u32| -> Option<u32> {
        let value = value as usize;
        let moved = match packed_range.contains(&value) {
            true => value.checked_sub(packed)?.checked_add(original)?,
            false => value,
        };

        u32::try_from(moved).ok()
    };

    for field in EXPORT_RVA_OFFSETS {
        let moved = shift(read_u32(&block, field).ok()?)?;
        write_u32(&mut block, field, moved).ok()?;
    }

    let names = read_u32(&block, EXPORT_NAME_COUNT_OFFSET).ok()? as usize;
    let functions = read_u32(&block, EXPORT_FUNCTION_COUNT_OFFSET).ok()? as usize;
    for (table_field, count) in [
        (EXPORT_NAMES_OFFSET, names),
        (EXPORT_FUNCTIONS_OFFSET, functions),
    ] {
        let table = (read_u32(&block, table_field).ok()? as usize).checked_sub(original)?;

        for index in 0..count {
            let at = table.checked_add(index.checked_mul(EXPORT_ENTRY_SIZE)?)?;
            let moved = shift(read_u32(&block, at).ok()?)?;
            write_u32(&mut block, at, moved).ok()?;
        }
    }

    Some(block)
}
