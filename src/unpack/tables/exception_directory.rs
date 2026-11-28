use std::collections::HashSet;
use std::ops::Range;

use super::lost_directories::FOUND_BY_SEARCH;
use super::{Restoration, SCAN_STEP, rewrite_table, unique};
use crate::pe::bytes::read_u32;
use crate::pe::{
    EXCEPTION_DIRECTORY, FUNCTION_END_OFFSET, PeKind, PeModel, RUNTIME_FUNCTION_SIZE, SectionModel,
    UNWIND_INFO_OFFSET, first_section_rva,
};

const MIN_SORTED_FUNCTIONS: usize = 16; // fewer could be any run of small numbers

pub(crate) fn restore_exception_directory(
    restored: &mut [u8],
    model: &PeModel,
    end: usize,
) -> Restoration {
    let Some(copy) = model.directory(restored, EXCEPTION_DIRECTORY) else {
        return Restoration::Absent;
    };

    let copy_start = copy.rva().as_usize();
    if copy_start < end {
        return Restoration::Absent;
    }

    let entry = |bytes: &[u8], table: usize, index: usize| {
        let at = table.checked_add(index.checked_mul(RUNTIME_FUNCTION_SIZE)?)?;
        bytes
            .get(at..at.checked_add(RUNTIME_FUNCTION_SIZE)?)
            .map(<[u8]>::to_vec)
    };
    let Some(first) = entry(restored, copy_start, 0) else {
        return Restoration::Absent;
    };
    let Some(image_start) = first_section_rva(&model.sections) else {
        return Restoration::Lost;
    };

    let original = unique(
        (image_start..end)
            .step_by(SCAN_STEP)
            .filter(|at| entry(restored, *at, 0).as_ref() == Some(&first)),
    ); // program entries first, packer's last
    let Some(original) = original else {
        return Restoration::Lost;
    };

    let count = copy.size() as usize / RUNTIME_FUNCTION_SIZE;
    let kept = (0..count)
        .take_while(|index| {
            original + (index + 1) * RUNTIME_FUNCTION_SIZE <= end
                && entry(restored, original, *index) == entry(restored, copy_start, *index)
        })
        .count();

    match model.set_directory(
        restored,
        EXCEPTION_DIRECTORY,
        original,
        kept * RUNTIME_FUNCTION_SIZE,
    ) {
        Some(()) => Restoration::Inferred(FOUND_BY_SEARCH),
        None => Restoration::Failed,
    }
}

// a protector that points the directory at its own copy (the program's entries, reordered, plus its own) and leaves
// the linker's table where it was: that table is the longest run of entries all found in the copy, or, while the
// copy is still compressed, the longest sorted run of functions in code
pub(crate) fn restore_kept_exception_table(restored: &mut [u8], model: &PeModel) -> Restoration {
    if model.directory(restored, EXCEPTION_DIRECTORY).is_none() {
        return Restoration::Absent;
    }
    let Some((original, functions)) =
        kept_table(restored, model).or_else(|| sorted_table(restored, model))
    else {
        return Restoration::Lost;
    };

    point_at(restored, model, original, functions)
}

// only a table kept outside the directory's that the directory's copy lists in full proves it is a copy
pub(crate) fn point_at_kept_exception_table(
    restored: &mut [u8],
    model: &PeModel,
) -> Option<Restoration> {
    let (original, functions) = kept_table(restored, model)?;
    Some(point_at(restored, model, original, functions))
}

fn point_at(
    restored: &mut [u8],
    model: &PeModel,
    original: usize,
    functions: usize,
) -> Restoration {
    match model.set_directory(
        restored,
        EXCEPTION_DIRECTORY,
        original,
        functions * RUNTIME_FUNCTION_SIZE,
    ) {
        Some(()) => Restoration::Inferred(FOUND_BY_SEARCH),
        None => Restoration::Failed,
    }
}

fn kept_table(restored: &[u8], model: &PeModel) -> Option<(usize, usize)> {
    let copy = model.directory(restored, EXCEPTION_DIRECTORY)?.range();
    let entry = |bytes: &[u8], at: usize| -> Option<[u8; RUNTIME_FUNCTION_SIZE]> {
        let entry = bytes.get(at..at.checked_add(RUNTIME_FUNCTION_SIZE)?)?;
        let entry: [u8; RUNTIME_FUNCTION_SIZE] = entry.try_into().ok()?;
        (entry != [0; RUNTIME_FUNCTION_SIZE]).then_some(entry)
    };
    let copied: HashSet<_> = copy
        .clone()
        .step_by(RUNTIME_FUNCTION_SIZE)
        .filter_map(|at| entry(restored, at))
        .collect();
    let image_start = first_section_rva(&model.sections)?;

    let listed = |at: usize| entry(restored, at).is_some_and(|found| copied.contains(&found));
    let run_at = |start: usize| {
        (start..)
            .step_by(RUNTIME_FUNCTION_SIZE)
            .take_while(|at| !copy.contains(at) && listed(*at))
            .count()
    };
    let starts = (image_start..restored.len())
        .step_by(SCAN_STEP)
        .filter(|at| !copy.contains(at) && listed(*at))
        .filter(|at| {
            at.checked_sub(RUNTIME_FUNCTION_SIZE)
                .is_none_or(|before| !listed(before))
        });
    let runs: Vec<(usize, usize)> = starts.map(|start| (run_at(start), start)).collect();

    let longest = runs.iter().map(|(length, _)| *length).max().unwrap_or(0);
    unique(
        runs.iter()
            .filter(|(length, _)| *length == longest && *length * 2 >= copied.len())
            .map(|(_, start)| *start),
    )
    .map(|start| (start, longest))
}

// the linker's table by its shape alone: functions in ascending order, each starting and ending in code
fn sorted_table(bytes: &[u8], model: &PeModel) -> Option<(usize, usize)> {
    let code: Vec<Range<usize>> = model
        .sections
        .iter()
        .filter(|section| section.is_executable())
        .map(SectionModel::range)
        .collect();
    let in_code = |rva: usize| code.iter().any(|range| range.contains(&rva));
    let function = |at: usize| -> Option<Range<usize>> {
        let field = |offset: usize| Some(read_u32(bytes, at.checked_add(offset)?).ok()? as usize);
        let (begin, end, unwind) = (
            field(0)?,
            field(FUNCTION_END_OFFSET)?,
            field(UNWIND_INFO_OFFSET)?,
        );
        let valid = begin < end
            && in_code(begin)
            && in_code(end - 1)
            && unwind != 0
            && unwind < bytes.len();
        valid.then_some(begin..end)
    };
    let run_at = |start: usize| {
        let mut previous_end = 0;
        let mut count = 0;
        while let Some(found) = function(start + count * RUNTIME_FUNCTION_SIZE) {
            if found.start < previous_end {
                break;
            }
            previous_end = found.end;
            count += 1;
        }
        count
    };

    let tables = model
        .sections
        .iter()
        .filter(|section| !section.is_executable())
        .map(SectionModel::range);
    let runs: Vec<(usize, usize)> = tables
        .flat_map(|range| range.step_by(SCAN_STEP))
        .filter(|at| function(*at).is_some())
        .filter(|at| {
            at.checked_sub(RUNTIME_FUNCTION_SIZE)
                .is_none_or(|before| function(before).is_none())
        })
        .map(|start| (run_at(start), start))
        .collect();

    let longest = runs.iter().map(|(length, _)| *length).max()?;
    let start = unique(
        runs.iter()
            .filter(|(length, _)| *length == longest && *length >= MIN_SORTED_FUNCTIONS)
            .map(|(_, start)| *start),
    )?;
    Some((start, longest))
}

pub(super) struct RuntimeFunction {
    pub(super) begin: usize,
    pub(super) unwind_info: usize,
}

pub(super) fn runtime_functions(bytes: &[u8], model: &PeModel) -> Vec<RuntimeFunction> {
    if model.kind != PeKind::Pe32Plus {
        return Vec::new(); // the 12 byte entry is the x64 one
    }
    let Some(directory) = model.directory(bytes, EXCEPTION_DIRECTORY) else {
        return Vec::new();
    };

    let start = directory.rva().as_usize();
    let table = bytes
        .get(start..start.saturating_add(directory.size() as usize))
        .unwrap_or_default();
    table
        .as_chunks::<RUNTIME_FUNCTION_SIZE>()
        .0
        .iter()
        .filter_map(|function| {
            Some(RuntimeFunction {
                begin: read_u32(function.as_slice(), 0).ok()? as usize,
                unwind_info: read_u32(function.as_slice(), UNWIND_INFO_OFFSET).ok()? as usize,
            })
        })
        .collect()
}

pub(crate) fn keep_unwind_within(
    restored: &mut [u8],
    model: &PeModel,
    code: &[Range<usize>],
) -> Option<usize> {
    let mut dropped = 0;
    rewrite_table(restored, model, EXCEPTION_DIRECTORY, |table| {
        let kept: Vec<u8> = table
            .as_chunks::<RUNTIME_FUNCTION_SIZE>()
            .0
            .iter()
            .filter(|function| {
                let begin = read_u32(function.as_slice(), 0).map_or(0, |begin| begin as usize);
                code.iter().any(|range| range.contains(&begin)) // vm handlers listed by packers
            })
            .flatten()
            .copied()
            .collect();
        dropped = (table.len() - kept.len()) / RUNTIME_FUNCTION_SIZE;
        kept
    })?;

    Some(dropped)
}
