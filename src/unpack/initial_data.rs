use std::ops::Range;
use std::path::Path;

use super::tables::relocate;
use super::{Origin, PackerReport};
use crate::AppResult;
use crate::pe::bytes::read_u32;
use crate::pe::parse::parse_memory_image;
use crate::pe::{BASERELOC_DIRECTORY, DIRECTORY_COUNT, Rva, SECURITY_DIRECTORY};
use crate::rebuild::EntryPointRva;

pub(crate) type StartAtEntry = dyn Fn(&Path) -> AppResult<ImageAtEntry>;

// a second copy of the file, read where the packer handed over to the program
pub(crate) struct ImageAtEntry {
    pub(crate) bytes: Vec<u8>,
    pub(crate) base: usize,
    pub(crate) entry: EntryPointRva,
}

pub(crate) struct FreshCopy {
    pub(crate) bytes: Vec<u8>,
    pub(crate) changed: usize,
    pub(crate) left_in_entry_section: usize,
}

// the program's sections as the packer unpacked them from the file, before its own code wrote to them
pub(crate) struct InitialData<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) base: usize,
}

pub(crate) fn with_initial_data(
    memory: &[u8],
    restored: &[u8],
    initial: InitialData<'_>,
    base: usize,
    end: usize,
    left_alone: &[Range<usize>],
) -> Option<FreshCopy> {
    let image = parse_memory_image(restored).ok()?;
    let model = image.model();
    let delta = base.wrapping_sub(initial.base);
    let mut initial = initial.bytes.get(..end.min(initial.bytes.len()))?.to_vec();

    if delta != 0 {
        relocate(&mut initial, restored, model, |value, _| {
            value.wrapping_add(delta)
        })?;
    }

    let entry = read_u32(restored, model.entry_point_offset).ok()?;
    let headers = read_u32(restored, model.size_of_headers_offset).ok()? as usize;
    let kept = (0..DIRECTORY_COUNT)
        .filter(|index| *index != SECURITY_DIRECTORY) // a file offset, not an rva
        .filter_map(|index| model.directory(restored, index))
        .map(|directory| directory.range())
        .chain(left_alone.iter().cloned())
        .collect::<Vec<_>>();

    let mut fresh = restored.to_vec();
    let mut changed = 0usize;
    let mut left_in_entry_section = 0usize;

    for section in &model.sections {
        let start = section.virtual_address().as_usize();
        let span = start..start.saturating_add(section.span() as usize);
        let holds_entry = section.contains_rva(Rva(entry)); // file code may hold the packer's jumps

        let stop = span
            .end
            .min(initial.len())
            .min(memory.len())
            .min(fresh.len());
        for at in span.start.max(headers)..stop {
            let untouched = restored[at] == memory[at];
            let resets = untouched
                && initial[at] != memory[at]
                && !kept.iter().any(|range| range.contains(&at));

            match (resets, holds_entry) {
                (false, _) => {}
                (true, true) => left_in_entry_section += 1,
                (true, false) => {
                    fresh[at] = initial[at];
                    changed += 1;
                }
            }
        }
    }

    (changed > 0).then_some(FreshCopy {
        bytes: fresh,
        changed,
        left_in_entry_section,
    })
}

// for packers whose own loader decrypts the program's sections: the starting data comes from a second copy of
// the file, stopped where the program begins
pub(crate) fn from_copy_at_entry(
    memory: &[u8],
    restored: &[u8],
    origin: &Origin<'_>,
    end: usize,
    report: &mut PackerReport,
) -> Option<FreshCopy> {
    let image = parse_memory_image(restored).ok()?;
    let start = match origin.image_at_entry()? {
        Ok(start) => start,
        Err(error) => {
            report.notes.push(format!(
                "no fresh copy: a second copy of the file did not stop at the entry point: {error}"
            ));
            return None;
        }
    };

    // a fixup table behind the program is the packer's, without the program's pointers
    let own_fixups = image
        .model()
        .directory(restored, BASERELOC_DIRECTORY)
        .is_some_and(|table| table.rva().as_usize() < end);

    if start.base != origin.base && !own_fixups {
        report.notes.push(
            "no fresh copy: the second copy of the file loaded at another address, and the program's own fixups are unknown".to_owned(),
        );
        return None;
    }

    let initial = InitialData {
        bytes: &start.bytes,
        base: start.base,
    };
    let fresh = with_initial_data(memory, restored, initial, origin.base, end, &[]);

    if fresh.is_some() {
        report.notes.push(
            "the fresh copy's starting data was read from a second copy of the file, stopped before the program's code ran".to_owned(),
        );
    }
    fresh
}
