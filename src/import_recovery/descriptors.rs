use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use super::{
    ImportPlan, ImportScan, ImportSource, MAX_IMPORTS, Reference, count_until_zero, read_pointer,
    read_printable_name, read_u32, scan_import_range,
};
use crate::pe::exports::ExportIndex;
use crate::pe::{HINT_SIZE, IMPORT_DESCRIPTOR_SIZE, IMPORT_IAT_OFFSET, MAX_IMPORT_DESCRIPTORS};
use crate::pe::{ImportDescriptor, PeImage, PeKind};

const DESCRIPTOR_SCAN_STEP: usize = 4;
const MAX_ORPHAN_SCAN_THUNKS: usize = MAX_IMPORTS * 64;

pub(super) fn existing_thunk_slots(
    memory: &[u8],
    descriptors: &[u8],
    width: usize,
) -> BTreeSet<u32> {
    let mut slots = BTreeSet::new();
    for descriptor in descriptors.as_chunks::<IMPORT_DESCRIPTOR_SIZE>().0 {
        let Some(first_thunk) = read_u32(descriptor, IMPORT_IAT_OFFSET) else {
            continue;
        };

        let thunks = count_until_zero(memory, first_thunk as usize, width, MAX_IMPORTS);
        slots.extend((0..thunks).filter_map(|index| {
            first_thunk.checked_add(u32::try_from(index.checked_mul(width)?).ok()?)
        }));
    }

    slots
}

pub(super) fn used_by_program(
    memory: &[u8],
    declared: DescriptorTable,
    program_uses: &BTreeMap<u32, Reference>,
    stub_uses: &BTreeSet<u32>,
    width: usize,
    plan: &mut ImportPlan,
) -> DescriptorTable {
    let image = 0..memory.len();
    let mut budget = MAX_IMPORTS;
    let starts: BTreeSet<u32> = declared
        .kept
        .as_chunks::<IMPORT_DESCRIPTOR_SIZE>()
        .0
        .iter()
        .filter_map(|descriptor| read_u32(descriptor, IMPORT_IAT_OFFSET))
        .chain(
            declared
                .rejected
                .iter()
                .map(|rejected| rejected.first_thunk),
        )
        .collect();
    let kept: Vec<_> = declared
        .kept
        .as_chunks::<IMPORT_DESCRIPTOR_SIZE>()
        .0
        .iter()
        .map(|descriptor| {
            let first = read_u32(descriptor, IMPORT_IAT_OFFSET).unwrap_or(0);
            (
                *descriptor,
                thunk_run(memory, first, width, &image, &starts, &mut budget),
            )
        })
        .collect();
    let rejected: Vec<_> = declared
        .rejected
        .into_iter()
        .map(|rejected| {
            let slots = thunk_run(
                memory,
                rejected.first_thunk,
                width,
                &image,
                &starts,
                &mut budget,
            );
            (rejected, slots)
        })
        .collect();

    let mut keeps = |slots: BTreeSet<u32>| {
        let stub_only = !slots.is_disjoint(stub_uses)
            && !slots.iter().any(|slot| program_uses.contains_key(slot));
        if stub_only {
            plan.loader_slots.extend(slots);
        }
        !stub_only
    };

    let mut table = DescriptorTable::default();
    for (descriptor, slots) in kept {
        if keeps(slots) {
            table.kept.extend_from_slice(&descriptor);
        }
    }
    for (rejected, slots) in rejected {
        if keeps(slots) {
            table.rejected.push(rejected);
        }
    }

    table
}

fn thunk_run(
    memory: &[u8],
    first: u32,
    width: usize,
    bounds: &Range<usize>,
    starts: &BTreeSet<u32>,
    budget: &mut usize,
) -> BTreeSet<u32> {
    let mut slots = BTreeSet::new();
    let mut at = first as usize;
    while *budget > 0 && bounds.contains(&at) {
        let (Some(value), Ok(slot)) = (read_pointer(memory, at, width), u32::try_from(at)) else {
            break;
        };
        if value == 0 || (slot != first && starts.contains(&slot)) {
            break;
        }

        *budget -= 1;
        slots.insert(slot);
        at = at.saturating_add(width);
    }
    slots
}

#[derive(Default)]
pub(super) struct DescriptorTable {
    pub(super) kept: Vec<u8>,
    pub(super) rejected: Vec<Rejected>,
    pub(super) stub_slots: BTreeSet<u32>,
}

pub(super) struct Rejected {
    first_thunk: u32,
    named: bool,
}

#[derive(Default)]
pub(super) struct OrphanScan {
    pub(super) tables: Vec<Vec<u8>>,
    pub(super) truncated: bool,
}

pub(super) fn rescan_rejected(
    image: &PeImage<'_>,
    observed_base: usize,
    exports: &ExportIndex,
    rejected: &[Rejected],
    referenced: &BTreeMap<u32, Reference>,
    plan: &mut ImportPlan,
) {
    let memory = image.bytes();
    let kind = image.model().kind;
    let width = kind.pointer_width();

    for descriptor in rejected.iter().filter(|descriptor| descriptor.named) {
        let start = descriptor.first_thunk as usize;
        let slots = count_until_zero(memory, start, width, MAX_IMPORTS);
        if slots == 0 {
            continue;
        }

        let scan = ImportScan {
            start,
            end: start + slots * width,
            source: ImportSource::Attested,
        };
        scan_import_range(memory, observed_base, kind, exports, scan, referenced, plan);
    }
}

pub(super) fn read_descriptors(
    image: &PeImage<'_>,
    exports: &ExportIndex,
    stub: &[Range<usize>],
) -> DescriptorTable {
    let memory = image.bytes();
    let model = image.model();
    let mut table = DescriptorTable::default();
    let mut budget = MAX_IMPORTS;

    let starts: BTreeSet<u32> = image
        .import_descriptors()
        .map(|descriptor| descriptor.iat)
        .collect();
    let mut stub_budget = MAX_IMPORTS;
    for descriptor in image.import_descriptors() {
        let in_stub = stub
            .iter()
            .find(|range| range.contains(&(descriptor.iat as usize)));
        if let Some(range) = in_stub {
            let width = model.kind.pointer_width();
            let slots = thunk_run(
                memory,
                descriptor.iat,
                width,
                range,
                &starts,
                &mut stub_budget,
            );
            table.stub_slots.extend(slots);
            continue;
        }

        let named = read_printable_name(memory, descriptor.name as usize).is_some();
        let valid =
            thunk_table_length(memory, model.kind, exports, &descriptor, &mut budget).is_some();
        if !named || !valid {
            table.rejected.push(Rejected {
                first_thunk: descriptor.iat,
                named,
            });
            continue;
        }

        table
            .kept
            .extend(descriptor.raw(memory).unwrap_or_default());
    }

    table
}

fn thunk_table_length(
    memory: &[u8],
    kind: PeKind,
    exports: &ExportIndex,
    descriptor: &ImportDescriptor,
    budget: &mut usize,
) -> Option<usize> {
    let iat_only = descriptor.lookup == 0;
    let table = match iat_only {
        true => descriptor.iat,
        false => descriptor.lookup,
    } as usize;
    let width = kind.pointer_width();

    for index in 0..*budget {
        let offset = table.checked_add(index.saturating_mul(width))?;
        let value = read_pointer(memory, offset, width)?;
        *budget = budget.saturating_sub(1);

        if value == 0 {
            return (index > 0).then_some(index);
        }

        if value as u64 & kind.ordinal_flag() == 0 {
            read_printable_name(memory, value.checked_add(HINT_SIZE)?)?;
        } else if iat_only && exports.covers(value) {
            return None;
        }
    }

    None
}

pub(super) fn scan_for_orphaned_descriptors(
    image: &PeImage<'_>,
    exports: &ExportIndex,
    stub: &[Range<usize>],
) -> OrphanScan {
    let memory = image.bytes();
    let model = image.model();
    let mut found = OrphanScan::default();
    let mut thunks_left = MAX_ORPHAN_SCAN_THUNKS;

    for section in &model.sections {
        if !section.is_data() {
            continue;
        }

        let range = section.range_in(memory);
        let mut offset = range.start;

        while offset.saturating_add(IMPORT_DESCRIPTOR_SIZE) <= range.end {
            if thunks_left == 0 {
                found.truncated = true;
                return found;
            }

            if stub.iter().any(|range| range.contains(&offset)) {
                offset = offset.saturating_add(DESCRIPTOR_SCAN_STEP);
                continue;
            }

            let granted = MAX_IMPORTS.min(thunks_left);
            let mut budget = granted;
            let table = try_descriptor_array(memory, model.kind, exports, offset, &mut budget);
            thunks_left = thunks_left.saturating_sub(granted.saturating_sub(budget));

            let step = match table {
                Some(table) => {
                    let length = table.len();
                    found.tables.push(table);
                    length
                }
                None => DESCRIPTOR_SCAN_STEP,
            };
            if found.tables.len() > 1 {
                return found;
            }

            offset = offset.saturating_add(step);
        }
    }

    found
}

fn try_descriptor_array(
    memory: &[u8],
    kind: PeKind,
    exports: &ExportIndex,
    start: usize,
    budget: &mut usize,
) -> Option<Vec<u8>> {
    let mut descriptors = Vec::new();

    for index in 0..MAX_IMPORT_DESCRIPTORS {
        let at = start.checked_add(index.checked_mul(IMPORT_DESCRIPTOR_SIZE)?)?;
        let descriptor = ImportDescriptor::read(memory, at)?;
        let raw = descriptor.raw(memory)?;

        if raw.iter().all(|byte| *byte == 0) {
            break;
        }

        if descriptor.ends_table() {
            return None;
        }

        read_printable_name(memory, descriptor.name as usize)?;
        thunk_table_length(memory, kind, exports, &descriptor, budget)?;
        descriptors.extend_from_slice(raw);
    }

    (!descriptors.is_empty()).then_some(descriptors)
}
