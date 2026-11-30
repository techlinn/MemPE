use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Memory::{MEM_COMMIT, PAGE_PROTECTION_FLAGS};

use super::remote_memory::{
    allow_execute, grants_execute, is_read_execute, protect, read_execute, without_execute,
};
use crate::pe::PAGE_SIZE;
use crate::process::{MAX_REGIONS, MemoryRegion, query_region, walk_regions};

const MAX_STUB: usize = 0x40; // pecompact entry stub

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stripped {
    wanted: PAGE_PROTECTION_FLAGS,
    left: PAGE_PROTECTION_FLAGS,
}

struct Hole {
    pages: Range<usize>,
    stub: Range<usize>,
    protections: Vec<(usize, PAGE_PROTECTION_FLAGS)>,
    stepping: bool,
}

impl Hole {
    fn set(
        &self,
        process: HANDLE,
        change: impl Fn(PAGE_PROTECTION_FLAGS) -> PAGE_PROTECTION_FLAGS,
    ) -> bool {
        self.protections.iter().all(|(page, protection)| {
            protect(process, *page, PAGE_SIZE, change(*protection)).is_some()
        })
    }
}

pub(super) enum HoleWrite {
    StubPatched,
    Closed,
}

pub(super) struct Trap {
    code: Vec<Range<usize>>,
    stripped: BTreeMap<usize, Stripped>,
    hole: Option<Hole>,
    armed: bool,
    executable_since: BTreeSet<usize>,
}

impl Trap {
    pub(super) fn new(base: usize, code: &[Range<usize>]) -> Self {
        Self {
            code: code
                .iter()
                .map(|range| {
                    (base + range.start).next_multiple_of(PAGE_SIZE)
                        ..(base + range.end) & !(PAGE_SIZE - 1)
                })
                .filter(|pages| !pages.is_empty())
                .collect(),
            stripped: BTreeMap::new(),
            hole: None,
            armed: false,
            executable_since: BTreeSet::new(),
        }
    }

    pub(super) fn open_hole(&mut self, process: HANDLE, stub: usize) -> bool {
        let pages = stub & !(PAGE_SIZE - 1)..(stub + MAX_STUB).next_multiple_of(PAGE_SIZE);
        let protections: Option<Vec<_>> = pages
            .clone()
            .step_by(PAGE_SIZE)
            .map(|page| {
                let found =
                    query_region(process, page).filter(|found| found.state == MEM_COMMIT.0)?;
                Some((page, PAGE_PROTECTION_FLAGS(found.protect)))
            })
            .collect();
        let Some(protections) = protections else {
            return false;
        };

        let hole = Hole {
            pages: pages.clone(),
            stub: stub..stub + MAX_STUB,
            protections,
            stepping: false,
        };
        if !hole.set(process, read_execute) {
            return false;
        }
        self.executable_since.extend(pages.step_by(PAGE_SIZE));
        self.hole = Some(hole);
        true
    }

    pub(super) fn hole_written(&mut self, process: HANDLE, at: usize) -> Option<HoleWrite> {
        let hole = self.hole.as_mut().filter(|hole| hole.pages.contains(&at))?;
        hole.set(process, |protection| protection);

        if hole.stub.contains(&at) {
            hole.stepping = true;
            return Some(HoleWrite::StubPatched);
        }
        self.hole = None;
        Some(HoleWrite::Closed)
    }

    pub(super) fn stepped(&mut self, process: HANDLE) -> bool {
        let Some(hole) = self.hole.as_mut().filter(|hole| hole.stepping) else {
            return false;
        };

        hole.stepping = false;
        hole.set(process, read_execute);
        true
    }

    pub(super) fn ranges(&self) -> &[Range<usize>] {
        &self.code
    }

    pub(super) fn next_trapped(&self, address: usize) -> usize {
        self.code
            .iter()
            .map(|range| range.start)
            .filter(|start| *start > address)
            .min()
            .unwrap_or(usize::MAX)
    }

    pub(super) fn covers(&self, address: usize) -> bool {
        self.code.iter().any(|range| range.contains(&address))
    }

    pub(super) fn open(&mut self, process: HANDLE, pages: Range<usize>) {
        self.code = self
            .code
            .iter()
            .flat_map(|range| {
                [
                    range.start..range.end.min(pages.start),
                    range.start.max(pages.end)..range.end,
                ]
            })
            .filter(|range| !range.is_empty())
            .collect();

        for page in pages.step_by(PAGE_SIZE) {
            allow_execute(process, page, page + PAGE_SIZE);
        }
    }

    pub(super) fn arm(&mut self, process: HANDLE) {
        for index in 0..self.code.len() {
            let range = self.code[index].clone();
            let mut at = range.start;

            for _region in 0..MAX_REGIONS {
                let Some(found) = query_region(process, at).filter(|_| at < range.end) else {
                    break;
                };
                at = self.arm_run(process, &found, at..found.end().min(range.end));
            }
        }
        self.armed = true;
    }

    fn arm_run(&mut self, process: HANDLE, found: &MemoryRegion, run: Range<usize>) -> usize {
        let protection = PAGE_PROTECTION_FLAGS(found.protect);
        let hole = self.hole.as_ref().map(|hole| &hole.pages);
        let pages = piece(run, hole);
        let in_hole = hole.is_some_and(|hole| hole.contains(&pages.start));
        let held = in_hole && is_read_execute(protection);
        let stepping = self.hole.as_ref().is_some_and(|hole| hole.stepping);
        if in_hole && !held && !stepping {
            self.hole = None;
        }

        let left = without_execute(protection);
        let strippable = !held && found.state == MEM_COMMIT.0 && grants_execute(protection);
        if strippable && protect(process, pages.start, pages.len(), left).is_some() {
            let stripped = Stripped {
                wanted: protection,
                left,
            };
            self.record_stripped(pages.clone(), stripped);
        }

        pages.end
    }

    fn record_stripped(&mut self, pages: Range<usize>, stripped: Stripped) {
        for page in pages.clone().step_by(PAGE_SIZE) {
            self.stripped.insert(page, stripped);
        }
        if self.armed {
            self.executable_since.extend(pages.step_by(PAGE_SIZE));
        }
    }

    pub(super) fn could_have_run(&self, address: usize) -> bool {
        self.executable_since
            .contains(&(address & !(PAGE_SIZE - 1)))
    }

    pub(super) fn release(&self, process: HANDLE) {
        if let Some(hole) = &self.hole {
            hole.set(process, |protection| protection);
        }

        let mut pages = self.stripped.iter().peekable();
        while let Some((&start, &stripped)) = pages.next() {
            let mut end = start + PAGE_SIZE;
            while pages
                .next_if(|(next, same)| **next == end && **same == stripped)
                .is_some()
            {
                end += PAGE_SIZE;
            }
            restore(process, start..end, stripped);
        }
    }
}

fn piece(run: Range<usize>, hole: Option<&Range<usize>>) -> Range<usize> {
    let end = match hole {
        Some(hole) if hole.contains(&run.start) => hole.end,
        Some(hole) if run.start < hole.start => hole.start,
        _ => run.end,
    };

    run.start..end.min(run.end)
}

fn restore(process: HANDLE, pages: Range<usize>, stripped: Stripped) {
    for found in walk_regions(process, pages.start).take_while(|found| found.base < pages.end) {
        let run = found.base.max(pages.start)..found.end().min(pages.end);
        if PAGE_PROTECTION_FLAGS(found.protect) == stripped.left {
            let _ = protect(process, run.start, run.len(), stripped.wanted);
        }
    }
}
