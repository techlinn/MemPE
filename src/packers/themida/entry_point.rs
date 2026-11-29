use std::collections::{BTreeSet, HashMap};
use std::ops::Range;

use super::{Functions, Packed, jumps_into};
use crate::packers::oreans::opens_section_or_follows_padding;
use crate::pe::bytes::{read_pointer, write_u32};
use crate::pe::{DLL_PROCESS_ATTACH, PeKind};
use crate::unpack::tables::unique;
use crate::unpack::x86::branches::{CALL_REL32, JUMP_REL32, rel32_sites};
use crate::unpack::x86::compiler_entry::{compiler_entry, msvc_startup_stub, sets_cookie};
use crate::unpack::x86::{Landing, WrapperLeadsTo};
use crate::unpack::{PackerReport, Part};

const MAX_ENTRY_CANDIDATES: usize = 64;
const MAX_STORED_POINTERS: usize = 16;
const STARTUP_LANDINGS: usize = 2; // cookie call, then main jmp

pub(super) fn restore(
    restored: &mut [u8],
    packed: &Packed<'_>,
    report: &mut PackerReport,
) -> Option<usize> {
    let model = packed.model();
    let mut search = Search {
        packed,
        landings: HashMap::new(),
    };
    let compiled = compiler_entry(restored, model, &packed.code, packed.origin.base);
    let stored = compiled
        .is_none()
        .then(|| stored_entry(restored, packed))
        .flatten();
    let obfuscated = match compiled {
        Some(_) => None,
        None => search.obfuscated_entry(stored, report),
    };
    let launched = packed.origin.launch_entry(&packed.code);
    let entry = compiled.or(obfuscated).or(launched).or(stored);

    let written = entry
        .and_then(|entry| u32::try_from(entry).ok())
        .is_some_and(|entry| write_u32(restored, model.entry_point_offset, entry).is_ok());
    let entry = entry.filter(|_| written);
    let rebuilt = obfuscated
        .filter(|_| written)
        .and_then(|at| search.msvc_startup(restored, at));

    let found_by = match (compiled, obfuscated, launched) {
        (Some(_), _, _) => "compiler_startup",
        (None, Some(_), _) => "vm_jump_fits",
        (None, None, Some(_)) => "first_program_code",
        (None, None, None) => "kept_uncalled_address",
    };
    match (entry, obfuscated, rebuilt) {
        (None, _, _) => report.failed_with(Part::EntryPoint, "no_candidate"),
        (Some(at), None, _) => {
            report.inferred(Part::EntryPoint, found_by);
            if jumps_into(restored, at, &packed.layout.engine) {
                report.lost_with(Part::EntryCode, "jumps_into_packer");
            }
        }
        (Some(_), Some(_), Some(())) => {
            report.inferred(Part::EntryPoint, found_by);
            report.inferred(Part::EntryCode, "msvc_startup_from_vm");
        }
        (Some(at), Some(_), None) => {
            report.inferred(Part::EntryPoint, found_by);
            report.lost_with(Part::EntryCode, "virtualized");
            if let Some(reached) = search.where_entry_leads(at) {
                report.fact("entry_leads_to", reached);
            }
        }
    }

    entry
}

struct Search<'a> {
    packed: &'a Packed<'a>,
    landings: HashMap<(usize, usize), Option<Vec<Landing>>>, // by entry and landings wanted
}

impl Search<'_> {
    fn obfuscated_entry(
        &mut self,
        stored: Option<usize>,
        report: &mut PackerReport,
    ) -> Option<usize> {
        let packed = self.packed;
        let bytes = packed.image.bytes();
        let runner = packed.runner();
        let engine = packed.va(&packed.layout.engine);
        let enters_vm = |at: &usize| {
            runner.destination(runner.base + *at as u64, &engine)
                == Some(WrapperLeadsTo::VirtualMachine)
        };

        let jumps = packed
            .code
            .iter()
            .flat_map(|range| range.clone())
            .filter(|at| {
                opens_section_or_follows_padding(bytes, &packed.code, *at)
                    && jumps_into(bytes, *at, &packed.layout.engine)
            });

        let candidates: Vec<usize> = jumps.take(MAX_ENTRY_CANDIDATES + 1).collect();
        if candidates.len() > MAX_ENTRY_CANDIDATES {
            report.fact("entry_candidates_over", MAX_ENTRY_CANDIDATES);
            return None;
        }

        unique(candidates.into_iter().filter(enters_vm).filter(|at| {
            stored == Some(*at)
                || self.starts_msvc_runtime(*at)
                || self.lands_where_launch_stopped(*at)
        }))
    }

    fn where_entry_leads(&mut self, entry: usize) -> Option<String> {
        let base = self.packed.origin.base as u64;
        let landings = [STARTUP_LANDINGS, 1]
            .into_iter()
            .find_map(|wanted| self.first_landings(entry, wanted))?;

        let reached: Vec<String> = landings
            .iter()
            .filter_map(|landing| landing.address.checked_sub(base))
            .map(|rva| format!("{rva:#x}"))
            .collect();
        Some(reached.join(","))
    }

    // the vm hands over where the live process first ran program code
    fn lands_where_launch_stopped(&mut self, entry: usize) -> bool {
        let Some(start) = self.packed.origin.program_start else {
            return false;
        };
        let base = self.packed.origin.base as u64;

        self.first_landings(entry, 1)
            .and_then(|landings| landings.first().map(|landing| landing.address))
            .is_some_and(|landing| landing == base + start as u64)
    }

    fn starts_msvc_runtime(&mut self, entry: usize) -> bool {
        let packed = self.packed;
        let base = packed.origin.base as u64;
        let x64 = packed.kind() == PeKind::Pe32Plus;

        self.first_landings(entry, 1)
            .and_then(|landings| landings.first().map(|landing| landing.address))
            .and_then(|cookie| usize::try_from(cookie.checked_sub(base)?).ok())
            .is_some_and(|cookie| sets_cookie(packed.image.bytes(), cookie, x64))
    }

    fn first_landings(&mut self, entry: usize, wanted: usize) -> Option<Vec<Landing>> {
        let longer = self
            .landings
            .get(&(entry, STARTUP_LANDINGS))
            .filter(|_| wanted < STARTUP_LANDINGS);
        if let Some(Some(longer)) = longer {
            return Some(longer[..wanted].to_vec());
        }
        if let Some(landings) = self.landings.get(&(entry, wanted)) {
            return landings.clone();
        }

        let packed = self.packed;
        let runner = packed.runner();
        let native: Vec<Range<u64>> = packed.code.iter().map(|range| packed.va(range)).collect();
        let loader_call = [runner.base, DLL_PROCESS_ATTACH, 0]; // how windows calls a dll's entry
        let arguments = match packed.model().is_dll {
            true => &loader_call[..],
            false => &[],
        };
        let landings =
            runner.native_landings(runner.base + entry as u64, arguments, &native, &|found| {
                found.len() == wanted
            });
        self.landings.insert((entry, wanted), landings.clone());
        landings
    }

    fn msvc_startup(&mut self, restored: &mut [u8], entry: usize) -> Option<()> {
        let packed = self.packed;
        let base = packed.origin.base as u64;
        let landings = self.first_landings(entry, STARTUP_LANDINGS)?;
        let [cookie, main] = landings[..] else {
            return None;
        };
        let x64 = packed.kind() == PeKind::Pe32Plus;
        let dll = packed.model().is_dll;
        let calls_main = dll && !x64; // the x86 dll stub calls dllmain_dispatch, the others jump
        if cookie.balanced || main.balanced == calls_main {
            return None;
        }
        let cookie = usize::try_from(cookie.address.checked_sub(base)?).ok()?;
        let main = usize::try_from(main.address.checked_sub(base)?).ok()?;

        sets_cookie(restored, cookie, x64).then_some(())?;
        let stub = msvc_startup_stub(entry, cookie, main, x64, dll)?;

        let end = entry + stub.len();
        let overruns = Functions::read(restored, packed.model())
            .containing(entry)
            .is_some_and(|function| end > function.end);
        if overruns {
            return None;
        }

        restored.get_mut(entry..end)?.copy_from_slice(&stub);
        Some(())
    }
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
            return None; // chance hits in big x86 images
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
