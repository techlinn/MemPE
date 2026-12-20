use std::ops::Range;

use super::without;
use crate::pe::PeModel;
use crate::unpack::tables::runtime_functions;
use crate::unpack::x86::branches::{CALL_REL32, JUMP_REL32, REL32_LEN, rel32_sites, rel32_target};
use crate::unpack::x86::opcodes::{INT3, RET};

const FUNCTION_ALIGN: usize = 16; // msvc x64 function start alignment

// program code with vmp's freed x64 function bodies cut out, and those bodies as stub parking
pub(super) struct FreedCode {
    pub(super) live: Vec<Range<usize>>,
    pub(super) parking: Vec<Range<usize>>,
}

impl FreedCode {
    pub(super) fn find(
        bytes: &[u8],
        model: &PeModel,
        program: &[Range<usize>],
        code: &[Range<usize>],
    ) -> Self {
        let freed = freed_bodies(bytes, model, program);
        let live = code
            .iter()
            .flat_map(|range| without(range, &freed))
            .collect();

        let mut parking = freed;
        parking.extend(freed_leaves(bytes, model, program));
        Self { live, parking }
    }
}

// vmp moves a protected x64 function out and reuses the body behind the entry jump
fn freed_bodies(bytes: &[u8], model: &PeModel, program: &[Range<usize>]) -> Vec<Range<usize>> {
    let moved_out = |begin: usize| {
        bytes.get(begin) == Some(&JUMP_REL32)
            && rel32_target(bytes, begin)
                .is_some_and(|target| !program.iter().any(|range| range.contains(&target)))
    };
    let mut freed: Vec<Range<usize>> = runtime_functions(bytes, model)
        .into_iter()
        .filter(|function| moved_out(function.begin))
        .map(|function| function.begin + REL32_LEN..function.end)
        .collect();
    freed.sort_by_key(|range| range.start);
    freed
}

// a leaf has no unwind entry and makes no calls, so a branch out of the program there is vmp's
fn freed_leaves(bytes: &[u8], model: &PeModel, program: &[Range<usize>]) -> Vec<Range<usize>> {
    let mut functions: Vec<Range<usize>> = runtime_functions(bytes, model)
        .into_iter()
        .map(|function| function.begin..function.end)
        .collect();
    functions.sort_by_key(|function| function.start);
    if functions.is_empty() {
        return Vec::new();
    }
    let in_program = |at: usize| program.iter().find(|range| range.contains(&at));
    let after = |at: usize| functions.partition_point(|function| function.start <= at);
    let unwound = |at: usize| {
        let before = after(at).checked_sub(1);
        before.is_some_and(|index| functions[index].contains(&at))
    };

    rel32_sites(bytes, program, &[CALL_REL32, JUMP_REL32])
        .filter(|(at, _)| function_start(bytes, *at))
        .filter(|(at, target)| !unwound(*at) && in_program(*target).is_none())
        .filter_map(|(at, _)| {
            let next = functions.get(after(at)).map(|function| function.start);
            let end = next.or_else(|| in_program(at).map(|range| range.end))?;
            Some(at + REL32_LEN..end)
        })
        .collect()
}

fn function_start(bytes: &[u8], at: usize) -> bool {
    at.is_multiple_of(FUNCTION_ALIGN)
        && at
            .checked_sub(1)
            .and_then(|before| bytes.get(before))
            .is_some_and(|byte| matches!(*byte, INT3 | RET))
}
