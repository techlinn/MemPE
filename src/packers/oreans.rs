use std::ops::Range;

use crate::unpack::x86::opcodes::{INT3, NOP, RET};

const BEFORE_A_FUNCTION: [u8; 3] = [INT3, NOP, RET]; // padding, or the previous function's ret
const MOVES: [u8; 4] = [0x88, 0x89, 0x8A, 0x8B]; // mov r/m, r and mov r, r/m
const REGISTER_FORM: u8 = 0xC0; // modrm mod 11

// oreans tools patch whole functions
pub(super) fn opens_section_or_follows_padding(
    bytes: &[u8],
    code: &[Range<usize>],
    at: usize,
) -> bool {
    code.iter().any(|range| range.start == at)
        || at
            .checked_sub(1)
            .and_then(|before| bytes.get(before))
            .is_some_and(|before| BEFORE_A_FUNCTION.contains(before))
}

// marker filler: two-byte mov of a register onto itself
pub(super) fn same_register_move(bytes: &[u8], at: usize) -> bool {
    matches!(bytes.get(at..at + 2), Some(&[op, modrm])
        if MOVES.contains(&op) && modrm >= REGISTER_FORM && (modrm >> 3) & 7 == modrm & 7)
}
