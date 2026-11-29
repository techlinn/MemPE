pub(crate) const MAX_INSTRUCTION: usize = 15; // the cpu faults on anything longer
pub(crate) const CALL_REL32: u8 = 0xE8;
pub(crate) const JUMP_REL32: u8 = 0xE9;
pub(crate) const JUMP_REL8: u8 = 0xEB;
pub(crate) const GROUP_FF: u8 = 0xFF; // inc, dec, call, jmp, push through r/m
pub(crate) const INT3: u8 = 0xCC;
pub(crate) const NOP: u8 = 0x90;
pub(crate) const RET: u8 = 0xC3;
pub(crate) const PUSH_REG: u8 = 0x50; // plus the register number
pub(crate) const POP_REG: u8 = 0x58; // plus the register number
pub(crate) const PUSH_IMM32: u8 = 0x68;
pub(crate) const PUSHF: u8 = 0x9C;
pub(crate) const MOV_STORE: u8 = 0x89; // mov r/m, r
pub(crate) const MOV_LOAD: u8 = 0x8B; // mov r, r/m
pub(crate) const MOV_IMM_RM: u8 = 0xC7; // mov r/m, imm32
pub(crate) const MOV_EAX_MOFFS32: u8 = 0xA1;
pub(crate) const MOV_MOFFS32_EAX: u8 = 0xA3;
pub(crate) const MOV_REG_IMM32: u8 = 0xB8; // plus the register number
pub(crate) const LEA: u8 = 0x8D;
pub(crate) const REX_W: u8 = 0x48;
pub(crate) const REX_WR: u8 = 0x4C;
pub(crate) const MODRM_DISP32: u8 = 0x05; // mod 00 rm 101: address only, rip-relative on x64
pub(crate) const MODRM_DISP32_MASK: u8 = 0xC7; // the mod and rm fields
pub(crate) const CALL_MODRM: u8 = 0x15; // ff /2 through [disp32]
pub(crate) const JUMP_MODRM: u8 = 0x25; // ff /4 through [disp32]
pub(crate) const INDIRECT_LEN: usize = 6; // ff, modrm, disp32

// intel's recommended nops, one per length
const NOPS: [&[u8]; 9] = [
    &[0x90],
    &[0x66, 0x90],
    &[0x0F, 0x1F, 0x00],
    &[0x0F, 0x1F, 0x40, 0x00],
    &[0x0F, 0x1F, 0x44, 0x00, 0x00],
    &[0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00],
    &[0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00],
    &[0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
    &[0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
];

pub(crate) fn intel_nop(length: usize) -> &'static [u8] {
    length
        .checked_sub(1)
        .and_then(|index| NOPS.get(index))
        .copied()
        .unwrap_or_default()
}

pub(crate) fn nop_fill(bytes: &mut [u8]) {
    let mut at = 0;
    while at < bytes.len() {
        let nop = NOPS[(bytes.len() - at).min(NOPS.len()) - 1];
        bytes[at..at + nop.len()].copy_from_slice(nop);
        at += nop.len();
    }
}
