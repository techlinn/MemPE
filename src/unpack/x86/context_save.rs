use iced_x86::{Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

use super::emulator::{Cpu, RSP, gpr_count};
use crate::pe::process_memory::ProcessMemory;

const SAVE_STEPS: usize = 4096;
const RETURN_STEPS: usize = 500_000;
const GENERAL: [Register; 15] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::RBX,
    Register::RBP,
    Register::RSI,
    Register::RDI,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

const BY_NUMBER: [Register; 16] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::RBX,
    Register::RSP,
    Register::RBP,
    Register::RSI,
    Register::RDI,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

struct EarlyCall {
    slot: u64,
    back: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    Machine,
    Code,
    Api, // an import's thunk or stub
    Unknown,
}

pub(crate) fn saves_context(image: &[u8], base: u64, bits: u32, start: u64) -> bool {
    entry_kind(image, base, bits, start, None) == EntryKind::Machine
}

// vm entries save flags and registers first
pub(crate) fn entry_kind<'a>(
    image: &'a [u8],
    base: u64,
    bits: u32,
    start: u64,
    outside: Option<&'a ProcessMemory<'a>>,
) -> EntryKind {
    let Some(mut cpu) = Cpu::new_exec(image, base, bits) else {
        return EntryKind::Unknown;
    };
    cpu.outside = outside;
    let program = cpu.poison_registers(0);
    cpu.rip = start;

    let general = &GENERAL[..gpr_count(bits) - 1];
    let mut factory = InstructionInfoFactory::new();
    let mut flags_saved = false;
    let mut saved: Vec<Register> = Vec::new();
    let mut changed: Vec<Register> = vec![Register::RSP];
    let width = (bits / 8) as usize;
    let mut early: Option<EarlyCall> = None;

    for _ in 0..SAVE_STEPS {
        let came_back = early.as_ref().is_some_and(|call| {
            cpu.rip == call.back && cpu.gpr[RSP] == call.slot.wrapping_add(width as u64)
        });
        if came_back {
            return EntryKind::Code;
        }
        if !cpu.in_image(cpu.rip) {
            let back = cpu
                .mem(cpu.gpr[RSP], width)
                .filter(|back| cpu.in_image(*back));
            let Some(back) = back else {
                let through_program = (0..gpr_count(bits))
                    .filter(|index| *index != RSP)
                    .any(|index| program[index] == cpu.rip && !changed.contains(&BY_NUMBER[index]));
                return match through_program {
                    true => EntryKind::Code,
                    false => EntryKind::Api,
                };
            };
            let Some(cleanup) = api_cleanup(&cpu, bits) else {
                return EntryKind::Unknown;
            };
            cpu.gpr[RSP] = cpu.gpr[RSP].wrapping_add(width as u64 + cleanup);
            cpu.rip = back;
            changed.push(Register::RAX);
            continue;
        }
        let Some(insn) = cpu.fetch() else {
            return EntryKind::Unknown;
        };
        if !flags_saved && early.is_none() && insn.mnemonic() == Mnemonic::Call {
            early = Some(EarlyCall {
                slot: cpu.gpr[RSP].wrapping_sub(width as u64),
                back: insn.next_ip(),
            });
        }
        match insn.mnemonic() {
            Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq => flags_saved = true,
            Mnemonic::Pushad => saved.extend_from_slice(general),
            _ if !flags_saved && insn.rflags_modified() != 0 => return EntryKind::Code,
            _ if !flags_saved && insn.rflags_read() != 0 => return EntryKind::Code,
            _ => {}
        }
        saved.extend(stored_register(&insn, bits));

        let written: Vec<Register> = factory
            .info(&insn)
            .used_registers()
            .iter()
            .filter(|used| writes(used.access()))
            .map(|used| used.register().full_register())
            .collect();
        let lost = written.iter().any(|register| {
            let other = !register.is_gpr() && !matches!(register, Register::RIP | Register::EIP);
            other || (general.contains(register) && !saved.contains(register))
        });
        if lost {
            return EntryKind::Code;
        }
        if cpu.step(&insn).is_none() {
            let through_program = [insn.memory_base(), insn.memory_index()]
                .into_iter()
                .filter(|register| register.is_gpr())
                .any(|register| !changed.contains(&register.full_register()));
            return match through_program {
                true => EntryKind::Code,
                false => EntryKind::Unknown,
            };
        }
        changed.extend(written);

        if flags_saved && general.iter().all(|register| saved.contains(register)) {
            return match early.is_some_and(|call| comes_back(&mut cpu, &call, width)) {
                true => EntryKind::Code,
                false => EntryKind::Machine,
            };
        }
    }

    EntryKind::Unknown
}

// packers enter machines with a call used as a push
pub(crate) fn call_returns<'a>(
    image: &'a [u8],
    base: u64,
    bits: u32,
    site: u64,
    outside: Option<&'a ProcessMemory<'a>>,
) -> bool {
    let Some(mut cpu) = Cpu::new_exec(image, base, bits) else {
        return false;
    };
    cpu.outside = outside;
    cpu.poison_registers(0);
    cpu.rip = site;

    let Some(call) = cpu.fetch().filter(|insn| insn.mnemonic() == Mnemonic::Call) else {
        return false;
    };
    let width = (bits / 8) as usize;
    let pushed = EarlyCall {
        slot: cpu.gpr[RSP].wrapping_sub(width as u64),
        back: call.next_ip(),
    };
    comes_back(&mut cpu, &pushed, width)
}

fn comes_back(cpu: &mut Cpu<'_>, call: &EarlyCall, width: usize) -> bool {
    for _ in 0..RETURN_STEPS {
        if cpu.rip == call.back {
            return cpu.gpr[RSP] == call.slot.wrapping_add(width as u64);
        }
        if !cpu.in_image(cpu.rip) {
            let Some(back) = cpu
                .mem(cpu.gpr[RSP], width)
                .filter(|back| cpu.in_image(*back))
            else {
                return false;
            };
            let Some(cleanup) = api_cleanup(cpu, cpu.bits) else {
                return false;
            };
            cpu.gpr[RSP] = cpu.gpr[RSP].wrapping_add(width as u64 + cleanup);
            cpu.rip = back;
            continue;
        }
        let Some(insn) = cpu.fetch() else {
            return false;
        };
        if cpu.step(&insn).is_none() {
            return false;
        }
    }
    false
}

// stdcall apis pop their args; unknown fails closed
fn api_cleanup(cpu: &Cpu<'_>, bits: u32) -> Option<u64> {
    match bits {
        64 => Some(0),
        _ => cpu.stdcall_cleanup(cpu.rip),
    }
}

fn writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

// a mutated prolog trades its pushes for movs
fn stored_register(insn: &Instruction, bits: u32) -> Option<Register> {
    let register = match (insn.mnemonic(), insn.op0_kind()) {
        (Mnemonic::Push, OpKind::Register) => insn.op0_register(),
        (Mnemonic::Mov | Mnemonic::Xchg, OpKind::Memory) if insn.op1_kind() == OpKind::Register => {
            insn.op1_register()
        }
        (Mnemonic::Xchg, OpKind::Register) if insn.op1_kind() == OpKind::Memory => {
            insn.op0_register()
        }
        _ => return None,
    };

    (register.size() == (bits / 8) as usize).then(|| register.full_register())
}
