use iced_x86::{Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

use super::emulator::{Cpu, gpr_count};

const SAVE_STEPS: usize = 256;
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

// a virtual machine entered from any point in the program must hand back everything the program had: it saves
// the flags before its own code changes them, and each general register before it overwrites it
pub(crate) fn saves_context(image: &[u8], base: u64, bits: u32, start: u64) -> bool {
    let Some(mut cpu) = Cpu::new_exec(image, base, bits) else {
        return false;
    };
    cpu.poison_registers(0);
    cpu.rip = start;

    let general = &GENERAL[..gpr_count(bits) - 1]; // all but the stack pointer
    let mut factory = InstructionInfoFactory::new();
    let mut flags_saved = false;
    let mut saved: Vec<Register> = Vec::new();

    for _ in 0..SAVE_STEPS {
        let Some(insn) = cpu.fetch() else {
            return false;
        };
        match insn.mnemonic() {
            Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq => flags_saved = true,
            Mnemonic::Pushad => saved.extend_from_slice(general), // all eight in one
            _ if !flags_saved && insn.rflags_modified() != 0 => return false,
            _ => {}
        }
        saved.extend(stored_register(&insn, bits));

        let lost = factory
            .info(&insn)
            .used_registers()
            .iter()
            .filter(|used| writes(used.access()))
            .map(|used| used.register().full_register())
            .any(|register| general.contains(&register) && !saved.contains(&register));
        if lost || cpu.step(&insn).is_none() {
            return false;
        }

        if flags_saved && general.iter().all(|register| saved.contains(register)) {
            return true;
        }
    }

    false
}

fn writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

// a push, or a store of the whole register (a mutated prolog trades its pushes for movs)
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
