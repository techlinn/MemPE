use iced_x86::Instruction;

use super::emulator::{Cpu, RSP};

pub(super) enum Moment<'i> {
    Fetch,
    Decoded(&'i Instruction),
    Stepped(&'i Instruction, u64),
}

pub(super) enum Next<T> {
    Go,
    Again,
    Stop(T),
}

pub(super) enum Halt {
    Unfetchable,
    Faulted(Instruction),
    Exhausted,
}

pub(super) fn again_or_stop<T>(answered: Option<()>) -> Next<Option<T>> {
    match answered {
        Some(()) => Next::Again,
        None => Next::Stop(None),
    }
}

impl<'a> Cpu<'a> {
    pub(super) fn drive<T>(
        &mut self,
        budget: usize,
        mut watch: impl FnMut(&mut Self, Moment<'_>) -> Next<T>,
    ) -> Result<T, Halt> {
        for _ in 0..budget {
            match watch(self, Moment::Fetch) {
                Next::Go => {}
                Next::Again => continue,
                Next::Stop(found) => return Ok(found),
            }

            let insn = self.fetch().ok_or(Halt::Unfetchable)?;
            match watch(self, Moment::Decoded(&insn)) {
                Next::Go => {}
                Next::Again => continue,
                Next::Stop(found) => return Ok(found),
            }

            let sp = self.gpr[RSP];
            self.step(&insn).ok_or(Halt::Faulted(insn))?;
            if let Next::Stop(found) = watch(self, Moment::Stepped(&insn, sp)) {
                return Ok(found);
            }
        }

        Err(Halt::Exhausted)
    }
}
