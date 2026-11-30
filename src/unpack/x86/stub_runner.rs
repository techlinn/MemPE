use std::collections::{BTreeSet, HashSet};
use std::ops::Range;

use iced_x86::{FlowControl, Instruction, Mnemonic};

use super::branches::{fixed_address, is_near_immediate};
use super::emulator::{
    Cpu, Gpr, R8, R9, R10, R11, RAX, RBP, RCX, RDX, RSP, SEEDS, X64_ARGUMENTS, agreed, exec_bases,
    frame_mark, mask, overlaps,
};
use super::run_loop::{Moment, Next, again_or_stop};
use super::step_budget;
use crate::pe::process_memory::ProcessMemory;

const WRAPPER_BUDGET: usize = 1_000_000; // newer wrappers walk the whole export table
const TRAMPOLINE_BUDGET: usize = 200_000;
const VM_BUDGET: usize = 20_000_000;
const VIRTUALIZED_BUDGET: usize = 2_000_000;
const MAX_STUB_DATA: usize = 4_096;
const LOCALS_SPACE: u64 = 0x1000;
const MAX_API_CALLS: usize = 16;
const MAX_VM_API_CALLS: usize = 256;
const WRAPPED_ARGUMENTS: usize = 4;
const MAX_CALLEE_STEPS: usize = 4_096;
const MAX_CALL_DEPTH: usize = 1_024;
const API_RESULT: u64 = 1;
const API_CLOBBER: u64 = 0xC10B_BE4D;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WrapperLeadsTo {
    Api(u64),
    VirtualMachine,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Handover {
    Pushed,
    Register(Gpr),
}

#[derive(PartialEq, Eq)]
pub(crate) struct HiddenValue {
    pub(crate) handover: Handover,
    pub(crate) value: u64,
    pub(crate) data: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Landing {
    pub(crate) address: u64,
    pub(crate) balanced: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Argument {
    Callers(usize),
    Value(u64),
    Varies,
}

#[derive(Clone)]
pub(crate) struct WrappedCall {
    pub(crate) api: u64,
    pub(crate) arguments: Vec<Argument>,
}

#[derive(Clone, Copy)]
pub(crate) struct StubRunner<'a> {
    pub(crate) image: &'a [u8],
    pub(crate) base: u64,
    pub(crate) bits: u32,
    pub(crate) memory: &'a ProcessMemory<'a>,
}

impl StubRunner<'_> {
    pub(crate) fn destination(&self, start: u64, packer: &Range<u64>) -> Option<WrapperLeadsTo> {
        self.agreed(|cpu, seed| cpu.destination(start, packer, seed))
    }

    pub(crate) fn through_vm(&self, start: u64) -> Option<u64> {
        self.agreed(|cpu, seed| cpu.through_vm(start, seed))
    }

    pub(crate) fn virtualized_calls(
        &self,
        start: u64,
        packer: &Range<u64>,
    ) -> Option<BTreeSet<u64>> {
        self.agreed(|cpu, seed| cpu.virtualized_calls(start, packer, seed))
    }

    pub(crate) fn stub_value(&self, site: u64, length: u64) -> Option<HiddenValue> {
        let back = site.checked_add(length)?;
        self.agreed(|cpu, seed| cpu.stub_value(site, back, seed))
    }

    pub(crate) fn native_landings(
        &self,
        start: u64,
        arguments: &[u64],
        native: &[Range<u64>],
        enough: &dyn Fn(&[Landing]) -> bool,
    ) -> Option<Vec<Landing>> {
        self.agreed(|cpu, seed| cpu.landings(start, arguments, native, enough, seed))
    }

    pub(crate) fn trampoline_target(&self, start: u64, packer: &Range<u64>) -> Option<u64> {
        self.agreed(|cpu, seed| cpu.trampoline_target(start, packer, seed))
    }

    pub(crate) fn wrapped_call(&self, start: u64, back: u64) -> Option<WrappedCall> {
        let run = |cpu: &mut Cpu<'_>, seed| cpu.wrapped_call(start, back, seed);
        let mut runs = self.each_seed(&run);
        let mut wrapped = runs.next()??;
        for run in runs {
            let run = run?;
            if run.api != wrapped.api {
                return None;
            }
            for (argument, other) in wrapped.arguments.iter_mut().zip(run.arguments) {
                if *argument != other {
                    *argument = Argument::Varies;
                }
            }
        }
        Some(wrapped)
    }

    fn agreed<T: PartialEq>(&self, run: impl Fn(&mut Cpu<'_>, u64) -> Option<T>) -> Option<T> {
        agreed(self.each_seed(&run))
    }

    fn each_seed<'s, T: 's>(
        &'s self,
        run: &'s dyn Fn(&mut Cpu<'_>, u64) -> Option<T>,
    ) -> impl Iterator<Item = Option<T>> + 's {
        let taken = |range: &Range<u64>| {
            overlaps(range, self.base, self.image.len() as u64)
                || self
                    .memory
                    .overlaps(&(range.start as usize..range.end as usize))
        };

        let bases = exec_bases(self.bits, taken);
        bases.into_iter().flat_map(move |(stack, teb)| {
            SEEDS.into_iter().map(move |seed| {
                let mut cpu = Cpu::new_exec_at(self.image, self.base, self.bits, stack, teb);
                cpu.outside = Some(self.memory);
                run(&mut cpu, seed)
            })
        })
    }
}

impl Cpu<'_> {
    fn destination(
        &mut self,
        start: u64,
        packer: &Range<u64>,
        seed: u64,
    ) -> Option<WrapperLeadsTo> {
        let seeds = self.poison_registers(seed);
        let frame = self.gpr[RSP];
        let mut decoys = 0;
        self.rip = start;

        self.drive(WRAPPER_BUDGET, |cpu, moment| match moment {
            Moment::Fetch if !cpu.in_image(cpu.rip) => {
                if cpu.gpr[RSP] == frame {
                    return Next::Stop(
                        cpu.only_scratch_changed(&seeds)
                            .then_some(WrapperLeadsTo::Api(cpu.rip)),
                    );
                }

                decoys += 1;
                if decoys > MAX_API_CALLS {
                    return Next::Stop(None);
                }
                again_or_stop(cpu.skip_api_call(frame))
            }
            Moment::Decoded(insn) => {
                let spinlock = insn.has_lock_prefix() && insn.mnemonic() == Mnemonic::Cmpxchg;
                match spinlock && packer.contains(&insn.ip()) {
                    true => Next::Stop(Some(WrapperLeadsTo::VirtualMachine)),
                    false => Next::Go,
                }
            }
            _ => Next::Go,
        })
        .ok()
        .flatten()
    }

    fn wrapped_call(&mut self, start: u64, back: u64, seed: u64) -> Option<WrappedCall> {
        let width = u64::from(self.bits / 8);
        let seeds = self.poison_registers(seed);
        let frame = self.gpr[RSP].checked_sub(width)?;
        self.gpr[RSP] = frame;
        self.write_mem(frame, width as usize, back)?;

        let callers: Vec<u64> = match self.bits {
            64 => X64_ARGUMENTS.map(|reg| seeds[reg]).to_vec(),
            _ => (1..=WRAPPED_ARGUMENTS as u64)
                .map(|slot| frame_mark(seed, slot, self.bits))
                .collect(),
        };
        self.pass_call_arguments(frame, &callers)?;
        let argument = |value: u64| {
            let passed = |mark: &u64| *mark == value || mask(*mark, 4) == value;
            match callers.iter().position(passed) {
                Some(index) => Argument::Callers(index),
                None => Argument::Value(mask(value, width as usize)),
            }
        };

        let mut answered: Vec<(u64, u64, Vec<Argument>)> = Vec::new();
        self.rip = start;
        self.drive(VM_BUDGET, |cpu, moment| {
            if !matches!(moment, Moment::Fetch) {
                return Next::Go;
            }

            if cpu.rip == back {
                let result = mask(cpu.gpr[RAX], width as usize);
                let call = answered
                    .iter()
                    .find(|(_, answer, _)| *answer == result)
                    .map(|(api, _, arguments)| WrappedCall {
                        api: *api,
                        arguments: arguments.clone(),
                    });
                return Next::Stop(call);
            }
            if cpu.in_image(cpu.rip) {
                return Next::Go;
            }

            let sp = cpu.gpr[RSP];
            let Some(arguments) = cpu.passed_arguments(sp, &argument) else {
                return Next::Stop(None);
            };
            if sp >= frame {
                return Next::Stop(Some(WrappedCall {
                    api: cpu.rip,
                    arguments,
                }));
            }

            let Some(result) = cpu.fresh_buffer() else {
                return Next::Stop(None);
            };
            answered.push((cpu.rip, mask(result, width as usize), arguments));
            if answered.len() > MAX_VM_API_CALLS {
                return Next::Stop(None);
            }
            again_or_stop(cpu.skip_api_call_returning(frame, result))
        })
        .ok()
        .flatten()
    }

    fn passed_arguments(
        &self,
        sp: u64,
        argument: &dyn Fn(u64) -> Argument,
    ) -> Option<Vec<Argument>> {
        let width = u64::from(self.bits / 8);
        match self.bits {
            64 => Some(X64_ARGUMENTS.map(|reg| argument(self.gpr[reg])).to_vec()),
            _ => (1..=WRAPPED_ARGUMENTS as u64)
                .map(|slot| Some(argument(self.mem(sp + slot * width, width as usize)?)))
                .collect(),
        }
    }

    fn through_vm(&mut self, start: u64, seed: u64) -> Option<u64> {
        let width = u64::from(self.bits / 8);
        let seeds = self.poison_registers(seed);
        let frame = self.gpr[RSP];
        let argument = frame_mark(seed, 1, self.bits);
        if self.bits == 32 {
            self.write_mem(frame.checked_add(width)?, width as usize, argument)?;
        }
        let first_register = self.gpr[RCX];
        let mut api_calls = 0;
        self.rip = start;

        self.drive(VM_BUDGET, |cpu, moment| {
            if !matches!(moment, Moment::Fetch) || cpu.in_image(cpu.rip) {
                return Next::Go;
            }
            if cpu.gpr[RSP] == frame {
                return Next::Stop(cpu.only_scratch_changed(&seeds).then_some(cpu.rip));
            }

            let sp = cpu.gpr[RSP];
            let passes_argument = match cpu.bits {
                32 => {
                    sp.checked_add(width)
                        .and_then(|at| cpu.mem(at, width as usize))
                        == Some(argument)
                }
                _ => passes_low_half(cpu.gpr[RCX], first_register),
            };
            let called = cpu
                .mem(sp, width as usize)
                .is_some_and(|back| cpu.in_image(back));
            if called && passes_argument {
                return Next::Stop(Some(cpu.rip));
            }

            api_calls += 1;
            if api_calls > MAX_VM_API_CALLS {
                return Next::Stop(None);
            }
            let Some(result) = cpu.fresh_buffer() else {
                return Next::Stop(None);
            };
            again_or_stop(cpu.skip_api_call_returning(frame, result))
        })
        .ok()
        .flatten()
    }

    fn virtualized_calls(
        &mut self,
        start: u64,
        packer: &Range<u64>,
        seed: u64,
    ) -> Option<BTreeSet<u64>> {
        self.poison_registers(seed);
        let frame = self.gpr[RSP];
        self.gpr[RBP] = frame.checked_add(LOCALS_SPACE)?;
        let mut apis = BTreeSet::new();
        self.rip = start;

        self.drive(VIRTUALIZED_BUDGET, |cpu, moment| {
            if !matches!(moment, Moment::Fetch) {
                return Next::Go;
            }

            let outside = !cpu.in_image(cpu.rip);
            let sp = cpu.gpr[RSP];
            if outside && sp > frame {
                return Next::Stop(Some(std::mem::take(&mut apis)));
            }
            if outside {
                apis.insert(cpu.rip);
                if apis.len() > MAX_VM_API_CALLS {
                    return Next::Stop(None);
                }
                let Some(result) = cpu.fresh_buffer() else {
                    return Next::Stop(None);
                };
                return again_or_stop(cpu.skip_api_call_returning(frame, result));
            }

            match !packer.contains(&cpu.rip) && sp == frame {
                true => Next::Stop(Some(std::mem::take(&mut apis))),
                false => Next::Go,
            }
        })
        .ok()
        .flatten()
    }

    fn stub_value(&mut self, site: u64, back: u64, seed: u64) -> Option<HiddenValue> {
        let seeds = self.poison_registers(seed);
        let frame = self.gpr[RSP];
        self.rip = site;

        self.drive(VM_BUDGET, |cpu, moment| match moment {
            Moment::Fetch if cpu.rip == back => Next::Stop(cpu.hidden_value(frame, &seeds)),
            Moment::Fetch if !cpu.in_image(cpu.rip) => Next::Stop(None),
            _ => Next::Go,
        })
        .ok()
        .flatten()
    }

    fn hidden_value(&self, frame: u64, seeds: &[u64; 16]) -> Option<HiddenValue> {
        let width = u64::from(self.bits / 8);
        let changed: Vec<usize> = self.changed(seeds).collect();
        let (value, handover) = match changed[..] {
            [] if self.gpr[RSP] == frame.checked_sub(width)? => {
                (self.mem(self.gpr[RSP], width as usize)?, Handover::Pushed)
            }
            [only] if self.gpr[RSP] == frame => (
                mask(self.gpr[only], width as usize),
                Handover::Register(Gpr(u8::try_from(only).ok()?)),
            ),
            _ => return None,
        };

        let data = (value..)
            .take(MAX_STUB_DATA)
            .map_while(|at| self.read_byte(at))
            .collect();
        Some(HiddenValue {
            handover,
            value,
            data,
        })
    }

    fn landings(
        &mut self,
        start: u64,
        arguments: &[u64],
        native: &[Range<u64>],
        enough: &dyn Fn(&[Landing]) -> bool,
        seed: u64,
    ) -> Option<Vec<Landing>> {
        self.poison_registers(seed);
        let frame = self.gpr[RSP];
        self.gpr[RBP] = frame.checked_add(LOCALS_SPACE)?;
        self.pass_call_arguments(frame, arguments)?;
        let mut found = Vec::new();
        let mut calls = CallStack::default();
        let mut inside = true;
        let mut api_calls = 0;
        self.rip = start;

        self.drive(VM_BUDGET, |cpu, moment| match moment {
            Moment::Fetch if !cpu.in_image(cpu.rip) => {
                api_calls += 1;
                if api_calls > MAX_API_CALLS {
                    return Next::Stop(None);
                }
                again_or_stop(cpu.skip_api_call(frame))
            }
            Moment::Fetch => {
                let here = native.iter().any(|range| range.contains(&cpu.rip));
                if here && !inside && !calls.unwind_to(cpu.rip, cpu.gpr[RSP]) {
                    found.push(Landing {
                        address: cpu.rip,
                        balanced: cpu.gpr[RSP] == frame,
                    });
                    if enough(&found) {
                        return Next::Stop(Some(std::mem::take(&mut found)));
                    }
                }
                inside = here;
                Next::Go
            }
            Moment::Decoded(_) => Next::Go,
            Moment::Stepped(insn, sp) => {
                match insn.mnemonic() {
                    Mnemonic::Call if inside => {
                        if calls.push(insn.next_ip(), sp).is_none() {
                            return Next::Stop(None);
                        }
                    }
                    Mnemonic::Ret if inside => {
                        calls.unwind_to(cpu.rip, cpu.gpr[RSP]);
                    }
                    _ => {}
                }
                Next::Go
            }
        })
        .ok()
        .flatten()
    }

    fn pass_call_arguments(&mut self, frame: u64, arguments: &[u64]) -> Option<()> {
        let width = u64::from(self.bits / 8);
        for (index, argument) in arguments.iter().enumerate() {
            match self.bits {
                64 => self.gpr[*X64_ARGUMENTS.get(index)?] = *argument,
                _ => self.write_mem(
                    frame + (index as u64 + 1) * width,
                    width as usize,
                    *argument,
                )?,
            }
        }

        Some(())
    }

    fn trampoline_target(&mut self, start: u64, packer: &Range<u64>, seed: u64) -> Option<u64> {
        let seeds = self.poison_registers(seed);
        let frame = self.gpr[RSP];
        let mut calls = CallStack::default();
        let mut first = true;
        self.rip = start;

        self.drive(TRAMPOLINE_BUDGET, |cpu, moment| match moment {
            Moment::Fetch if !std::mem::take(&mut first) && !packer.contains(&cpu.rip) => {
                Next::Stop(None)
            }
            Moment::Fetch | Moment::Decoded(_) => Next::Go,
            Moment::Stepped(insn, sp) => {
                match insn.mnemonic() {
                    Mnemonic::Call => {
                        if calls.push(insn.next_ip(), sp).is_none() {
                            return Next::Stop(None);
                        }
                    }
                    Mnemonic::Ret if calls.unwind_to(cpu.rip, cpu.gpr[RSP]) => return Next::Go,
                    _ => {}
                }

                let handed_over = insn.mnemonic() == Mnemonic::Ret
                    && cpu.gpr[RSP] == frame
                    && cpu.changed(&seeds).next().is_none()
                    && packer.contains(&cpu.rip);
                match handed_over {
                    true => Next::Stop(Some(cpu.rip)),
                    false => Next::Go,
                }
            }
        })
        .ok()
        .flatten()
    }

    fn skip_api_call(&mut self, frame: u64) -> Option<()> {
        self.skip_api_call_returning(frame, API_RESULT)
    }

    fn skip_api_call_returning(&mut self, frame: u64, result: u64) -> Option<()> {
        let width = u64::from(self.bits / 8);
        let sp = self.gpr[RSP];
        let back = self.mem(sp, width as usize)?;
        if sp >= frame || !self.in_image(back) {
            return None;
        }

        let cleanup = match self.bits {
            64 => 0,
            _ => self.stdcall_cleanup(self.rip)?,
        };

        step_budget::note_api_call();
        self.gpr[RSP] = sp.checked_add(width)?.checked_add(cleanup)?;
        self.gpr[RAX] = result;
        let volatile: &[usize] = match self.bits {
            64 => &[RCX, RDX, R8, R9, R10, R11],
            _ => &[RCX, RDX],
        };
        for reg in volatile {
            self.gpr[*reg] = API_CLOBBER;
        }
        self.rip = back;
        Some(())
    }

    pub(super) fn stdcall_cleanup(&self, entry: u64) -> Option<u64> {
        let mut work = vec![entry];
        let mut seen = HashSet::new();
        let mut cleanup = None;

        while let Some(at) = work.pop() {
            if !seen.insert(at) {
                continue;
            }
            if seen.len() > MAX_CALLEE_STEPS {
                return None;
            }

            let Some(insn) = self.decode_at(at) else {
                continue;
            };
            match (insn.flow_control(), insn.mnemonic()) {
                (FlowControl::Return, Mnemonic::Ret) => {
                    let popped = match insn.op_count() {
                        0 => 0,
                        _ => u64::from(insn.immediate16()),
                    };
                    if cleanup.replace(popped).is_some_and(|seen| seen != popped) {
                        return None;
                    }
                }
                (FlowControl::UnconditionalBranch | FlowControl::IndirectBranch, Mnemonic::Jmp) => {
                    work.extend(self.static_jump_target(&insn));
                }
                (FlowControl::ConditionalBranch, _) => {
                    work.extend([insn.next_ip(), insn.near_branch_target()]);
                }
                (FlowControl::Call | FlowControl::IndirectCall | FlowControl::Next, _) => {
                    work.push(insn.next_ip());
                }
                _ => {}
            }
        }

        cleanup
    }

    fn static_jump_target(&self, insn: &Instruction) -> Option<u64> {
        if is_near_immediate(insn) {
            return Some(insn.near_branch_target());
        }

        self.mem(fixed_address(insn)?, (self.bits / 8) as usize)
    }
}

#[derive(Default)]
struct CallStack(Vec<Call>);

struct Call {
    returns_to: u64,
    sp: u64,
}

impl CallStack {
    fn push(&mut self, returns_to: u64, sp: u64) -> Option<()> {
        if self.0.len() == MAX_CALL_DEPTH {
            return None;
        }

        self.0.push(Call { returns_to, sp });
        Some(())
    }

    fn unwind_to(&mut self, rip: u64, sp: u64) -> bool {
        let Some(depth) = self
            .0
            .iter()
            .rposition(|call| call.returns_to == rip && sp >= call.sp)
        else {
            return false;
        };
        self.0.truncate(depth);
        true
    }
}

fn passes_low_half(now: u64, callers: u64) -> bool {
    now != callers && now == callers & u64::from(u32::MAX)
}
