use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;

use iced_x86::{
    Code, Encoder, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
    Register, RflagsBits,
};

use super::imports::{self, StubReading};
use crate::unpack::Origin;
use crate::unpack::x86::branches::{
    CALL_REL32, JUMP_REL32, REL32_LEN, STATUS_RFLAGS, decode_at, fixed_address, is_near_immediate,
    near_jump, rel32_sites, rel32_target, relative, signed,
};
use crate::unpack::x86::opcodes::{
    LEA, MODRM_DISP32, MODRM_DISP32_MASK, MOV_REG_IMM32, REX_W, REX_WR, nop_fill,
};
use crate::unpack::x86::{EntryKind, StubExit, call_returns, entry_kind};

const GPR_COUNT: usize = 16;
const UNTRACKED_FLAGS: u32 = RflagsBits::DF | RflagsBits::IF;
const MAX_INSNS: usize = 20_000;
const MAX_TARGETS: usize = 50_000;
const MAX_WALKED_INSNS: usize = 4_000_000; // all functions together, bounds a hostile image
const ALL_BYTES: u8 = 0xFF;
const SUB_OPCODES: Range<u8> = 0x28..0x2C;
const TO_XOR: u8 = 8;
const LEGACY_PREFIXES: [u8; 10] = [0x66, 0x67, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65];
const REX: Range<u8> = 0x40..0x50;
const RIP_LEA_LEN: usize = 7; // rex.w 8d modrm disp32
const NORETURN_INSNS: usize = 4096;
const PROLOGUE_INSNS: usize = 32;
const MOV_EAX_IMM32_LEN: usize = 5;
const NORETURN_DEPTH: u32 = 4;
const NORETURN_APIS: [&str; 18] = [
    "ExitProcess",
    "ExitThread",
    "FreeLibraryAndExitThread",
    "RtlExitUserThread",
    "RtlExitUserProcess",
    "RaiseFailFastException",
    "_CxxThrowException",
    "abort",
    "exit",
    "_exit",
    "_Exit",
    "quick_exit",
    "terminate",
    "__std_terminate",
    "_invalid_parameter_noinfo_noreturn",
    "_invoke_watson",
    "longjmp",
    "_amsg_exit",
];

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Live {
    regs: [u8; GPR_COUNT],
    flags: u32,
}

const ALL_LIVE: Live = Live {
    regs: [ALL_BYTES; GPR_COUNT],
    flags: STATUS_RFLAGS,
};

struct Effect {
    reads: [u8; GPR_COUNT],
    defs: [u8; GPR_COUNT],
    kills: [u8; GPR_COUNT],
    reads_flags: u32,
    writes_flags: u32,
    keep: bool,
}

pub(super) struct Payload<'a> {
    range: Range<u64>,
    image: &'a [u8],
    origin: &'a Origin<'a>,
    pub(super) bits: u32,
    exits: RefCell<HashMap<u64, StubExit>>,
    stubs: RefCell<HashMap<(usize, bool), StubReading>>,
    machines: RefCell<HashMap<u64, EntryKind>>,
    returning: RefCell<HashMap<(u64, u32, bool), bool>>,
    comes_back: RefCell<HashMap<u64, bool>>,
}

enum Continues {
    Next,
    At(u64),
    Never,
}

impl<'a> Payload<'a> {
    pub(super) fn new(image: &'a [u8], origin: &'a Origin<'a>, bits: u32, start: usize) -> Self {
        let base = origin.base as u64;
        Self {
            range: base + start as u64..base + image.len() as u64,
            image,
            origin,
            bits,
            exits: RefCell::default(),
            stubs: RefCell::default(),
            machines: RefCell::default(),
            returning: RefCell::default(),
            comes_back: RefCell::default(),
        }
    }

    fn base(&self) -> u64 {
        self.origin.base as u64
    }

    fn start(&self) -> usize {
        (self.range.start - self.base()) as usize
    }

    fn exit(&self, site: u64) -> StubExit {
        if let Some(known) = self.exits.borrow().get(&site) {
            return *known;
        }

        let exit = site
            .checked_sub(self.base())
            .and_then(|at| usize::try_from(at).ok())
            .map_or(StubExit::Unknown, |at| {
                imports::site_exit(self.image, self.origin, self.bits, at)
            });
        self.exits.borrow_mut().insert(site, exit);
        exit
    }

    fn stub(&self, site: usize, bare: bool) -> StubReading {
        if let Some(known) = self.stubs.borrow().get(&(site, bare)) {
            return *known;
        }

        let stub = imports::read_stub(self.image, self.origin, self.bits, site, bare);
        self.stubs.borrow_mut().insert((site, bare), stub);
        stub
    }

    fn is_import_stub(&self, site: usize, bare: bool) -> bool {
        self.stub(site, bare).is_stub
    }

    fn entry_kind(&self, target: u64) -> EntryKind {
        if let Some(known) = self.machines.borrow().get(&target) {
            return *known;
        }

        let kind = match self.opens_with_proven_call(target) {
            true => EntryKind::Code,
            false => entry_kind(
                self.image,
                self.base(),
                self.bits,
                target,
                Some(self.origin.memory),
            ),
        };
        self.machines.borrow_mut().insert(target, kind);
        kind
    }

    fn enters_machine(&self, target: u64) -> bool {
        self.entry_kind(target) == EntryKind::Machine
    }

    fn compiled(&self, target: u64) -> bool {
        self.entry_kind(target) == EntryKind::Code
    }

    fn opens_with_proven_call(&self, target: u64) -> bool {
        let mut at = target;
        for _ in 0..PROLOGUE_INSNS {
            let Some(insn) = decode_at(self.image, self.base(), self.bits, at) else {
                return false;
            };
            if insn.mnemonic() == Mnemonic::Push {
                at = insn.next_ip();
                continue;
            }
            if insn.flow_control() == FlowControl::UnconditionalBranch && is_near_immediate(&insn) {
                at = insn.near_branch_target();
                continue;
            }
            let call = insn.flow_control() == FlowControl::Call && is_near_immediate(&insn);
            let site = usize::try_from(at - self.base());
            return call && site.is_ok_and(|site| self.stub_api(site, true).is_some());
        }
        false
    }

    fn calls_noreturn(
        &self,
        insn: &Instruction,
        functions: &BTreeSet<u64>,
        depth: u32,
        bare: bool,
    ) -> bool {
        let target = match insn.flow_control() {
            FlowControl::Call if is_near_immediate(insn) => insn.near_branch_target(),
            FlowControl::IndirectCall => return self.slot_noreturn(insn),
            _ => return false,
        };

        if let Some(api) = self.stub_api((insn.ip() - self.base()) as usize, bare) {
            return self.noreturn_api(api);
        }
        if self.contains(target) && !functions.contains(&target) {
            return false;
        }
        depth < NORETURN_DEPTH && self.never_returns(target, functions, depth)
    }

    fn stub_api(&self, site: usize, bare: bool) -> Option<u64> {
        self.stub(site, bare).api
    }

    fn noreturn_api(&self, api: u64) -> bool {
        usize::try_from(api).is_ok_and(|api| {
            self.origin
                .exports
                .names_at(api)
                .any(|name| NORETURN_APIS.contains(&name))
        })
    }

    fn slot_noreturn(&self, insn: &Instruction) -> bool {
        let width = self.bits as usize / 8;
        let pointer = fixed_address(insn)
            .and_then(|slot| usize::try_from(slot.checked_sub(self.base())?).ok())
            .and_then(|slot| pointer_at(self.image, slot, width));
        pointer.is_some_and(|api| self.noreturn_api(api))
    }

    fn never_returns(&self, start: u64, functions: &BTreeSet<u64>, depth: u32) -> bool {
        let key = (start, depth, functions.is_empty());
        if let Some(returns) = self.returning.borrow().get(&key) {
            return !*returns;
        }

        let never = self.no_ret_reached(start, functions, depth);
        self.returning.borrow_mut().insert(key, !never);
        never
    }

    fn no_ret_reached(&self, start: u64, functions: &BTreeSet<u64>, depth: u32) -> bool {
        let bare = self.contains(start);
        let mut seen = HashSet::new();
        let mut work = vec![start];
        while let Some(at) = work.pop() {
            if !seen.insert(at) {
                continue;
            }
            let Some(insn) = decode_at(self.image, self.base(), self.bits, at) else {
                return false;
            };
            if seen.len() > NORETURN_INSNS {
                return false;
            }

            if matches!(
                insn.mnemonic(),
                Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq
            ) {
                return false;
            }

            match insn.flow_control() {
                FlowControl::Next => work.push(insn.next_ip()),
                FlowControl::ConditionalBranch if is_near_immediate(&insn) => {
                    work.extend([insn.next_ip(), insn.near_branch_target()]);
                }
                FlowControl::UnconditionalBranch if is_near_immediate(&insn) => {
                    let target = insn.near_branch_target();
                    if !self.in_image(target) {
                        return false;
                    }
                    work.push(target);
                }
                FlowControl::IndirectBranch if self.slot_noreturn(&insn) => {}
                FlowControl::Call | FlowControl::IndirectCall => {
                    if !self.calls_noreturn(&insn, functions, depth + 1, bare) {
                        work.push(self.resume_after(&insn).unwrap_or(insn.next_ip()));
                    }
                }
                FlowControl::Interrupt | FlowControl::Exception => {}
                _ => return false,
            }
        }
        true
    }

    fn returns_into_program(&self, insn: &Instruction) -> Option<u64> {
        if let Some(back) = self.resume_after(insn) {
            return Some(back);
        }

        let site = insn.ip();
        if let Some(known) = self.comes_back.borrow().get(&site) {
            return known.then_some(insn.next_ip());
        }
        let back = call_returns(
            self.image,
            self.base(),
            self.bits,
            site,
            Some(self.origin.memory),
        );
        self.comes_back.borrow_mut().insert(site, back);
        back.then_some(insn.next_ip())
    }

    pub(super) fn resume_after(&self, insn: &Instruction) -> Option<u64> {
        match self.calls_in(insn).then(|| self.exit(insn.ip())) {
            Some(StubExit::Returns(back)) => Some(back),
            _ => None,
        }
    }

    fn contains(&self, address: u64) -> bool {
        self.range.contains(&address)
    }

    fn in_image(&self, address: u64) -> bool {
        address >= self.base() && address < self.range.end
    }

    fn calls_in(&self, insn: &Instruction) -> bool {
        insn.flow_control() == FlowControl::Call
            && is_near_immediate(insn)
            && self.contains(insn.near_branch_target())
    }

    fn continues(&self, insn: &Instruction, functions: &BTreeSet<u64>) -> Continues {
        let target = insn.near_branch_target();
        if !self.contains(target) || functions.contains(&target) || self.enters_machine(target) {
            return Continues::Next;
        }

        match self.exit(insn.ip()) {
            StubExit::Returns(back) => Continues::At(back),
            StubExit::TailJumps => Continues::Never,
            StubExit::Unknown => Continues::Next,
        }
    }
}

#[derive(Default)]
pub(super) struct Cleaned {
    pub(super) functions: Vec<usize>,
    pub(super) machine_entries: BTreeSet<usize>,
    pub(super) junk: usize,
    pub(super) restored: usize,
    pub(super) rets_inlined: usize,
    pub(super) code: Vec<Range<usize>>,
    pub(super) capped: usize,
    pub(super) not_compiled: usize,
    pub(super) over_budget: usize,
    pub(super) landings: HashSet<usize>,
}

struct Function {
    insns: BTreeMap<u64, Instruction>,
    succ: BTreeMap<u64, Vec<u64>>,
    callees: Vec<(u64, u64)>,
    capped: bool,
}

pub(super) fn clean_in_place(
    restored: &mut [u8],
    code: &[Range<usize>],
    payload: &Payload<'_>,
    named: &[usize],
) -> Cleaned {
    let base = payload.base();
    let mut roots = Roots::find(code, payload, named);
    let mut walked = Walked::over(&mut roots, code, payload);
    walked.drop_disputed();
    let rewritten = rewrite(restored, payload, &walked);

    let in_section = walked
        .decoded
        .values()
        .filter_map(|insn| rva_range(base, insn));
    Cleaned {
        functions: roots
            .functions
            .iter()
            .filter_map(|entry| usize::try_from(entry - base).ok())
            .collect(),
        machine_entries: roots.machine_entries,
        junk: rewritten.junk,
        restored: rewritten.restored,
        rets_inlined: rewritten.rets_inlined,
        code: merged(in_section.chain(walked.holes)),
        capped: walked.capped,
        not_compiled: walked.not_compiled,
        over_budget: walked.over_budget,
        landings: walked
            .jumps_out
            .into_iter()
            .filter(|(jump, _)| !rewritten.written.contains(jump))
            .filter_map(|(_, target)| usize::try_from(target.checked_sub(base)?).ok())
            .collect(),
    }
}

// the mutated functions program code jumps into, and the stack each was entered with
struct Roots {
    functions: BTreeSet<u64>,
    machine_entries: BTreeSet<usize>,
    pushed_before: HashMap<u64, i64>,
    jump_of: HashMap<usize, usize>,
    entered: HashSet<u64>,
}

impl Roots {
    fn find(code: &[Range<usize>], payload: &Payload<'_>, named: &[usize]) -> Self {
        let base = payload.base();
        let jumps = jump_targets(payload.image, code, payload);
        let sites: HashSet<usize> = jumps.iter().map(|(site, _)| *site).collect();
        let (named_only, any_root) = reached_jumps(payload, code, named);

        let mut program: HashMap<usize, i64> = referenced(payload, &sites, named)
            .into_iter()
            .map(|site| (site, 0))
            .collect();
        for (site, pushed) in named_only.jumps.iter().chain(&any_root.jumps) {
            if let Some(pushed) = pushed {
                program.entry(*site).or_insert(*pushed);
            }
        }

        let mut machine_entries: BTreeSet<usize> = named_only
            .machines
            .into_iter()
            .chain(any_root.machines)
            .collect();
        machine_entries.extend(
            jumps
                .iter()
                .filter(|(site, _)| {
                    any_root.jumps.contains_key(site) && !program.contains_key(site)
                })
                .map(|(_, target)| *target)
                .filter(|target| payload.enters_machine(base + *target as u64)),
        );

        let mut targets = BTreeMap::new();
        let mut pushed_before: HashMap<u64, i64> = HashMap::new();
        for (site, target) in &jumps {
            if let Some(pushed) = program.get(site) {
                targets.entry(*target).or_insert(*site);
                let least = pushed_before
                    .entry(base + *target as u64)
                    .or_insert(*pushed);
                *least = (*least).min(*pushed);
            }
        }

        let mut functions = BTreeSet::new();
        for (target, site) in targets.into_iter().take(MAX_TARGETS) {
            if payload.is_import_stub(site, false) {
                continue;
            }
            match payload.compiled(base + target as u64) {
                true => _ = functions.insert(base + target as u64),
                false => _ = machine_entries.insert(target),
            }
        }

        Self {
            functions,
            machine_entries,
            pushed_before,
            entered: jumps
                .iter()
                .map(|(_, target)| base + *target as u64)
                .collect(),
            jump_of: jumps.into_iter().collect(),
        }
    }

    fn admit(&mut self, payload: &Payload<'_>, site: usize, pushed: i64) -> Option<u64> {
        let entry = payload.base() + *self.jump_of.get(&site)? as u64;
        let fresh = !self.functions.contains(&entry)
            && !payload.is_import_stub(site, false)
            && payload.compiled(entry);
        fresh.then_some(())?;

        self.functions.insert(entry);
        self.pushed_before.insert(entry, pushed);
        Some(entry)
    }
}

// every instruction of the walked functions, and whether each is junk
#[derive(Default)]
struct Walked {
    decoded: BTreeMap<u64, Instruction>,
    dead: BTreeMap<u64, bool>,
    landings: HashSet<u64>,
    holes: Vec<Range<usize>>,
    jumps_out: Vec<(u64, u64)>,
    capped: usize,
    not_compiled: usize,
    over_budget: usize,
}

impl Walked {
    fn over(roots: &mut Roots, code: &[Range<usize>], payload: &Payload<'_>) -> Self {
        let base = payload.base();
        let in_code = |rva: usize| code.iter().any(|range| range.contains(&rva));
        let mut walked = Self::default();
        let mut work: Vec<u64> = roots.functions.iter().copied().collect();
        let mut program_calls: Vec<usize> = Vec::new();
        let mut program_walked: HashSet<usize> = HashSet::new();
        let mut budget = MAX_WALKED_INSNS;

        loop {
            while let Some(entry) = work.pop() {
                if budget == 0 {
                    walked.over_budget = work.len() + 1;
                    roots.functions.remove(&entry);
                    for left in work.drain(..) {
                        roots.functions.remove(&left);
                    }
                    return walked;
                }

                let function = walk_function(entry, payload, &roots.functions);
                budget = budget.saturating_sub(function.insns.len());
                let pushed = roots.pushed_before.get(&entry).copied().unwrap_or(0);
                if !keeps_its_stack(&function, entry, pushed, payload.bits) {
                    roots.functions.remove(&entry);
                    walked.not_compiled += 1;
                    continue;
                }

                for (site, callee) in &function.callees {
                    if !payload.contains(*callee) {
                        program_calls
                            .extend(payload.contains(*site).then(|| (callee - base) as usize));
                        continue;
                    }
                    let mutated = !roots.functions.contains(callee)
                        && roots.entered.contains(callee)
                        && payload.compiled(*callee)
                        && !payload.is_import_stub((site - base) as usize, true);
                    if mutated && roots.functions.insert(*callee) {
                        work.push(*callee);
                    }
                }
                walked.add(&function, payload);
            }

            let fresh: Vec<usize> = program_calls
                .drain(..)
                .filter(|root| program_walked.insert(*root))
                .collect();
            if fresh.is_empty() {
                return walked;
            }

            let reached = walk_program(payload, &in_code, fresh.into_iter());
            roots.machine_entries.extend(reached.machines);
            for (site, pushed) in reached.jumps {
                let admitted = pushed.and_then(|pushed| roots.admit(payload, site, pushed));
                work.extend(admitted);
            }
        }
    }

    fn add(&mut self, function: &Function, payload: &Payload<'_>) {
        self.holes.extend(in_holes(function, payload));
        self.jumps_out
            .extend(function.insns.values().filter_map(|insn| {
                let branch = matches!(
                    insn.flow_control(),
                    FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch
                );
                let target = insn.near_branch_target();
                (branch && is_near_immediate(insn) && !payload.contains(target))
                    .then_some((insn.ip(), target))
            }));

        self.capped += usize::from(function.capped);
        self.landings.extend(branch_landings(function));
        for (at, removable) in removable(function, payload) {
            *self.dead.entry(at).or_insert(true) &= removable;
            self.decoded.insert(at, function.insns[&at]);
        }
    }

    fn drop_disputed(&mut self) {
        for at in disputed(&self.decoded) {
            self.dead.insert(at, false);
            self.decoded.remove(&at);
        }
    }

    fn live(&self) -> impl Iterator<Item = (&u64, &Instruction)> {
        self.decoded.iter().filter(|(at, _)| !self.dead[*at])
    }
}

#[derive(Default)]
struct Rewritten {
    written: HashSet<u64>,
    restored: usize,
    junk: usize,
    rets_inlined: usize,
}

fn rewrite(restored: &mut [u8], payload: &Payload<'_>, walked: &Walked) -> Rewritten {
    let base = payload.base();
    let Walked {
        decoded,
        dead,
        landings,
        ..
    } = walked;
    let returns: HashMap<u64, Instruction> = walked
        .live()
        .filter_map(|(at, insn)| Some((*at, returns_at(payload, insn)?)))
        .collect();
    let mut done = Rewritten::default();

    for (_, insn) in walked.live() {
        let span = jump_back(restored, payload, insn, decoded, dead, landings, &returns);
        if let Some(span) = span {
            done.restored += 1;
            done.written.extend(decoded.range(span).map(|(at, _)| *at));
        }
    }

    for (at, ret) in &returns {
        if done.written.contains(at) {
            continue;
        }
        let jump = rva_range(base, &decoded[at]);
        let source = rva_range(base, ret).and_then(|source| payload.image.get(source));
        if let (Some(bytes), Some(source)) = (jump.and_then(|jump| restored.get_mut(jump)), source)
        {
            bytes[..source.len()].copy_from_slice(source);
            nop_fill(&mut bytes[source.len()..]);
            done.rets_inlined += 1;
            done.written.insert(*at);
        }
    }

    for (at, insn) in decoded {
        if done.written.contains(at) {
            continue;
        }
        let Some(range) = rva_range(base, insn) else {
            continue;
        };
        match dead[at] {
            true if insn.mnemonic() != Mnemonic::Nop => {
                if let Some(bytes) = restored.get_mut(range) {
                    nop_fill(bytes);
                    done.junk += 1;
                }
            }
            false if xor_back(restored, range, insn, payload.bits) => done.restored += 1,
            _ => {}
        }
    }
    done
}

fn rva_range(base: u64, insn: &Instruction) -> Option<Range<usize>> {
    let start = usize::try_from(insn.ip().checked_sub(base)?).ok()?;
    Some(start..start + insn.len())
}

fn merged(ranges: impl Iterator<Item = Range<usize>>) -> Vec<Range<usize>> {
    let mut sorted: Vec<Range<usize>> = ranges.collect();
    sorted.sort_by_key(|range| range.start);

    let mut out: Vec<Range<usize>> = Vec::new();
    for range in sorted {
        match out.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => out.push(range),
        }
    }
    out
}

fn disputed(decoded: &BTreeMap<u64, Instruction>) -> Vec<u64> {
    let mut clashes = Vec::new();
    let mut previous: Option<&Instruction> = None;
    for insn in decoded.values() {
        if let Some(before) = previous.filter(|before| before.next_ip() > insn.ip()) {
            clashes.extend([before.ip(), insn.ip()]);
        }
        if previous.is_none_or(|before| insn.next_ip() > before.next_ip()) {
            previous = Some(insn);
        }
    }
    clashes
}

fn walk_function(entry: u64, payload: &Payload<'_>, functions: &BTreeSet<u64>) -> Function {
    let mut function = Function {
        insns: BTreeMap::new(),
        succ: BTreeMap::new(),
        callees: Vec::new(),
        capped: false,
    };

    let mut work = vec![entry];
    while let Some(at) = work.pop() {
        if function.insns.contains_key(&at) {
            continue;
        }
        if function.insns.len() >= MAX_INSNS {
            function.capped = true;
            break;
        }
        let Some(insn) = decode_at(payload.image, payload.base(), payload.bits, at) else {
            continue;
        };

        let next = edges(&insn, payload, functions, &mut function.callees);
        work.extend(next.iter().copied());
        function.succ.insert(at, next);
        function.insns.insert(at, insn);
    }
    function
}

fn edges(
    insn: &Instruction,
    payload: &Payload<'_>,
    functions: &BTreeSet<u64>,
    callees: &mut Vec<(u64, u64)>,
) -> Vec<u64> {
    match insn.flow_control() {
        FlowControl::Next => vec![insn.next_ip()],
        FlowControl::ConditionalBranch if is_near_immediate(insn) => {
            vec![insn.next_ip(), insn.near_branch_target()]
        }
        FlowControl::UnconditionalBranch if is_near_immediate(insn) => {
            let target = insn.near_branch_target();
            (payload.in_image(target) && payload.compiled(target))
                .then_some(target)
                .into_iter()
                .collect()
        }
        FlowControl::Call | FlowControl::IndirectCall
            if payload.calls_noreturn(insn, functions, 0, true) =>
        {
            Vec::new()
        }
        FlowControl::Call if is_near_immediate(insn) => {
            let target = insn.near_branch_target();
            if payload.in_image(target) {
                callees.push((insn.ip(), target));
            }

            let from_program = !payload.contains(insn.ip()) && payload.contains(target);
            match payload.continues(insn, functions) {
                Continues::Next if from_program && !functions.contains(&target) => {
                    payload.returns_into_program(insn).into_iter().collect()
                }
                Continues::Next => vec![insn.next_ip()],
                Continues::At(back) => vec![back],
                Continues::Never => Vec::new(),
            }
        }
        FlowControl::IndirectCall => vec![insn.next_ip()],
        _ => Vec::new(),
    }
}

fn keeps_its_stack(function: &Function, entry: u64, pushed: i64, bits: u32) -> bool {
    let mut depth: HashMap<u64, i64> = HashMap::new();
    let mut work = vec![(entry, 0i64)];
    while let Some((at, here)) = work.pop() {
        if let Some(known) = depth.get(&at) {
            if *known != here {
                return false;
            }
            continue;
        }
        let Some(insn) = function.insns.get(&at) else {
            continue;
        };
        depth.insert(at, here);

        let Some(moved) = stack_moved(insn, bits) else {
            continue;
        };
        let after = here + moved;
        if after > pushed {
            return false;
        }
        work.extend(function.succ[&at].iter().map(|next| (*next, after)));
    }
    true
}

// msvc x64 large-frame prolog; __chkstk keeps rax
fn probed_frame(image: &[u8], at: usize, insn: &Instruction) -> Option<i64> {
    let sub_rax = insn.mnemonic() == Mnemonic::Sub
        && insn.op0_kind() == OpKind::Register
        && insn.op0_register() == Register::RSP
        && insn.op1_kind() == OpKind::Register
        && insn.op1_register() == Register::RAX;
    let call = at.checked_sub(REL32_LEN)?;
    let mov = call.checked_sub(MOV_EAX_IMM32_LEN)?;
    let shaped = image.get(call) == Some(&CALL_REL32) && image.get(mov) == Some(&MOV_REG_IMM32);
    let size: [u8; 4] = image.get(mov + 1..call)?.try_into().ok()?;
    (sub_rax && shaped).then(|| -i64::from(u32::from_le_bytes(size)))
}

fn stack_moved(insn: &Instruction, bits: u32) -> Option<i64> {
    let into_rsp =
        insn.op0_kind() == OpKind::Register && insn.op0_register().full_register() == Register::RSP;
    let by = || match insn.op1_kind() {
        OpKind::Immediate8to32
        | OpKind::Immediate32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => Some(signed(insn.immediate(1), bits)),
        _ => None,
    };

    match insn.mnemonic() {
        Mnemonic::Ret => Some(0),
        Mnemonic::Call => (bits == 64).then_some(0),
        Mnemonic::Enter | Mnemonic::Leave => None,
        Mnemonic::Pop if into_rsp => None,
        mnemonic
            if pushes_or_pops(mnemonic)
                || matches!(mnemonic, Mnemonic::Pushad | Mnemonic::Popad) =>
        {
            Some(i64::from(insn.stack_pointer_increment()))
        }
        Mnemonic::Sub if into_rsp => by().map(|by| -by),
        Mnemonic::Add if into_rsp => by(),
        Mnemonic::Lea if into_rsp && insn.memory_base().full_register() == Register::RSP => {
            (insn.memory_index() == Register::None)
                .then(|| signed(insn.memory_displacement64(), bits))
        }
        _ if into_rsp => None,
        _ => Some(0),
    }
}

fn branch_landings(function: &Function) -> impl Iterator<Item = u64> + '_ {
    function.succ.iter().flat_map(move |(at, targets)| {
        let next = function.insns[at].next_ip();
        targets
            .iter()
            .copied()
            .filter(move |target| *target != next)
    })
}

fn in_holes(function: &Function, payload: &Payload<'_>) -> Vec<Range<usize>> {
    let base = payload.base();
    let mut runs: Vec<(Vec<&Instruction>, u64)> = Vec::new();
    let mut run: Vec<&Instruction> = Vec::new();
    for (at, insn) in &function.insns {
        if payload.contains(*at) || run.last().is_some_and(|last| last.next_ip() != *at) {
            run.clear();
        }
        if payload.contains(*at) {
            continue;
        }

        run.push(insn);
        if insn.flow_control() == FlowControl::UnconditionalBranch && is_near_immediate(insn) {
            runs.push((run.clone(), insn.near_branch_target()));
        }
        if !matches!(
            insn.flow_control(),
            FlowControl::Next | FlowControl::ConditionalBranch | FlowControl::Call
        ) {
            run.clear();
        }
    }

    let mut joined: HashSet<u64> = HashSet::new();
    loop {
        let before = joined.len();
        for (run, target) in &runs {
            let back = payload.contains(*target)
                || parked_ret(payload, *target)
                || joined.contains(target);
            if back {
                joined.insert(run[0].ip());
            }
        }
        if joined.len() == before {
            break;
        }
    }

    runs.iter()
        .filter(|(run, _)| joined.contains(&run[0].ip()))
        .flat_map(|(run, _)| run.iter().filter_map(|insn| rva_range(base, insn)))
        .collect()
}

// spare byte of vmp's 6-byte import form
fn parked_ret(payload: &Payload<'_>, at: u64) -> bool {
    let image = payload.image;
    let rva = (at - payload.base()) as usize;
    let ret = matches!(image.get(rva), Some(0xC3 | 0xC2));
    let site = rva.checked_sub(REL32_LEN);
    let call = site.is_some_and(|site| image.get(site) == Some(&CALL_REL32));
    ret && call
        && site
            .and_then(|site| rel32_target(image, site))
            .is_some_and(|target| payload.contains(payload.base() + target as u64))
}

fn removable(function: &Function, payload: &Payload<'_>) -> Vec<(u64, bool)> {
    let insns = &function.insns;
    let succ = &function.succ;

    let mut factory = InstructionInfoFactory::new();
    let effects: BTreeMap<u64, Effect> = insns
        .iter()
        .map(|(&at, insn)| (at, effect(insn, &mut factory)))
        .collect();
    let live_in = liveness(insns, &effects, succ);

    insns
        .keys()
        .copied()
        .filter(|at| payload.contains(*at))
        .map(|at| {
            let insn = &insns[&at];
            let gone = match insn.flow_control() {
                FlowControl::Next => !kept(&effects[&at], &exit_state(at, succ, &live_in)),
                FlowControl::UnconditionalBranch => {
                    is_near_immediate(insn) && insn.near_branch_target() == insn.next_ip()
                }
                _ => false,
            };
            (at, gone)
        })
        .collect()
}

fn xor_back(restored: &mut [u8], range: Range<usize>, insn: &Instruction, bits: u32) -> bool {
    let same_register = insn.mnemonic() == Mnemonic::Sub
        && insn.op_count() == 2
        && insn.op0_kind() == OpKind::Register
        && insn.op1_kind() == OpKind::Register
        && insn.op0_register() == insn.op1_register();
    if !same_register {
        return false;
    }

    let Some(bytes) = restored.get_mut(range) else {
        return false;
    };
    let prefixed = |byte: &u8| LEGACY_PREFIXES.contains(byte) || (bits == 64 && REX.contains(byte));
    let Some(opcode) = bytes.iter().position(|byte| !prefixed(byte)) else {
        return false;
    };
    if !SUB_OPCODES.contains(&bytes[opcode]) {
        return false;
    }

    bytes[opcode] += TO_XOR;
    true
}

fn jump_back(
    restored: &mut [u8],
    payload: &Payload<'_>,
    push: &Instruction,
    decoded: &BTreeMap<u64, Instruction>,
    dead: &BTreeMap<u64, bool>,
    landings: &HashSet<u64>,
    returns: &HashMap<u64, Instruction>,
) -> Option<Range<u64>> {
    (push.mnemonic() == Mnemonic::Push).then_some(())?;

    let mut at = push.next_ip();
    let last = loop {
        (!landings.contains(&at)).then_some(())?;
        let insn = decoded.get(&at)?;
        match dead.get(&at) {
            Some(true) => at = insn.next_ip(),
            _ => break insn,
        }
    };
    let ret = returns.get(&at).unwrap_or(last);
    (ret.mnemonic() == Mnemonic::Ret && ret.op_count() == 0).then_some(())?;

    let indirect = match payload.bits {
        64 => Code::Jmp_rm64,
        _ => Code::Jmp_rm32,
    };
    let jump = match push.code() {
        Code::Push_r64 | Code::Push_r32 => {
            Instruction::with1(indirect, push.op0_register()).ok()?
        }
        Code::Push_rm64 | Code::Push_rm32 => {
            let mut jump = *push;
            jump.set_code(indirect);
            jump
        }
        Code::Pushd_imm32 => near_jump(payload.bits, u64::from(push.immediate32()))?,
        _ => return None,
    };

    let mut encoder = Encoder::new(payload.bits);
    encoder.encode(&jump, push.ip()).ok()?;
    let encoded = encoder.take_buffer();

    let base = payload.base();
    let room = rva_range(base, push)?.start..rva_range(base, last)?.end;
    (encoded.len() <= room.len()).then_some(())?;
    let bytes = restored.get_mut(room)?;
    bytes[..encoded.len()].copy_from_slice(&encoded);
    nop_fill(&mut bytes[encoded.len()..]);
    Some(push.ip()..last.next_ip())
}

fn returns_at(payload: &Payload<'_>, insn: &Instruction) -> Option<Instruction> {
    (insn.flow_control() == FlowControl::UnconditionalBranch && is_near_immediate(insn))
        .then_some(())?;
    let target = insn.near_branch_target();
    let ret = decode_at(payload.image, payload.base(), payload.bits, target)?;
    (ret.mnemonic() == Mnemonic::Ret && ret.len() <= insn.len()).then_some(ret)
}

fn jump_targets(image: &[u8], code: &[Range<usize>], payload: &Payload<'_>) -> Vec<(usize, usize)> {
    let base = payload.base();
    rel32_sites(image, code, &[JUMP_REL32])
        .filter(|(_, target)| payload.contains(base + *target as u64))
        .collect()
}

struct Reached {
    jumps: HashMap<usize, Option<i64>>,
    machines: BTreeSet<usize>,
}

fn reached_jumps(
    payload: &Payload<'_>,
    code: &[Range<usize>],
    named: &[usize],
) -> (Reached, Reached) {
    let image = payload.image;
    let base = payload.base();
    let width = payload.bits as usize / 8;
    let in_code = |rva: usize| code.iter().any(|range| range.contains(&rva));

    let pointed: Vec<usize> = (0..payload.start())
        .step_by(width)
        .filter(|at| !in_code(*at))
        .filter_map(|at| {
            let value = pointer_at(image, at, width)?;
            usize::try_from(value.checked_sub(base)?).ok()
        })
        .collect();

    let named_only = walk_program(payload, &in_code, named.iter().copied());
    let any_root = walk_program(payload, &in_code, named.iter().chain(&pointed).copied());
    (named_only, any_root)
}

fn walk_program(
    payload: &Payload<'_>,
    in_code: &dyn Fn(usize) -> bool,
    roots: impl Iterator<Item = usize>,
) -> Reached {
    let image = payload.image;
    let base = payload.base();
    let none = BTreeSet::new();
    let mut work: Vec<(usize, bool, Option<i64>)> = roots.map(|rva| (rva, true, Some(0))).collect();

    let mut seen = HashSet::new();
    let mut reached = Reached {
        jumps: HashMap::new(),
        machines: BTreeSet::new(),
    };
    while let Some((at, starts, depth)) = work.pop() {
        if !in_code(at) || !seen.insert(at) {
            continue;
        }
        if starts {
            match payload.entry_kind(base + at as u64) {
                EntryKind::Code => {}
                EntryKind::Machine => {
                    reached.machines.extend(gate_behind(payload, at));
                    continue;
                }
                EntryKind::Api | EntryKind::Unknown => continue,
            }
        }
        let Some(insn) = decode_at(image, base, payload.bits, base + at as u64) else {
            continue;
        };
        let moved = stack_moved(&insn, payload.bits).or_else(|| probed_frame(image, at, &insn));
        let depth = depth.and_then(|depth| Some(depth + moved?));
        let next = (at + insn.len(), false, depth);
        let target = is_near_immediate(&insn)
            .then(|| usize::try_from(insn.near_branch_target().checked_sub(base)?).ok())
            .flatten();

        match insn.flow_control() {
            FlowControl::Next => work.push(next),
            FlowControl::ConditionalBranch => {
                work.extend(
                    target
                        .map(|target| (target, false, depth))
                        .into_iter()
                        .chain([next]),
                );
            }
            FlowControl::UnconditionalBranch => match target {
                Some(target) if payload.contains(base + target as u64) => {
                    let pushed = depth.filter(|depth| *depth <= 0).map(|depth| -depth);
                    reached.jumps.insert(at, pushed);
                }
                Some(target) => work.push((target, true, Some(0))),
                None => {}
            },
            FlowControl::Call | FlowControl::IndirectCall
                if payload.calls_noreturn(&insn, &none, 0, false) =>
            {
                work.extend(
                    target
                        .filter(|target| !payload.contains(base + *target as u64))
                        .map(|target| (target, true, Some(0))),
                );
            }
            FlowControl::Call => match target {
                Some(target) if payload.contains(base + target as u64) => {
                    let back = payload.returns_into_program(&insn);
                    let back = back.and_then(|back| usize::try_from(back.checked_sub(base)?).ok());
                    work.extend(back.map(|back| (back, false, depth)));
                }
                _ => work.extend(
                    target
                        .map(|target| (target, true, Some(0)))
                        .into_iter()
                        .chain([next]),
                ),
            },
            FlowControl::IndirectCall => work.push(next),
            _ => {}
        }
    }
    reached
}

fn gate_behind(payload: &Payload<'_>, start: usize) -> Option<usize> {
    let base = payload.base();
    let mut at = base + start as u64;
    for _ in 0..PROLOGUE_INSNS {
        let insn = decode_at(payload.image, base, payload.bits, at)?;
        match insn.flow_control() {
            FlowControl::Next => at = insn.next_ip(),
            FlowControl::UnconditionalBranch | FlowControl::Call if is_near_immediate(&insn) => {
                let target = insn.near_branch_target();
                let gate = payload.contains(target) && payload.enters_machine(target);
                return gate.then(|| (target - base) as usize);
            }
            _ => return None,
        }
    }
    None
}

fn referenced(payload: &Payload<'_>, sites: &HashSet<usize>, named: &[usize]) -> HashSet<usize> {
    let program = payload
        .image
        .get(..payload.start())
        .unwrap_or(payload.image);
    let base = payload.base();
    let width = payload.bits as usize / 8;
    let (Some(&low), Some(&high)) = (sites.iter().min(), sites.iter().max()) else {
        return HashSet::new();
    };

    let mut found: HashSet<usize> = named
        .iter()
        .copied()
        .filter(|rva| sites.contains(rva))
        .collect();
    let mut note = |rva: usize| {
        if (low..=high).contains(&rva) && sites.contains(&rva) {
            found.insert(rva);
        }
    };
    for at in 0..program.len() {
        let pointer = pointer_at(program, at, width);
        if let Some(rva) = pointer.and_then(|value| usize::try_from(value.checked_sub(base)?).ok())
        {
            note(rva);
        }
        if program[at] == CALL_REL32 {
            rel32_target(program, at).map(&mut note);
        }

        let rip_lea = payload.bits == 64
            && matches!(program[at], REX_W | REX_WR)
            && program.get(at + 1) == Some(&LEA)
            && program
                .get(at + 2)
                .is_some_and(|modrm| modrm & MODRM_DISP32_MASK == MODRM_DISP32);
        if rip_lea {
            relative(program, at + 3, at + RIP_LEA_LEN).map(&mut note);
        }
    }
    found
}

fn pushes_or_pops(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Push
            | Mnemonic::Pushf
            | Mnemonic::Pushfd
            | Mnemonic::Pushfq
            | Mnemonic::Pop
            | Mnemonic::Popf
            | Mnemonic::Popfd
            | Mnemonic::Popfq
    )
}

fn effect(insn: &Instruction, factory: &mut InstructionInfoFactory) -> Effect {
    let info = factory.info(insn);
    let mut reads = [0u8; GPR_COUNT];
    let mut defs = [0u8; GPR_COUNT];
    let mut kills = [0u8; GPR_COUNT];
    let mut keep = info
        .used_memory()
        .iter()
        .any(|memory| writes_access(memory.access()));

    for used in info.used_registers() {
        let register = used.register();
        let Some((index, bytes)) = gpr_bytes(register) else {
            keep |= writes_access(used.access());
            continue;
        };
        if reads_access(used.access()) {
            reads[index] |= read_mask(register);
        }
        match used.access() {
            OpAccess::Write | OpAccess::ReadWrite => {
                defs[index] |= bytes;
                kills[index] |= bytes;
            }
            OpAccess::CondWrite | OpAccess::ReadCondWrite => {
                defs[index] |= bytes;
                reads[index] |= read_mask(register);
            }
            _ => {}
        }
    }

    if matches!(
        insn.flow_control(),
        FlowControl::Call | FlowControl::IndirectCall
    ) {
        reads = [ALL_BYTES; GPR_COUNT]; // ltcg callees take args in any register
    }

    let modified = insn.rflags_modified() & STATUS_RFLAGS;
    let (reads_flags, writes_flags) = match counted_by_register(insn) {
        true => (insn.rflags_read() & STATUS_RFLAGS | modified, 0), // zero count keeps flags
        false => (insn.rflags_read() & STATUS_RFLAGS, modified),
    };

    Effect {
        reads,
        defs,
        kills,
        reads_flags,
        writes_flags,
        keep: keep || side_effect(insn),
    }
}

fn pointer_at(bytes: &[u8], at: usize, width: usize) -> Option<u64> {
    let raw = bytes.get(at..at.checked_add(width)?)?;
    Some(
        raw.iter()
            .rev()
            .fold(0, |value, byte| value << 8 | u64::from(*byte)),
    )
}

fn counted_by_register(insn: &Instruction) -> bool {
    let count = match insn.mnemonic() {
        Mnemonic::Shl
        | Mnemonic::Sal
        | Mnemonic::Shr
        | Mnemonic::Sar
        | Mnemonic::Rol
        | Mnemonic::Ror
        | Mnemonic::Rcl
        | Mnemonic::Rcr => 1,
        Mnemonic::Shld | Mnemonic::Shrd => 2,
        _ => return false,
    };
    insn.op_count() > count && insn.op_kind(count) == OpKind::Register
}

fn reads_access(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Read | OpAccess::ReadWrite | OpAccess::CondRead | OpAccess::ReadCondWrite
    )
}

fn writes_access(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn side_effect(insn: &Instruction) -> bool {
    match insn.flow_control() {
        FlowControl::Next | FlowControl::UnconditionalBranch => {
            pushes_or_pops(insn.mnemonic())
                || matches!(
                    insn.mnemonic(),
                    Mnemonic::In
                        | Mnemonic::Out
                        | Mnemonic::Cpuid
                        | Mnemonic::Rdtsc
                        | Mnemonic::Rdtscp
                        | Mnemonic::Syscall
                        | Mnemonic::Sysenter
                        | Mnemonic::Hlt
                        | Mnemonic::Div
                        | Mnemonic::Idiv
                        | Mnemonic::Fldcw
                        | Mnemonic::Ldmxcsr
                        | Mnemonic::Fninit
                        | Mnemonic::Fnclex
                        | Mnemonic::Emms
                        | Mnemonic::Fxrstor
                        | Mnemonic::Xrstor
                        | Mnemonic::Fldenv
                        | Mnemonic::Frstor
                )
                || insn.has_lock_prefix()
                || insn.rflags_modified() & UNTRACKED_FLAGS != 0
        }
        _ => true,
    }
}

fn gpr_bytes(register: Register) -> Option<(usize, u8)> {
    if !register.is_gpr() {
        return None;
    }

    let mask = match register.size() {
        4 => ALL_BYTES,
        _ => read_mask(register),
    };
    Some((register.full_register().number(), mask))
}

fn read_mask(register: Register) -> u8 {
    if is_high8(register) {
        return 0b10;
    }
    match register.size() {
        1 => 0b1,
        2 => 0b11,
        4 => 0b1111,
        _ => ALL_BYTES,
    }
}

fn is_high8(register: Register) -> bool {
    matches!(
        register,
        Register::AH | Register::BH | Register::CH | Register::DH
    )
}

fn exit_state(at: u64, succ: &BTreeMap<u64, Vec<u64>>, live_in: &BTreeMap<u64, Live>) -> Live {
    let targets = &succ[&at];
    if targets.is_empty() {
        return ALL_LIVE;
    }

    let mut state = Live::default();
    for target in targets {
        let incoming = live_in.get(target).copied().unwrap_or(ALL_LIVE);
        for index in 0..GPR_COUNT {
            state.regs[index] |= incoming.regs[index];
        }
        state.flags |= incoming.flags;
    }
    state
}

fn kept(effect: &Effect, out: &Live) -> bool {
    if effect.keep {
        return true;
    }
    let defs_live = (0..GPR_COUNT).any(|index| effect.defs[index] & out.regs[index] != 0);
    defs_live || effect.writes_flags & out.flags != 0
}

fn liveness(
    insns: &BTreeMap<u64, Instruction>,
    effects: &BTreeMap<u64, Effect>,
    succ: &BTreeMap<u64, Vec<u64>>,
) -> BTreeMap<u64, Live> {
    let mut live_in: BTreeMap<u64, Live> = insns.keys().map(|&at| (at, Live::default())).collect();

    loop {
        let mut changed = false;
        for &at in insns.keys().rev() {
            let out = exit_state(at, succ, &live_in);
            let effect = &effects[&at];

            let mut state = out;
            if kept(effect, &out) {
                for index in 0..GPR_COUNT {
                    state.regs[index] &= !effect.kills[index];
                    state.regs[index] |= effect.reads[index];
                }
                state.flags &= !effect.writes_flags;
                state.flags |= effect.reads_flags;
            }

            if state != live_in[&at] {
                live_in.insert(at, state);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    live_in
}
