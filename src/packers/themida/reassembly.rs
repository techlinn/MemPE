use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{BlockEncoder, BlockEncoderOptions, Code, Instruction, InstructionBlock, Mnemonic};

use super::mutated_function::{Body, End};
use crate::unpack::x86::branches::{is_near_immediate, near_jump, retarget};
use crate::unpack::x86::opcodes::intel_nop;

const ALIGNMENT: u64 = 16;
const PLAIN_NOP: usize = 8; // msvc pads longer nops with operand size prefixes
const OPERAND_SIZE: u8 = 0x66;
const LONGEST_NOP: usize = 15;

pub(super) enum Piece {
    Code(Vec<Instruction>),
    Jump(u64),
    Padding,
}

#[derive(Clone, Copy)]
enum Item {
    Label(u64),
    Insn(Instruction),
    Branch(Instruction, u64),
    Padding,
}

pub(super) struct Laid {
    pub(super) code: Vec<Instruction>,
    pub(super) padding: BTreeSet<u64>,
}

pub(super) fn lay_out(body: &Body, pieces: &BTreeMap<u64, Piece>, bits: u32) -> Option<Laid> {
    let mut items = Vec::new();
    let mut placed = BTreeSet::new();
    let mut work = vec![body.entry];

    while let Some(start) = work.pop() {
        let mut at = start;
        loop {
            if !placed.insert(at) {
                items.push(Item::Branch(near_jump(bits, 0)?, at));
                break;
            }

            let block = body.blocks.get(&at)?;
            items.push(Item::Label(at));
            match pieces.get(&at)? {
                Piece::Jump(next) => {
                    items.push(Item::Branch(near_jump(bits, 0)?, *next));
                    work.insert(0, *next);
                    break;
                }
                Piece::Code(code) => items.extend(code.iter().copied().map(Item::Insn)),
                Piece::Padding => items.push(Item::Padding),
            }

            match &block.end {
                End::Next(next) => at = *next,
                End::Conditional(branch) => {
                    let target = branch.near_branch_target();
                    match body.blocks.contains_key(&target) {
                        true => {
                            items.push(Item::Branch(*branch, target));
                            work.push(target);
                        }
                        false => items.push(Item::Insn(*branch)),
                    }
                    at = branch.next_ip();
                }
                End::Exit(exit) => {
                    items.push(Item::Insn(*exit));
                    break;
                }
            }
        }
        work.retain(|start| !placed.contains(start));
    }

    resolve(drop_needless_jumps(items), bits)
}

fn drop_needless_jumps(items: Vec<Item>) -> Vec<Item> {
    let falls_into = |index: usize, target: u64| {
        items[index + 1..]
            .iter()
            .take_while(|next| matches!(next, Item::Label(_)))
            .any(|next| matches!(next, Item::Label(label) if *label == target))
    };
    let needless = |index: usize, item: &Item| match item {
        Item::Branch(insn, target) => {
            insn.mnemonic() == Mnemonic::Jmp && falls_into(index, *target)
        }
        _ => false,
    };

    items
        .iter()
        .enumerate()
        .filter(|(index, item)| !needless(*index, item))
        .map(|(_, item)| *item)
        .collect()
}

fn resolve(items: Vec<Item>, bits: u32) -> Option<Laid> {
    let count = items
        .iter()
        .filter(|item| !matches!(item, Item::Label(_)))
        .count() as u64;
    let first = match bits {
        64 => u64::MAX - count,
        _ => u64::from(u32::MAX) - count,
    };

    let mut labels = BTreeMap::new();
    let mut code = Vec::new();
    let mut branches = Vec::new();
    let mut padding = BTreeSet::new();
    for item in items {
        let ip = first + code.len() as u64;
        match item {
            Item::Label(label) => {
                labels.insert(label, ip);
            }
            Item::Insn(mut insn) => {
                insn.set_ip(ip);
                code.push(insn);
            }
            Item::Branch(mut insn, target) => {
                insn.set_ip(ip);
                branches.push((code.len(), target));
                code.push(insn);
            }
            Item::Padding => {
                let mut insn = Instruction::with(Code::Nopd);
                insn.set_ip(ip);
                padding.insert(ip);
                code.push(insn);
            }
        }
    }

    for (index, target) in branches {
        let label = *labels.get(&target)?;
        retarget(code.get_mut(index)?, label);
    }
    Some(Laid { code, padding })
}

pub(super) fn encode(
    code: &[Instruction],
    padding: &BTreeSet<u64>,
    bits: u32,
    at: u64,
) -> Option<Vec<u8>> {
    let mut code = code.to_vec();

    loop {
        let encoded = BlockEncoder::encode(
            bits,
            InstructionBlock::new(&code, at),
            BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
        )
        .ok()?;

        let aligning = code
            .iter()
            .position(|insn| insn.mnemonic() == Mnemonic::Nop && padding.contains(&insn.ip()));
        let Some(index) = aligning else {
            return Some(encoded.code_buffer);
        };

        let offset = u64::from(*encoded.new_instruction_offsets.get(index)?);
        let length = ((ALIGNMENT - (at + offset) % ALIGNMENT) % ALIGNMENT) as usize;
        let ip = code.get(index)?.ip();
        match length {
            0 => {
                let next = code.get(index + 1)?.ip();
                retarget_all(&mut code, ip, next);
                code.remove(index);
            }
            length => {
                let mut filler = Instruction::with_declare_byte(&nop(length)).ok()?;
                filler.set_ip(ip);
                *code.get_mut(index)? = filler;
            }
        }
    }
}

pub(super) fn nops(length: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(length);
    while bytes.len() < length {
        bytes.extend(nop((length - bytes.len()).min(LONGEST_NOP)));
    }
    bytes
}

fn nop(length: usize) -> Vec<u8> {
    let plain = length.min(PLAIN_NOP);
    let mut bytes = vec![OPERAND_SIZE; length - plain];
    bytes.extend_from_slice(intel_nop(plain));
    bytes
}

pub(super) fn retarget_all(code: &mut [Instruction], from: u64, to: u64) {
    for insn in code {
        if is_near_immediate(insn) && insn.near_branch_target() == from {
            retarget(insn, to);
        }
    }
}
