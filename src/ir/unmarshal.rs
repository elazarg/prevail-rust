// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Pure helper functions ported from `src/ir/unmarshal.cpp`.

use std::collections::BTreeSet;
use std::rc::Rc;

use crate::cfg::label::Label;
use crate::ir::syntax::{
    Atomic, AtomicOp, Bin, BinOp, Call, CallBtf, CallKind, CallLocal, Callx, Condition,
    ConditionOp, Deref, Exit, Imm, Instruction, InstructionSeq, Jmp, LoadMapAddress, LoadMapFd,
    LoadPseudo, Mem, Packet, PseudoAddress, PseudoAddressKind, Reg, Un, UnOp, Value,
};
use crate::platform::EbpfPlatform;
use crate::spec::config::EbpfVerifierOptions;
use crate::spec::ebpf_base::EbpfReturnType;
use crate::spec::type_descriptors::ProgramInfo;
use crate::spec::vm_isa::*;

use crate::linux::linux_platform::conformance_groups;

/// `rX <op>= 32` on 64 bits.
fn shift32(dst: Reg, op: BinOp) -> Instruction {
    Instruction::Bin(Bin {
        op,
        dst,
        v: Value::Imm(Imm { v: 32 }),
        is64: true,
        lddw: false,
    })
}

/// The labels that control can reach other than by falling through: jump and local call targets,
/// and the functions whose address is loaded by an lddw.
fn branch_targets(prog: &InstructionSeq) -> BTreeSet<Label> {
    prog.iter()
        .filter_map(|(_, ins, _)| match ins {
            Instruction::Jmp(jmp) => Some(jmp.target.clone()),
            Instruction::CallLocal(call) => Some(call.target.clone()),
            Instruction::LoadPseudo(LoadPseudo { addr, .. })
                if addr.kind == PseudoAddressKind::CodeAddr =>
            {
                Some(Label::new(addr.imm))
            }
            _ => None,
        })
        .collect()
}

/// Merge `(rX <<= 32; rX >>>= 32)` into `wX = rX`
///       `(rX <<= 32; rX >>= 32)`  into `rX s32= rX`.
///
/// The pair must lie in one basic block: a merge drops the label of the second shift, so it is done
/// only when nothing branches there.
fn merge_shift_pairs(prog: InstructionSeq) -> InstructionSeq {
    let targets = branch_targets(&prog);
    let mut merged = InstructionSeq::with_capacity(prog.len());
    let mut iter = prog.into_iter().peekable();
    while let Some((label, ins, line_info)) = iter.next() {
        if let Instruction::Bin(shl) = &ins
            && ins == shift32(shl.dst, BinOp::LSH)
            && let Some((next_label, next_ins, _)) = iter.peek()
            && !targets.contains(next_label)
        {
            let dst = shl.dst;
            let replacement = if *next_ins == shift32(dst, BinOp::RSH) {
                Some((BinOp::MOV, false))
            } else if *next_ins == shift32(dst, BinOp::ARSH) {
                Some((BinOp::MOVSX32, true))
            } else {
                None
            };
            if let Some((op, is64)) = replacement {
                iter.next();
                let mov = Instruction::Bin(Bin {
                    op,
                    dst,
                    v: Value::Reg(dst),
                    is64,
                    lddw: false,
                });
                merged.push((label, mov, line_info));
                continue;
            }
        }
        merged.push((label, ins, line_info));
    }
    merged
}

/// Returns true if the opcode class is a load (LD/LDX), false for store (ST/STX).
fn get_mem_is_load(opcode: u8) -> bool {
    match opcode & INST_CLS_MASK {
        INST_CLS_LD | INST_CLS_LDX => true,
        INST_CLS_ST | INST_CLS_STX => false,
        _ => unreachable!("unexpected opcode class in {opcode:#04x}"),
    }
}

/// Sign-extend a 32-bit signed integer to a 64-bit unsigned integer.
fn sign_extend(imm: i32) -> u64 {
    imm as i64 as u64
}

/// Map a `JmpOp` to the corresponding `ConditionOp` for conditional jumps.
///
/// JA, CALL, and EXIT are non-conditional and produce a default `ConditionOp::EQ`
/// (the caller handles these cases before reaching this function).
fn jmp_op_to_cond(op: JmpOp) -> ConditionOp {
    match op {
        JmpOp::JA => ConditionOp::EQ, // goto -- handled before reaching here
        JmpOp::JEQ => ConditionOp::EQ,
        JmpOp::JGT => ConditionOp::GT,
        JmpOp::JGE => ConditionOp::GE,
        JmpOp::JSET => ConditionOp::SET,
        JmpOp::JNE => ConditionOp::NE,
        JmpOp::JSGT => ConditionOp::SGT,
        JmpOp::JSGE => ConditionOp::SGE,
        JmpOp::CALL => ConditionOp::EQ, // call -- handled before reaching here
        JmpOp::EXIT => ConditionOp::EQ, // exit -- handled before reaching here
        JmpOp::JLT => ConditionOp::LT,
        JmpOp::JLE => ConditionOp::LE,
        JmpOp::JSLT => ConditionOp::SLT,
        JmpOp::JSLE => ConditionOp::SLE,
    }
}

#[derive(Debug, PartialEq)]
pub enum UnmarshalError {
    InvalidInstruction { pc: usize, message: String },
    InvalidOptions(String),
}

impl std::fmt::Display for UnmarshalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UnmarshalError::InvalidInstruction { pc, message } => write!(f, "{pc}: {message}"),
            UnmarshalError::InvalidOptions(msg) => write!(f, "Invalid verifier options: {msg}"),
        }
    }
}

impl std::error::Error for UnmarshalError {}

impl UnmarshalError {
    fn invalid(pc: usize, msg: impl Into<String>) -> Self {
        Self::InvalidInstruction {
            pc,
            message: msg.into(),
        }
    }

    fn invalid_opcode(pc: usize, msg: &str, opcode: u8) -> Self {
        Self::InvalidInstruction {
            pc,
            message: format!("{msg} op 0x{opcode:x}"),
        }
    }
}

struct Unmarshaller<'a> {
    notes: &'a mut Vec<Vec<String>>,
    info: &'a ProgramInfo,
    platform: &'a dyn EbpfPlatform,
    subprogram_stack_size: i32,
}

impl<'a> Unmarshaller<'a> {
    fn note(&mut self, what: String) {
        if let Some(last) = self.notes.last_mut() {
            last.push(what);
        }
    }

    fn note_next_pc(&mut self) {
        self.notes.push(Vec::new());
    }

    fn get_alu_op(
        &mut self,
        pc: usize,
        inst: &EbpfInst,
    ) -> Result<Result<BinOp, UnOp>, UnmarshalError> {
        let alu_op = AluOp::from_opcode(inst.opcode)
            .ok_or_else(|| UnmarshalError::invalid_opcode(pc, "bad instruction", inst.opcode))?;

        match alu_op {
            AluOp::DIV => match inst.offset {
                0 => Ok(Ok(BinOp::UDIV)),
                1 => Ok(Ok(BinOp::SDIV)),
                _ => Err(UnmarshalError::invalid_opcode(
                    pc,
                    "invalid offset for",
                    inst.opcode,
                )),
            },
            AluOp::MOD => match inst.offset {
                0 => Ok(Ok(BinOp::UMOD)),
                1 => Ok(Ok(BinOp::SMOD)),
                _ => Err(UnmarshalError::invalid_opcode(
                    pc,
                    "invalid offset for",
                    inst.opcode,
                )),
            },
            AluOp::MOV => {
                if inst.offset > 0 && (inst.opcode & INST_SRC_REG) == 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero offset for",
                        inst.opcode,
                    ));
                }
                match inst.offset {
                    0 => Ok(Ok(BinOp::MOV)),
                    8 => Ok(Ok(BinOp::MOVSX8)),
                    16 => Ok(Ok(BinOp::MOVSX16)),
                    // The 32-bit sign-extending move exists only in class ALU64 ({MOV, X, ALU}
                    // sign-extends 8-bit and 16-bit operands only), so offset 32 is not a valid
                    // encoding for opcode 0xbc.
                    32 if (inst.opcode & INST_CLS_MASK) == INST_CLS_ALU64 => Ok(Ok(BinOp::MOVSX32)),
                    _ => Err(UnmarshalError::invalid_opcode(
                        pc,
                        "invalid offset for",
                        inst.opcode,
                    )),
                }
            }
            _ => {
                // All the rest require a zero offset
                if inst.offset != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero offset for",
                        inst.opcode,
                    ));
                }

                match alu_op {
                    AluOp::ADD => Ok(Ok(BinOp::ADD)),
                    AluOp::SUB => Ok(Ok(BinOp::SUB)),
                    AluOp::MUL => Ok(Ok(BinOp::MUL)),
                    AluOp::OR => Ok(Ok(BinOp::OR)),
                    AluOp::AND => Ok(Ok(BinOp::AND)),
                    AluOp::LSH => Ok(Ok(BinOp::LSH)),
                    AluOp::RSH => Ok(Ok(BinOp::RSH)),
                    AluOp::NEG => {
                        if (inst.opcode & INST_SRC_REG) != 0 || inst.src_raw() != 0 {
                            return Err(UnmarshalError::invalid_opcode(
                                pc,
                                "bad instruction",
                                inst.opcode,
                            ));
                        }
                        if inst.imm != 0 {
                            return Err(UnmarshalError::invalid_opcode(
                                pc,
                                "nonzero imm for",
                                inst.opcode,
                            ));
                        }
                        Ok(Err(UnOp::NEG))
                    }
                    AluOp::XOR => Ok(Ok(BinOp::XOR)),
                    AluOp::ARSH => {
                        if (inst.opcode & INST_CLS_MASK) == INST_CLS_ALU {
                            self.note("arsh32 is not allowed".to_string());
                        }
                        Ok(Ok(BinOp::ARSH))
                    }
                    AluOp::END => {
                        if inst.src_raw() != 0 {
                            return Err(UnmarshalError::invalid_opcode(
                                pc,
                                "bad instruction",
                                inst.opcode,
                            ));
                        }
                        if (inst.opcode & INST_CLS_MASK) == INST_CLS_ALU64 {
                            if (inst.opcode & INST_END_BE) != 0 {
                                return Err(UnmarshalError::invalid_opcode(
                                    pc,
                                    "bad instruction",
                                    inst.opcode,
                                ));
                            }
                            match inst.imm {
                                16 => Ok(Err(UnOp::SWAP16)),
                                32 => Ok(Err(UnOp::SWAP32)),
                                64 => Ok(Err(UnOp::SWAP64)),
                                _ => Err(UnmarshalError::invalid(pc, "unsupported immediate")),
                            }
                        } else {
                            match inst.imm {
                                16 => Ok(Err(if (inst.opcode & INST_END_BE) != 0 {
                                    UnOp::BE16
                                } else {
                                    UnOp::LE16
                                })),
                                32 => Ok(Err(if (inst.opcode & INST_END_BE) != 0 {
                                    UnOp::BE32
                                } else {
                                    UnOp::LE32
                                })),
                                64 => Ok(Err(if (inst.opcode & INST_END_BE) != 0 {
                                    UnOp::BE64
                                } else {
                                    UnOp::LE64
                                })),
                                _ => Err(UnmarshalError::invalid(pc, "unsupported immediate")),
                            }
                        }
                    }
                    // DIV, MOD, MOV are handled above; this arm is unreachable
                    // but required for exhaustiveness.
                    AluOp::DIV | AluOp::MOD | AluOp::MOV => unreachable!(),
                }
            }
        }
    }

    fn make_alu_op(
        &mut self,
        pc: usize,
        inst: &EbpfInst,
        options: &EbpfVerifierOptions,
    ) -> Result<Instruction, UnmarshalError> {
        let is64 = (inst.opcode & INST_CLS_MASK) == INST_CLS_ALU64;

        if inst.dst() == R10_STACK_POINTER {
            return Err(UnmarshalError::invalid(pc, "invalid target r10"));
        }
        if inst.dst() > R10_STACK_POINTER || inst.src() > R10_STACK_POINTER {
            return Err(UnmarshalError::invalid(pc, "bad register"));
        }

        match self.get_alu_op(pc, inst)? {
            Err(op) => Ok(Instruction::Un(Un {
                op,
                dst: inst.dst(),
                is64,
            })),
            Ok(op) => {
                let v = if (inst.opcode & INST_SRC_REG) != 0 {
                    if inst.imm != 0 {
                        return Err(UnmarshalError::invalid_opcode(
                            pc,
                            "nonzero imm for",
                            inst.opcode,
                        ));
                    }
                    Value::Reg(inst.src())
                } else {
                    if inst.src_raw() != 0 {
                        return Err(UnmarshalError::invalid_opcode(
                            pc,
                            "bad instruction",
                            inst.opcode,
                        ));
                    }
                    Value::Imm(Imm {
                        v: sign_extend(inst.imm),
                    })
                };

                let ins = Bin {
                    op,
                    dst: inst.dst(),
                    v,
                    is64,
                    lddw: false,
                };

                if !options.runtime.allow_division_by_zero
                    && matches!(op, BinOp::UDIV | BinOp::UMOD | BinOp::SDIV | BinOp::SMOD)
                    && let Value::Imm(imm) = ins.v
                    && imm.v == 0
                {
                    self.note("division by zero".to_string());
                }

                Ok(Instruction::Bin(ins))
            }
        }
    }

    fn make_mem_op(&mut self, pc: usize, inst: &EbpfInst) -> Result<Instruction, UnmarshalError> {
        if inst.dst() > R10_STACK_POINTER || inst.src() > R10_STACK_POINTER {
            return Err(UnmarshalError::invalid(pc, "bad register"));
        }

        let width = AccessSize::from_opcode(inst.opcode);

        let is_ld = (inst.opcode & INST_CLS_MASK) == INST_CLS_LD;

        match inst.opcode & INST_MODE_MASK {
            INST_MODE_IMM => Err(UnmarshalError::invalid_opcode(
                pc,
                "bad instruction",
                inst.opcode,
            )),
            INST_MODE_ABS => {
                if !is_ld || width == AccessSize::DWord {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }
                if inst.dst_raw() != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero dst for register",
                        inst.opcode,
                    ));
                }
                if inst.src_raw() > 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }
                if inst.offset != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero offset for",
                        inst.opcode,
                    ));
                }
                Ok(Instruction::Packet(Packet {
                    width,
                    offset: inst.imm,
                    regoffset: None,
                }))
            }
            INST_MODE_IND => {
                if !is_ld || width == AccessSize::DWord {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }
                if inst.dst_raw() != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero dst for register",
                        inst.opcode,
                    ));
                }
                if inst.src() > R10_STACK_POINTER {
                    return Err(UnmarshalError::invalid(pc, "bad register"));
                }
                if inst.offset != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero offset for",
                        inst.opcode,
                    ));
                }
                Ok(Instruction::Packet(Packet {
                    width,
                    offset: inst.imm,
                    regoffset: Some(inst.src()),
                }))
            }
            INST_MODE_MEM => {
                if is_ld {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }
                let is_load = get_mem_is_load(inst.opcode);
                if is_load && inst.dst() == R10_STACK_POINTER {
                    return Err(UnmarshalError::invalid(pc, "cannot modify r10"));
                }
                let is_imm = (inst.opcode & 1) == 0;
                if is_imm && inst.src_raw() != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }
                if !is_imm && inst.imm != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero imm for",
                        inst.opcode,
                    ));
                }

                let basereg = if is_load { inst.src() } else { inst.dst() };

                // (CPP) TODO: Stack access bounds check
                // C++: if (basereg == R10_STACK_POINTER && (inst.offset + ...))

                Ok(Instruction::Mem(Mem {
                    access: Deref {
                        width,
                        basereg,
                        offset: inst.offset as i32,
                    },
                    value: if is_load {
                        Value::Reg(inst.dst())
                    } else if is_imm {
                        Value::Imm(Imm {
                            v: sign_extend(inst.imm),
                        })
                    } else {
                        Value::Reg(inst.src())
                    },
                    is_load,
                    is_signed: false,
                }))
            }
            INST_MODE_MEMSX => {
                // Sign-extending loads are only valid for LDX B/H/W forms.
                if (inst.opcode & INST_CLS_MASK) != INST_CLS_LDX || width == AccessSize::DWord {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }
                if inst.dst() == R10_STACK_POINTER {
                    return Err(UnmarshalError::invalid(pc, "cannot modify r10"));
                }
                if inst.imm != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero imm for",
                        inst.opcode,
                    ));
                }
                if inst.src() == R10_STACK_POINTER
                    && (i32::from(inst.offset) + width.bytes() > 0
                        || i32::from(inst.offset) < -self.subprogram_stack_size)
                {
                    self.note("Stack access out of bounds".to_string());
                }
                Ok(Instruction::Mem(Mem {
                    access: Deref {
                        width,
                        basereg: inst.src(),
                        offset: i32::from(inst.offset),
                    },
                    value: Value::Reg(inst.dst()),
                    is_load: true,
                    is_signed: true,
                }))
            }
            INST_MODE_ATOMIC => {
                if (inst.opcode & INST_CLS_MASK) != INST_CLS_STX
                    || ((inst.opcode & INST_SIZE_MASK) != INST_SIZE_W
                        && (inst.opcode & INST_SIZE_MASK) != INST_SIZE_DW)
                {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }

                let op = match inst.imm & !INST_FETCH as i32 {
                    x if x == AtomicOp::ADD as i32 => AtomicOp::ADD,
                    x if x == AtomicOp::OR as i32 => AtomicOp::OR,
                    x if x == AtomicOp::AND as i32 => AtomicOp::AND,
                    x if x == AtomicOp::XOR as i32 => AtomicOp::XOR,
                    x if x == AtomicOp::XCHG as i32 => {
                        if (inst.imm & INST_FETCH as i32) == 0 {
                            return Err(UnmarshalError::invalid(pc, "unsupported immediate"));
                        }
                        AtomicOp::XCHG
                    }
                    x if x == AtomicOp::CMPXCHG as i32 => {
                        if (inst.imm & INST_FETCH as i32) == 0 {
                            return Err(UnmarshalError::invalid(pc, "unsupported immediate"));
                        }
                        AtomicOp::CMPXCHG
                    }
                    _ => return Err(UnmarshalError::invalid(pc, "unsupported immediate")),
                };

                Ok(Instruction::Atomic(Atomic {
                    op,
                    fetch: (inst.imm & INST_FETCH as i32) != 0,
                    access: Deref {
                        width,
                        basereg: inst.dst(),
                        offset: inst.offset as i32,
                    },
                    valreg: inst.src(),
                }))
            }
            _ => Err(UnmarshalError::invalid_opcode(
                pc,
                "bad instruction",
                inst.opcode,
            )),
        }
    }

    fn make_lddw(
        &self,
        pc: usize,
        inst: &EbpfInst,
        next_imm: i32,
        insts: &[EbpfInst],
    ) -> Result<Instruction, UnmarshalError> {
        if pc >= insts.len() - 1 {
            return Err(UnmarshalError::invalid(pc, "incomplete lddw"));
        }
        let next = &insts[pc + 1];
        if next.opcode != 0 || next.dst_raw() != 0 || next.src_raw() != 0 || next.offset != 0 {
            return Err(UnmarshalError::invalid(pc, "invalid lddw"));
        }
        if inst.offset != 0 {
            return Err(UnmarshalError::invalid_opcode(
                pc,
                "nonzero offset for",
                inst.opcode,
            ));
        }
        if inst.dst() == R10_STACK_POINTER {
            return Err(UnmarshalError::invalid(pc, "invalid target r10"));
        }
        if inst.dst() > R10_STACK_POINTER {
            return Err(UnmarshalError::invalid(pc, "bad register"));
        }

        match inst.src_raw() {
            INST_LD_MODE_IMM => {
                let pseudo_kind = if self.info.extern_address_offsets.contains(&pc) {
                    Some(PseudoAddressKind::ExternAddr)
                } else if self.info.func_address_offsets.contains(&pc) {
                    Some(PseudoAddressKind::FuncAddr)
                } else {
                    None
                };
                if let Some(kind) = pseudo_kind {
                    return Ok(Instruction::LoadPseudo(LoadPseudo {
                        dst: inst.dst(),
                        addr: PseudoAddress {
                            kind,
                            imm: inst.imm,
                            next_imm,
                        },
                    }));
                }
                Ok(Instruction::Bin(Bin {
                    op: BinOp::MOV,
                    dst: inst.dst(),
                    v: Value::Imm(Imm {
                        v: merge(inst.imm, next_imm),
                    }),
                    is64: true,
                    lddw: true,
                }))
            }
            INST_LD_MODE_MAP_FD => {
                if next.imm != 0 {
                    return Err(UnmarshalError::invalid(pc, "lddw uses reserved fields"));
                }
                Ok(Instruction::LoadMapFd(LoadMapFd {
                    dst: inst.dst(),
                    mapfd: inst.imm,
                }))
            }
            INST_LD_MODE_MAP_VALUE => Ok(Instruction::LoadMapAddress(LoadMapAddress {
                dst: inst.dst(),
                mapfd: inst.imm,
                offset: next_imm,
            })),
            INST_LD_MODE_VARIABLE_ADDR => {
                if next.imm != 0 {
                    return Err(UnmarshalError::invalid(pc, "lddw uses reserved fields"));
                }
                Ok(Instruction::LoadPseudo(LoadPseudo {
                    dst: inst.dst(),
                    addr: PseudoAddress {
                        kind: PseudoAddressKind::VariableAddr,
                        imm: inst.imm,
                        next_imm,
                    },
                }))
            }
            INST_LD_MODE_CODE_ADDR => {
                if next.imm != 0 {
                    return Err(UnmarshalError::invalid(pc, "lddw uses reserved fields"));
                }
                // The encoded imm is relative to the next slot, like a local call; the IR carries
                // the target's label.
                Ok(Instruction::LoadPseudo(LoadPseudo {
                    dst: inst.dst(),
                    addr: PseudoAddress {
                        kind: PseudoAddressKind::CodeAddr,
                        imm: Self::jump_target(inst.imm, insts, pc)?.from,
                        next_imm,
                    },
                }))
            }
            INST_LD_MODE_MAP_BY_IDX => {
                if next.imm != 0 {
                    return Err(UnmarshalError::invalid(pc, "lddw uses reserved fields"));
                }
                Ok(Instruction::LoadPseudo(LoadPseudo {
                    dst: inst.dst(),
                    addr: PseudoAddress {
                        kind: PseudoAddressKind::MapByIdx,
                        imm: inst.imm,
                        next_imm,
                    },
                }))
            }
            INST_LD_MODE_MAP_VALUE_BY_IDX => Ok(Instruction::LoadPseudo(LoadPseudo {
                dst: inst.dst(),
                addr: PseudoAddress {
                    kind: PseudoAddressKind::MapValueByIdx,
                    imm: inst.imm,
                    next_imm,
                },
            })),
            _ => Err(UnmarshalError::invalid_opcode(
                pc,
                "bad instruction",
                inst.opcode,
            )),
        }
    }

    fn jump_target(offset: i32, insts: &[EbpfInst], pc: usize) -> Result<Label, UnmarshalError> {
        let target = (pc as i64 + 1).wrapping_add(i64::from(offset));
        let target = usize::try_from(target)
            .ok()
            .filter(|&target| target < insts.len())
            .ok_or_else(|| UnmarshalError::invalid(pc, "jump out of bounds"))?;
        if insts[target].opcode == 0 {
            return Err(UnmarshalError::invalid(pc, "jump to middle of lddw"));
        }
        Ok(Label::new(target as i32))
    }

    fn make_jmp(
        &self,
        pc: usize,
        inst: &EbpfInst,
        insts: &[EbpfInst],
    ) -> Result<Instruction, UnmarshalError> {
        let jmp_op = JmpOp::from_opcode(inst.opcode)
            .ok_or_else(|| UnmarshalError::invalid_opcode(pc, "bad instruction", inst.opcode))?;
        match jmp_op {
            JmpOp::CALL => {
                if (inst.opcode & INST_CLS_MASK) != INST_CLS_JMP {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }
                if inst.src_raw() > INST_CALL_BTF_HELPER {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }

                if inst.src_raw() == INST_CALL_LOCAL {
                    if inst.offset != 0 {
                        return Err(UnmarshalError::invalid_opcode(
                            pc,
                            "nonzero offset for",
                            inst.opcode,
                        ));
                    }
                    if (inst.opcode & INST_SRC_REG) != 0 {
                        return Err(UnmarshalError::invalid_opcode(
                            pc,
                            "bad instruction",
                            inst.opcode,
                        ));
                    }
                    if inst.dst_raw() != 0 {
                        return Err(UnmarshalError::invalid_opcode(
                            pc,
                            "nonzero dst for register",
                            inst.opcode,
                        ));
                    }
                    return Ok(Instruction::CallLocal(CallLocal {
                        target: Self::jump_target(inst.imm, insts, pc)?,
                        stack_frame_prefix: Rc::from(""),
                    }));
                }

                if (inst.opcode & INST_SRC_REG) != 0 {
                    // Register-call opcode form is reserved for callx and must not be
                    // used for src-based call modes.
                    if inst.src_raw() != 0 {
                        return Err(UnmarshalError::invalid_opcode(
                            pc,
                            "bad instruction",
                            inst.opcode,
                        ));
                    }
                    if inst.offset != 0 {
                        return Err(UnmarshalError::invalid_opcode(
                            pc,
                            "nonzero offset for",
                            inst.opcode,
                        ));
                    }
                    // Callx
                    if inst.dst() > R10_STACK_POINTER {
                        return Err(UnmarshalError::invalid(pc, "bad register"));
                    }
                    if inst.imm != 0 {
                        if inst.dst_raw() > 0 {
                            return Err(UnmarshalError::invalid_opcode(
                                pc,
                                "nonzero imm for",
                                inst.opcode,
                            ));
                        }
                        if inst.imm < 0 || inst.imm > R10_STACK_POINTER.v as i32 {
                            return Err(UnmarshalError::invalid(pc, "bad register"));
                        }
                        return Ok(Instruction::Callx(Callx {
                            func: Reg { v: inst.imm as u8 },
                        }));
                    }
                    return Ok(Instruction::Callx(Callx { func: inst.dst() }));
                }

                if inst.src_raw() == INST_CALL_BTF_HELPER {
                    if inst.dst_raw() != 0 {
                        return Err(UnmarshalError::invalid_opcode(
                            pc,
                            "nonzero dst for register",
                            inst.opcode,
                        ));
                    }
                    if inst.offset < 0 {
                        return Err(UnmarshalError::invalid_opcode(
                            pc,
                            "negative module for",
                            inst.opcode,
                        ));
                    }
                    return Ok(Instruction::CallBtf(CallBtf {
                        btf_id: inst.imm,
                        module: inst.offset,
                    }));
                }

                if inst.dst_raw() != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero dst for register",
                        inst.opcode,
                    ));
                }
                if inst.offset != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero offset for",
                        inst.opcode,
                    ));
                }

                if self.info.builtin_call_offsets.contains(&pc) {
                    if let Some(builtin_call) = self.platform.get_builtin_call(inst.imm) {
                        return Ok(Instruction::Call(builtin_call));
                    }
                    return Ok(Instruction::Call(Call {
                        func: inst.imm,
                        kind: CallKind::Helper,
                        module: 0,
                        name: Rc::from(inst.imm.to_string()),
                        is_supported: false,
                        unsupported_reason: Rc::from(
                            "helper function is unavailable on this platform",
                        ),
                        contract: crate::ir::syntax::CallContract::default(),
                        stack_frame_prefix: Rc::from(""),
                    }));
                }

                if !self
                    .platform
                    .is_helper_usable(inst.imm, &self.info.program_type)
                {
                    let name = self
                        .platform
                        .try_get_helper_prototype(inst.imm)
                        .map(|p| p.name.to_string())
                        .unwrap_or_else(|| inst.imm.to_string());
                    return Ok(Instruction::Call(Call {
                        func: inst.imm,
                        kind: CallKind::Helper,
                        module: 0,
                        name: Rc::from(name),
                        is_supported: false,
                        unsupported_reason: Rc::from(
                            "helper function is unavailable on this platform",
                        ),
                        contract: crate::ir::syntax::CallContract::default(),
                        stack_frame_prefix: Rc::from(""),
                    }));
                }

                Ok(Instruction::Call(make_call(inst.imm, self.platform)))
            }
            JmpOp::EXIT => {
                if (inst.opcode & INST_CLS_MASK) != INST_CLS_JMP
                    || (inst.opcode & INST_SRC_REG) != 0
                {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }
                if inst.src_raw() != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }
                if inst.dst_raw() != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero dst for register",
                        inst.opcode,
                    ));
                }
                if inst.imm != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero imm for",
                        inst.opcode,
                    ));
                }
                if inst.offset != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero offset for",
                        inst.opcode,
                    ));
                }
                Ok(Instruction::Exit(Exit {
                    stack_frame_prefix: Rc::from(""),
                    after_tail_call: false,
                }))
            }
            JmpOp::JA => {
                if (inst.opcode & INST_CLS_MASK) != INST_CLS_JMP
                    && (inst.opcode & INST_CLS_MASK) != INST_CLS_JMP32
                {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }
                if (inst.opcode & INST_SRC_REG) != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }
                if (inst.opcode & INST_CLS_MASK) == INST_CLS_JMP && inst.imm != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero imm for",
                        inst.opcode,
                    ));
                }
                if (inst.opcode & INST_CLS_MASK) == INST_CLS_JMP32 && inst.offset != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero offset for",
                        inst.opcode,
                    ));
                }
                if inst.dst_raw() != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero dst for register",
                        inst.opcode,
                    ));
                }
                // An unconditional jump never uses a source register, so the src
                // field must be zero (the conditional-jump branch below validates
                // its src field the same way).
                if inst.src_raw() != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }

                let offset = if inst.opcode == INST_OP_JA32 {
                    inst.imm
                } else {
                    inst.offset as i32
                };
                Ok(Instruction::Jmp(Jmp {
                    cond: None,
                    target: Self::jump_target(offset, insts, pc)?,
                }))
            }
            // All other JmpOp variants are conditional jumps
            _ => {
                let is64 = (inst.opcode & INST_CLS_MASK) == INST_CLS_JMP;

                let cond_op = jmp_op_to_cond(jmp_op);

                if (inst.opcode & INST_SRC_REG) == 0 && inst.src_raw() != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "bad instruction",
                        inst.opcode,
                    ));
                }
                if (inst.opcode & INST_SRC_REG) != 0 && inst.imm != 0 {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "nonzero imm for",
                        inst.opcode,
                    ));
                }

                let target = Self::jump_target(i32::from(inst.offset), insts, pc)?;

                if inst.dst() > R10_STACK_POINTER {
                    return Err(UnmarshalError::invalid(pc, "bad register"));
                }
                if (inst.opcode & INST_SRC_REG) != 0 && inst.src() > R10_STACK_POINTER {
                    return Err(UnmarshalError::invalid(pc, "bad register"));
                }

                Ok(Instruction::Jmp(Jmp {
                    cond: Some(Condition {
                        op: cond_op,
                        left: inst.dst(),
                        right: if (inst.opcode & INST_SRC_REG) != 0 {
                            Value::Reg(inst.src())
                        } else {
                            Value::Imm(Imm {
                                v: sign_extend(inst.imm),
                            })
                        },
                        is64,
                    }),
                    target,
                }))
            }
        }
    }

    pub fn unmarshal(
        &mut self,
        insts: &[EbpfInst],
        options: &EbpfVerifierOptions,
    ) -> Result<InstructionSeq, UnmarshalError> {
        options.validate().map_err(UnmarshalError::InvalidOptions)?;
        self.subprogram_stack_size = options.runtime.subprogram_stack_size;
        let mut prog = Vec::new();
        let mut exit_count = 0;
        if insts.is_empty() {
            // Like every other fault of the program, so that the caller gets an error string for it.
            // Instruction 0 is the one that is missing.
            return Err(UnmarshalError::invalid(
                0,
                "Zero length programs are not allowed",
            ));
        }

        let mut pc = 0;
        self.note_next_pc();

        while pc < insts.len() {
            let inst = &insts[pc];
            let new_ins;
            let mut skip_instruction = false;
            let mut fallthrough = true;

            match InstructionClass::from_opcode(inst.opcode) {
                Some(InstructionClass::LD) => {
                    if inst.opcode == INST_OP_LDDW_IMM {
                        let next_imm = if pc < insts.len() - 1 {
                            insts[pc + 1].imm
                        } else {
                            0
                        };
                        new_ins = self.make_lddw(pc, inst, next_imm, insts)?;
                        skip_instruction = true;
                    } else {
                        new_ins = self.make_mem_op(pc, inst)?;
                    }
                }
                Some(InstructionClass::LDX | InstructionClass::ST | InstructionClass::STX) => {
                    new_ins = self.make_mem_op(pc, inst)?;
                }
                Some(InstructionClass::ALU | InstructionClass::ALU64) => {
                    new_ins = self.make_alu_op(pc, inst, options)?;
                }
                Some(InstructionClass::JMP | InstructionClass::JMP32) => {
                    new_ins = self.make_jmp(pc, inst, insts)?;
                    if matches!(new_ins, Instruction::Exit(_)) {
                        fallthrough = false;
                        exit_count += 1;
                    }
                    if let Instruction::Jmp(Jmp { cond: None, .. }) = &new_ins {
                        fallthrough = false;
                    }
                }
                None => {
                    return Err(UnmarshalError::invalid_opcode(
                        pc,
                        "invalid class",
                        inst.opcode & INST_CLS_MASK,
                    ));
                }
            }

            if pc == insts.len() - 1 && fallthrough {
                self.note("fallthrough in last instruction".to_string());
            }

            let line_info = if options.verbosity_opts.print_line_info {
                self.info.line_info.get(&pc).cloned()
            } else {
                None
            };
            prog.push((Label::new(pc as i32), new_ins, line_info));

            pc += 1;
            self.note_next_pc();
            if skip_instruction {
                pc += 1;
                self.note_next_pc();
            }
        }

        if exit_count == 0 {
            self.note("no exit instruction".to_string());
        }
        // Both shifts are base64 instructions but the merged wX = rX is base32: without base64,
        // keep the pairs as they are so that instruction-support validation still sees and rejects
        // them.
        if self.platform.supported_conformance_groups() & conformance_groups::BASE64 != 0 {
            prog = merge_shift_pairs(prog);
        }
        Ok(prog)
    }
}

/// Main entry point for unmarshalling.
pub fn unmarshal(
    insts: &[EbpfInst],
    notes: &mut Vec<Vec<String>>,
    info: &ProgramInfo,
    platform: &dyn EbpfPlatform,
    options: &EbpfVerifierOptions,
) -> Result<InstructionSeq, UnmarshalError> {
    Unmarshaller {
        notes,
        info,
        platform,
        subprogram_stack_size: options.runtime.subprogram_stack_size,
    }
    .unmarshal(insts, options)
}

// ============================================================================
// make_call — convert helper prototype to Call instruction
// ============================================================================

use crate::ir::call_proto::{self, ArgOutcome, ReturnTypeOutcome};

/// Whether a helper of this return type, if it succeeds, does not return to its caller.
pub(crate) fn is_tail_call_return_type(return_type: EbpfReturnType) -> bool {
    matches!(
        return_type,
        EbpfReturnType::IntegerOrNoReturnIfSucceed | EbpfReturnType::VoidOrNoReturnIfSucceed
    )
}

/// Convert a helper function id + platform into a `Call` instruction.
///
/// Mirrors C++ `make_call(int imm, const ebpf_platform_t& platform)`.
pub(crate) fn make_call(imm: i32, platform: &dyn EbpfPlatform) -> Call {
    make_call_result(imm, platform).unwrap_or_else(|msg| panic!("{msg}"))
}

/// Fallible counterpart to `make_call`.
///
/// This keeps C++ parity where unsupported helpers trigger an exception while
/// still allowing Rust callers to propagate a structured error instead of
/// aborting.
pub(crate) fn make_call_result(imm: i32, platform: &dyn EbpfPlatform) -> Result<Call, String> {
    // Use the fallible lookup so an out-of-range helper id yields a structured
    // error rather than aborting via the panicking `get_helper_prototype`.
    let proto = platform
        .try_get_helper_prototype(imm)
        .ok_or_else(|| format!("bad helper function id {imm}"))?;

    let mut res = Call {
        func: imm,
        kind: CallKind::Helper,
        module: 0,
        name: Rc::from(proto.name),
        is_supported: true,
        unsupported_reason: Rc::from(""),
        contract: crate::ir::syntax::CallContract {
            is_map_lookup: proto.return_type == EbpfReturnType::PtrToMapValueOrNull,
            reallocate_packet: proto.reallocate_packet,
            zero_args_mask: proto.zero_args_mask,
            allowed_map_types: proto.allowed_map_types,
            is_tail_call: is_tail_call_return_type(proto.return_type),
            modifies_map: proto.modifies_map,
            ..Default::default()
        },
        stack_frame_prefix: Rc::from(""),
    };
    let mark_unsupported = |res: &mut Call, why: String| {
        res.is_supported = false;
        res.unsupported_reason = Rc::from(why);
    };

    if let ReturnTypeOutcome::Unavailable =
        call_proto::apply_return_type(&mut res.contract, proto.return_type)
    {
        mark_unsupported(
            &mut res,
            format!(
                "helper prototype is unavailable on this platform: {}",
                proto.name
            ),
        );
        return Ok(res);
    }

    let args = call_proto::padded_args(&proto.argument_type);
    let mut i = 1usize;
    while i < args.len() - 1 {
        match call_proto::process_arg(&mut res.contract, &args, i) {
            ArgOutcome::Single => i += 1,
            ArgOutcome::Pair => i += 2,
            ArgOutcome::Stop => break,
            ArgOutcome::Unavailable => {
                mark_unsupported(
                    &mut res,
                    format!(
                        "helper argument type is unavailable on this platform: {}",
                        proto.name
                    ),
                );
                return Ok(res);
            }
            ArgOutcome::Callback => {
                mark_unsupported(
                    &mut res,
                    format!(
                        "helper takes a callback, and callback bodies are not analyzed: {}",
                        proto.name
                    ),
                );
                return Ok(res);
            }
            ArgOutcome::MismatchedSize => {
                mark_unsupported(
                    &mut res,
                    format!(
                        "Pointer argument not followed by EBPF_ARGUMENT_TYPE_CONST_SIZE or \
                         EBPF_ARGUMENT_TYPE_CONST_SIZE_OR_ZERO: {}",
                        proto.name
                    ),
                );
                return Ok(res);
            }
        }
    }

    Ok(res)
}

#[cfg(test)]
mod unmarshal_tests;
