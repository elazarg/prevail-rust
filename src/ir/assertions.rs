// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Assertion extraction for eBPF instructions.
//!
//! Ported from `src/ir/assertions.cpp`. Generates explicit safety assertions
//! (preconditions) for each instruction so the verifier can treat the program
//! as unsafe unless it can prove the assertions never fail.

use crate::cfg::label::Label;
use crate::crab::type_encoding::TypeGroup;
use crate::spec::config::EbpfRuntimeConfig;
use crate::spec::type_descriptors::ProgramInfo;
use crate::spec::vm_isa::{R0_RETURN_VALUE, R6, R10_STACK_POINTER};

use super::syntax::{
    AccessType, Addable, ArgPairKind, ArgSingleKind, Assertion, Assume, Atomic, AtomicOp, Bin,
    BinOp, BoundedLoopCount, Call, CallBtf, CallLocal, Callx, Comparable, Condition, ConditionOp,
    Exit, FuncConstraint, Imm, IncrementLoopCounter, Instruction, Jmp, LoadMapAddress, LoadMapFd,
    LoadPseudo, Mem, NonNull, Packet, PseudoAddressKind, Reg, TypeConstraint, Un, Undefined,
    ValidAccess, ValidArgNonNull, ValidArgZero, ValidCallbackTarget, ValidDivisor,
    ValidMapKeyValue, ValidMapType, ValidReturnValue, ValidSize, ValidStore, Value, ZeroCtxOffset,
    admits_pointer_operands,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn type_constraint(reg: Reg, types: TypeGroup) -> Assertion {
    Assertion::TypeConstraint(TypeConstraint { reg, types })
}

fn non_null(reg: Reg) -> Assertion {
    Assertion::NonNull(NonNull { reg })
}

fn arg_non_null(reg: Reg) -> Assertion {
    Assertion::ValidArgNonNull(ValidArgNonNull { reg })
}

/// Generate assertions requiring `reg` to be a context pointer at offset zero.
fn zero_offset_ctx(reg: Reg, or_null: bool) -> Vec<Assertion> {
    let type_group = if or_null {
        TypeGroup::CtxOrNum
    } else {
        TypeGroup::Ctx
    };
    vec![
        Assertion::TypeConstraint(TypeConstraint {
            reg,
            types: type_group,
        }),
        Assertion::ZeroCtxOffset(ZeroCtxOffset { reg, or_null }),
    ]
}

/// Build a `ValidAccess` assertion using the current label's call stack depth.
fn make_valid_access(
    label: &Option<Label>,
    reg: Reg,
    offset: i32,
    width: Value,
    or_null: bool,
    access_type: AccessType,
) -> ValidAccess {
    let depth = match label {
        Some(l) => l.call_stack_depth(),
        None => 1,
    };
    ValidAccess {
        call_stack_depth: depth,
        reg,
        offset,
        width,
        or_null,
        access_type,
        sign_extending: false,
    }
}

/// Shorthand: `make_valid_access` with all defaults (offset=0, width=Imm(0),
/// or_null=false, access_type=Compare).
fn make_valid_access_default(label: &Option<Label>, reg: Reg) -> ValidAccess {
    make_valid_access(
        label,
        reg,
        0,
        Value::Imm(Imm { v: 0 }),
        false,
        AccessType::Compare,
    )
}

// ---------------------------------------------------------------------------
// Per-instruction assertion extractors
// ---------------------------------------------------------------------------

fn assertions_undefined(_ins: &Undefined) -> Vec<Assertion> {
    vec![]
}

fn assertions_increment_loop_counter(
    ins: &IncrementLoopCounter,
    runtime: &EbpfRuntimeConfig,
) -> Vec<Assertion> {
    vec![Assertion::BoundedLoopCount(BoundedLoopCount {
        name: ins.name.clone(),
        limit: runtime.max_loop_iterations,
    })]
}

fn assertions_load_map_fd(_ins: &LoadMapFd) -> Vec<Assertion> {
    vec![]
}

fn assertions_load_map_address(_ins: &LoadMapAddress) -> Vec<Assertion> {
    vec![]
}

fn assertions_load_pseudo(ins: &LoadPseudo) -> Vec<Assertion> {
    match ins.addr.kind {
        // Type/offset semantics are handled during abstract transformation.
        PseudoAddressKind::CodeAddr
        | PseudoAddressKind::ExternAddr
        | PseudoAddressKind::FuncAddr => vec![],
        PseudoAddressKind::VariableAddr
        | PseudoAddressKind::MapByIdx
        | PseudoAddressKind::MapValueByIdx => {
            panic!("unexpected LoadPseudo kind after CFG construction")
        }
    }
}

/// Packet access implicitly uses R6, so verify that R6 still has a pointer to
/// the context. The indirect form (LD_IND) also reads an index register, which
/// must hold a number.
fn assertions_packet(ins: &Packet) -> Vec<Assertion> {
    let mut res = zero_offset_ctx(R6, false);
    if let Some(regoffset) = ins.regoffset {
        res.push(type_constraint(regoffset, TypeGroup::Number));
    }
    res
}

fn assertions_exit(ins: &Exit, info: &ProgramInfo, label: &Option<Label>) -> Vec<Assertion> {
    let mut res = Vec::new();
    // If we are in the outermost frame (no stack frame prefix), verify that
    // Exit returns a number.
    let prefix_empty = match label {
        Some(l) => l.stack_frame_prefix.is_empty(),
        None => ins.stack_frame_prefix.is_empty(),
    };
    if prefix_empty {
        res.push(Assertion::TypeConstraint(TypeConstraint {
            reg: R0_RETURN_VALUE,
            types: TypeGroup::Number,
        }));
        // Where the runtime gives that number a meaning, it must be one of the values it expects.
        if let Some(range) = info.program_type.return_range {
            res.push(Assertion::ValidReturnValue(ValidReturnValue {
                min: range.min,
                max: range.max,
            }));
        }
    }
    res
}

fn assertions_call(ins: &Call, info: &ProgramInfo, label: &Option<Label>) -> Vec<Assertion> {
    // Invariant: check_instruction_feature_support (or, for a callx target, the checker's
    // FuncConstraint check) has already rejected unsupported calls, so the contract below is the
    // real one. An unsupported call would have an empty contract and produce no preconditions
    // here -- sound only because those gates ensure we never reach that state.
    let mut res = Vec::new();
    // A helper that may reallocate the packet can do so before it dereferences its memory arguments
    // (e.g. bpf_skb_store_bytes makes the packet writable before reading its source), so a packet
    // pointer passed to it is as stale as one used after the call and must not be accepted here.
    let (mem, mem_or_num) = if ins.contract.reallocate_packet {
        (TypeGroup::StackOrShared, TypeGroup::StackOrSharedOrNum)
    } else {
        (TypeGroup::Mem, TypeGroup::MemOrNum)
    };
    let mut map_fd_reg: Option<Reg> = None;

    for arg in &ins.contract.singles {
        match arg.kind {
            ArgSingleKind::Anything => {
                // Avoid pointer leakage.
                if !info.program_type.is_privileged {
                    res.push(Assertion::TypeConstraint(TypeConstraint {
                        reg: arg.reg,
                        types: TypeGroup::Number,
                    }));
                }
            }
            ArgSingleKind::MapFdPrograms => {
                res.push(Assertion::TypeConstraint(TypeConstraint {
                    reg: arg.reg,
                    types: TypeGroup::MapFdPrograms,
                }));
                // An inner map returned by a lookup on a map-of-maps may be null.
                res.push(arg_non_null(arg.reg));
                // Do not update map_fd_reg.
            }
            ArgSingleKind::MapFd => {
                res.push(Assertion::TypeConstraint(TypeConstraint {
                    reg: arg.reg,
                    types: TypeGroup::MapFd,
                }));
                res.push(arg_non_null(arg.reg));
                map_fd_reg = Some(arg.reg);
            }
            ArgSingleKind::PtrToMapKey
            | ArgSingleKind::PtrToMapValue
            | ArgSingleKind::PtrToWritableMapValue => {
                // process_arg() refuses to build such a contract, but kfunc/builtin contracts come
                // from the platform; never size the access against an unrelated register.
                let Some(map_fd_reg) = map_fd_reg else {
                    panic!(
                        "map key/value argument without a preceding map argument: {}",
                        ins.name
                    );
                };
                // The output buffer is held to the input-value precondition (in bounds, numeric
                // bytes): map_peek_elem reads it on bloom filters, and the transformer relies on it
                // staying numeric.
                res.push(type_constraint(arg.reg, mem));
                res.push(Assertion::ValidMapKeyValue(ValidMapKeyValue {
                    access_reg: arg.reg,
                    map_fd_reg,
                    key: arg.kind == ArgSingleKind::PtrToMapKey,
                    access_type: if arg.kind == ArgSingleKind::PtrToWritableMapValue {
                        AccessType::Write
                    } else {
                        AccessType::Read
                    },
                }));
            }
            ArgSingleKind::PtrToStack => {
                let type_group = if arg.or_null {
                    TypeGroup::StackOrNum
                } else {
                    TypeGroup::Stack
                };
                res.push(Assertion::TypeConstraint(TypeConstraint {
                    reg: arg.reg,
                    types: type_group,
                }));
                // (CPP) TODO: check 0 when null
            }
            ArgSingleKind::PtrToCtx => {
                for a in zero_offset_ctx(arg.reg, arg.or_null) {
                    res.push(a);
                }
            }
            ArgSingleKind::PtrToFunc => {
                // Not reached at present: a function that takes a callback is rejected when its call
                // is resolved (process_arg), because callback bodies are not analyzed. These checks
                // on the argument are necessary for such a call but would not be sufficient.
                res.push(Assertion::TypeConstraint(TypeConstraint {
                    reg: arg.reg,
                    types: TypeGroup::Func,
                }));
                res.push(Assertion::ValidCallbackTarget(ValidCallbackTarget {
                    reg: arg.reg,
                }));
            }
            // The type test alone would accept the null case of a *_OR_NULL helper result
            // (socket lookups, bpf_skc_to_*, ringbuf_reserve).
            ArgSingleKind::PtrToSocket => {
                res.push(Assertion::TypeConstraint(TypeConstraint {
                    reg: arg.reg,
                    types: TypeGroup::Socket,
                }));
                res.push(arg_non_null(arg.reg));
            }
            ArgSingleKind::PtrToBtfId => {
                res.push(Assertion::TypeConstraint(TypeConstraint {
                    reg: arg.reg,
                    types: TypeGroup::BtfId,
                }));
                res.push(arg_non_null(arg.reg));
            }
            ArgSingleKind::PtrToAllocMem => {
                res.push(Assertion::TypeConstraint(TypeConstraint {
                    reg: arg.reg,
                    types: TypeGroup::AllocMem,
                }));
                res.push(arg_non_null(arg.reg));
            }
            // A struct bpf_spin_lock (4 bytes) lives only inside a map value, and the helper
            // writes it: require a non-null map-value pointer with the whole object in bounds.
            // Same for a struct bpf_timer (16 bytes).
            ArgSingleKind::PtrToSpinLock | ArgSingleKind::PtrToTimer => {
                let size = if arg.kind == ArgSingleKind::PtrToSpinLock {
                    4
                } else {
                    16
                };
                res.push(type_constraint(arg.reg, TypeGroup::Shared));
                res.push(Assertion::ValidAccess(make_valid_access(
                    label,
                    arg.reg,
                    0,
                    Value::Imm(Imm { v: size }),
                    false,
                    AccessType::Write,
                )));
            }
            ArgSingleKind::ConstSizeOrZero => {
                res.push(Assertion::TypeConstraint(TypeConstraint {
                    reg: arg.reg,
                    types: TypeGroup::Number,
                }));
                res.push(Assertion::ValidSize(ValidSize {
                    reg: arg.reg,
                    can_be_zero: true,
                }));
            }
            ArgSingleKind::PtrToWritableLong => {
                res.push(Assertion::TypeConstraint(TypeConstraint {
                    reg: arg.reg,
                    types: mem,
                }));
                res.push(Assertion::ValidAccess(make_valid_access(
                    label,
                    arg.reg,
                    0,
                    Value::Imm(Imm { v: 8 }),
                    false,
                    AccessType::Write,
                )));
            }
            ArgSingleKind::PtrToWritableInt => {
                res.push(Assertion::TypeConstraint(TypeConstraint {
                    reg: arg.reg,
                    types: mem,
                }));
                res.push(Assertion::ValidAccess(make_valid_access(
                    label,
                    arg.reg,
                    0,
                    Value::Imm(Imm { v: 4 }),
                    false,
                    AccessType::Write,
                )));
            }
        }
    }

    // If the helper restricts which map types may be passed to its MAP_FD argument, or modifies the
    // map, emit a ValidMapType assertion that the checker resolves against the concrete
    // map type at verification time.
    if let Some(map_fd_reg) = map_fd_reg
        && (ins.contract.allowed_map_types != 0 || ins.contract.modifies_map)
    {
        res.push(Assertion::ValidMapType(ValidMapType {
            map_fd_reg,
            allowed_map_types: ins.contract.allowed_map_types,
            helper_name: ins.name.clone(),
            modifies_map: ins.contract.modifies_map,
        }));
    }

    for arg in &ins.contract.pairs {
        let group = if arg.or_null { mem_or_num } else { mem };
        res.push(Assertion::TypeConstraint(TypeConstraint {
            reg: arg.size,
            types: TypeGroup::Number,
        }));
        res.push(Assertion::ValidSize(ValidSize {
            reg: arg.size,
            can_be_zero: arg.can_be_zero,
        }));
        res.push(Assertion::TypeConstraint(TypeConstraint {
            reg: arg.mem,
            types: group,
        }));
        // An in/out buffer (PtrToReadWriteMem) must be initialized like a readable one and writable
        // like an output one, so it gets both checks.
        let access_types: &[AccessType] = match arg.kind {
            ArgPairKind::PtrToReadableMem => &[AccessType::Read],
            ArgPairKind::PtrToWritableMem => &[AccessType::Write],
            ArgPairKind::PtrToReadWriteMem => &[AccessType::Read, AccessType::Write],
        };
        for &access_type in access_types {
            res.push(Assertion::ValidAccess(make_valid_access(
                label,
                arg.mem,
                0,
                Value::Reg(arg.size),
                arg.or_null,
                access_type,
            )));
        }
        // (CPP) TODO: reg is constant
    }

    // Per-argument zero-value constraints (e.g. kernel-required flags=0 helpers).
    // Bit i of zero_args_mask covers register R(i+1).
    for i in 0..5u8 {
        if ins.contract.zero_args_mask & (1 << i) != 0 {
            let arg_reg = Reg { v: i + 1 };
            res.push(Assertion::TypeConstraint(TypeConstraint {
                reg: arg_reg,
                types: TypeGroup::Number,
            }));
            res.push(Assertion::ValidArgZero(ValidArgZero { reg: arg_reg }));
        }
    }

    res
}

fn assertions_call_local(_ins: &CallLocal) -> Vec<Assertion> {
    vec![]
}

fn assertions_callx(ins: &Callx, label: &Option<Label>) -> Vec<Assertion> {
    vec![
        Assertion::TypeConstraint(TypeConstraint {
            reg: ins.func,
            types: TypeGroup::Number,
        }),
        Assertion::FuncConstraint(FuncConstraint {
            reg: ins.func,
            call_stack_depth: label.as_ref().map_or(1, Label::call_stack_depth),
        }),
    ]
}

fn assertions_call_btf(_ins: &CallBtf) -> Vec<Assertion> {
    panic!("CallBtf should be rejected before assertion extraction");
}

/// Generate assertions for a conditional comparison.
fn explicate(cond: &Condition, info: &ProgramInfo, label: &Option<Label>) -> Vec<Assertion> {
    let mut res = Vec::new();

    if info.program_type.is_privileged {
        return res;
    }

    match &cond.right {
        Value::Imm(pimm) => {
            if pimm.v != 0 {
                // No need to check for valid access, it must be a number.
                res.push(Assertion::TypeConstraint(TypeConstraint {
                    reg: cond.left,
                    types: TypeGroup::Number,
                }));
            } else {
                if !admits_pointer_operands(cond) {
                    res.push(Assertion::TypeConstraint(TypeConstraint {
                        reg: cond.left,
                        types: TypeGroup::Number,
                    }));
                }

                res.push(Assertion::ValidAccess(make_valid_access_default(
                    label, cond.left,
                )));
                // OK - map_fd is just another pointer.
                // Anything can be compared to 0.
            }
        }
        Value::Reg(reg_right) => {
            res.push(Assertion::ValidAccess(make_valid_access_default(
                label, cond.left,
            )));
            res.push(Assertion::ValidAccess(make_valid_access_default(
                label, *reg_right,
            )));
            if !admits_pointer_operands(cond) {
                res.push(type_constraint(cond.left, TypeGroup::Number));
                res.push(type_constraint(*reg_right, TypeGroup::Number));
            } else if cond.op != ConditionOp::EQ && cond.op != ConditionOp::NE {
                res.push(Assertion::TypeConstraint(TypeConstraint {
                    reg: cond.left,
                    types: TypeGroup::PtrOrNum,
                }));
            }
            res.push(Assertion::Comparable(Comparable {
                r1: cond.left,
                r2: *reg_right,
                or_r2_is_number: false,
            }));
        }
    }

    res
}

fn assertions_assume(ins: &Assume, info: &ProgramInfo, label: &Option<Label>) -> Vec<Assertion> {
    if !ins.is_implicit {
        return explicate(&ins.cond, info, label);
    }
    vec![]
}

fn assertions_jmp(ins: &Jmp, info: &ProgramInfo, label: &Option<Label>) -> Vec<Assertion> {
    match &ins.cond {
        None => vec![],
        Some(cond) => explicate(cond, info, label),
    }
}

fn assertions_mem(
    ins: &Mem,
    info: &ProgramInfo,
    runtime: &EbpfRuntimeConfig,
    label: &Option<Label>,
) -> Vec<Assertion> {
    let mut res = Vec::new();
    let basereg = ins.access.basereg;
    let width = Imm {
        v: ins.access.width.bytes() as u32 as u64,
    };
    let offset = ins.access.offset;

    if basereg == R10_STACK_POINTER {
        // We know we are accessing the stack.
        if offset < -runtime.subprogram_stack_size || offset + (width.v as i32) > 0 {
            // This assertion will fail.
            res.push(Assertion::ValidAccess(make_valid_access(
                label,
                basereg,
                offset,
                Value::Imm(width),
                false,
                if ins.is_load {
                    AccessType::Read
                } else {
                    AccessType::Write
                },
            )));
        } else if ins.is_load {
            // This assertion is not for bound checks but for reading initialized memory.
            // (CPP) TODO: avoid load assertions: use post-assertion to check that the
            // loaded value is initialized.
            // res.push(Assertion::ValidAccess(make_valid_access(
            //     label, basereg, offset, Value::Imm(width), false, AccessType::Read,
            // )));
        }
    } else {
        res.push(Assertion::TypeConstraint(TypeConstraint {
            reg: basereg,
            types: TypeGroup::Dereferenceable,
        }));
        let mut access = make_valid_access(
            label,
            basereg,
            offset,
            Value::Imm(width),
            false,
            if ins.is_load {
                AccessType::Read
            } else {
                AccessType::Write
            },
        );
        access.sign_extending = ins.is_load && ins.is_signed;
        res.push(Assertion::ValidAccess(access));
        if !info.program_type.is_privileged
            && !ins.is_load
            && let Value::Reg(preg) = &ins.value
        {
            if width.v != 8 {
                res.push(Assertion::TypeConstraint(TypeConstraint {
                    reg: *preg,
                    types: TypeGroup::Number,
                }));
            } else {
                res.push(Assertion::ValidStore(ValidStore {
                    mem: ins.access.basereg,
                    val: *preg,
                }));
            }
        }
    }

    res
}

fn assertions_atomic(ins: &Atomic, info: &ProgramInfo, label: &Option<Label>) -> Vec<Assertion> {
    let access = |access_type| {
        Assertion::ValidAccess(make_valid_access(
            label,
            ins.access.basereg,
            ins.access.offset,
            Value::Imm(Imm {
                v: ins.access.width.bytes() as u32 as u64,
            }),
            false,
            access_type,
        ))
    };
    // An atomic is a read-modify-write: model it as a write so that, like a plain
    // store, it is rejected against read-only context pointer fields (a non-write
    // access_type would let an atomic corrupt e.g. ctx->data unchecked), and also
    // as a read so that the old value it operates on is a number: a spilled pointer
    // would otherwise undergo arithmetic that Bin forbids on the same register.
    let mut res = vec![
        type_constraint(ins.valreg, TypeGroup::Number),
        type_constraint(ins.access.basereg, TypeGroup::Dereferenceable),
        access(AccessType::Write),
        access(AccessType::Read),
    ];
    if info.rewrites_ctx_access() {
        // A runtime that lowers context accesses rewrites plain loads and stores only. An atomic
        // executes as written, on the object the context register really points to, whose layout
        // is not the one the context descriptor describes: it must not target the context.
        res.push(type_constraint(ins.access.basereg, TypeGroup::PlainMem));
    }
    if ins.op == AtomicOp::CMPXCHG {
        // R0 is an implicit operand: compared with the old value, then replaced by it.
        res.push(type_constraint(R0_RETURN_VALUE, TypeGroup::Number));
    }
    res
}

fn assertions_un(ins: &Un) -> Vec<Assertion> {
    vec![Assertion::TypeConstraint(TypeConstraint {
        reg: ins.dst,
        types: TypeGroup::Number,
    })]
}

fn assertions_bin(ins: &Bin) -> Vec<Assertion> {
    match ins.op {
        BinOp::MOV => {
            if let Value::Reg(src) = &ins.v
                && !ins.is64
            {
                return vec![Assertion::TypeConstraint(TypeConstraint {
                    reg: *src,
                    types: TypeGroup::Number,
                })];
            }
            vec![]
        }
        BinOp::MOVSX8 | BinOp::MOVSX16 | BinOp::MOVSX32 => {
            if let Value::Reg(src) = &ins.v {
                return vec![Assertion::TypeConstraint(TypeConstraint {
                    reg: *src,
                    types: TypeGroup::Number,
                })];
            }
            vec![]
        }
        // A pointer operand must have been null-checked: the result of moving a possibly-null
        // pointer would pass the null check of a later dereference.
        BinOp::ADD => {
            if let Value::Reg(src) = ins.v {
                vec![
                    type_constraint(ins.dst, TypeGroup::PtrOrNum),
                    type_constraint(src, TypeGroup::PtrOrNum),
                    Assertion::Addable(Addable {
                        ptr: src,
                        num: ins.dst,
                    }),
                    Assertion::Addable(Addable {
                        ptr: ins.dst,
                        num: src,
                    }),
                    non_null(ins.dst),
                    non_null(src),
                ]
            } else {
                vec![
                    type_constraint(ins.dst, TypeGroup::PtrOrNum),
                    non_null(ins.dst),
                ]
            }
        }
        BinOp::SUB => {
            if let Value::Reg(reg) = ins.v {
                // Disallow map-map since same type does not mean same offset.
                // (CPP) TODO: map identities
                vec![
                    type_constraint(ins.dst, TypeGroup::PtrOrNum),
                    Assertion::Comparable(Comparable {
                        r1: ins.dst,
                        r2: reg,
                        or_r2_is_number: true,
                    }),
                    non_null(ins.dst),
                ]
            } else {
                vec![
                    type_constraint(ins.dst, TypeGroup::PtrOrNum),
                    non_null(ins.dst),
                ]
            }
        }
        BinOp::UDIV | BinOp::UMOD | BinOp::SDIV | BinOp::SMOD => {
            let mut res = vec![type_constraint(ins.dst, TypeGroup::Number)];
            if let Value::Reg(src) = ins.v {
                // The divisor must be a number like any other arithmetic source; ValidDivisor only
                // checks its value. A pointer-typed divisor (map_fd, socket, alloc_mem, ...) would
                // otherwise leak its modelled address into the numeric quotient.
                res.push(type_constraint(src, TypeGroup::Number));
            }
            // An immediate divisor carries the same obligation as a register: it can be zero too.
            res.push(Assertion::ValidDivisor(ValidDivisor {
                divisor: ins.v,
                is_signed: matches!(ins.op, BinOp::SDIV | BinOp::SMOD),
                is64: ins.is64,
            }));
            res
        }
        // For all other binary operations, the destination register must be a
        // number and the source must either be an immediate or a number.
        _ => {
            if let Value::Reg(src) = &ins.v {
                vec![
                    Assertion::TypeConstraint(TypeConstraint {
                        reg: ins.dst,
                        types: TypeGroup::Number,
                    }),
                    Assertion::TypeConstraint(TypeConstraint {
                        reg: *src,
                        types: TypeGroup::Number,
                    }),
                ]
            } else {
                vec![Assertion::TypeConstraint(TypeConstraint {
                    reg: ins.dst,
                    types: TypeGroup::Number,
                })]
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Extract explicit safety assertions (preconditions) for an instruction.
///
/// The verifier inserts these assertions into the CFG so it can prove
/// the program is safe or report a specific violation.
pub fn get_assertions(
    ins: &Instruction,
    info: &ProgramInfo,
    runtime: &EbpfRuntimeConfig,
    label: &Option<Label>,
) -> Vec<Assertion> {
    match ins {
        Instruction::Undefined(i) => assertions_undefined(i),
        Instruction::Bin(i) => assertions_bin(i),
        Instruction::Un(i) => assertions_un(i),
        Instruction::LoadMapFd(i) => assertions_load_map_fd(i),
        Instruction::LoadMapAddress(i) => assertions_load_map_address(i),
        Instruction::LoadPseudo(i) => assertions_load_pseudo(i),
        Instruction::Call(i) => assertions_call(i, info, label),
        Instruction::CallLocal(i) => assertions_call_local(i),
        Instruction::Callx(i) => assertions_callx(i, label),
        Instruction::CallBtf(i) => assertions_call_btf(i),
        Instruction::Exit(i) => assertions_exit(i, info, label),
        Instruction::Jmp(i) => assertions_jmp(i, info, label),
        Instruction::Mem(i) => assertions_mem(i, info, runtime, label),
        Instruction::Packet(i) => assertions_packet(i),
        Instruction::Atomic(i) => assertions_atomic(i, info, label),
        Instruction::Assume(i) => assertions_assume(i, info, label),
        Instruction::IncrementLoopCounter(i) => assertions_increment_loop_counter(i, runtime),
    }
}

#[cfg(test)]
mod assertions_tests;
