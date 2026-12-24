// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! eBPF instruction transformer (abstract interpreter).
//!
//! Ported from `src/crab/ebpf_transformer.cpp`.
//! This is eBPF-specific, not derived from CRAB.
//!
//! Applies abstract transformers for each eBPF instruction kind,
//! updating the `EbpfDomain` (TypeToNumber + stack) in place.

use crate::arith::linear_constraint::{LinearConstraint, eq, expr_eq, geq, gt, leq, lt, neq};
use crate::arith::linear_expression::LinearExpression;
use crate::arith::number::Number;
use crate::arith::variable::Variable;
use crate::cfg::label::Label;
use crate::crab::array_domain::{ArrayDomain, StackAccess};
use crate::crab::ebpf_domain::{DomainContext, EbpfDomain, VerificationError};
use crate::crab::finite_domain::FiniteBinOp;
use crate::crab::interval::Interval;
use crate::crab::type_domain::reg_type;
use crate::crab::type_encoding::*;
use crate::crab::type_to_number::{
    RegPack, TypeToNumDomain, get_type_offset_variable, reg_pack, type_to_kinds,
};
use crate::crab::var_registry::VariableRegistry;
use crate::crab::zone_domain::ArithBinOp;
use crate::ir::syntax::*;
use crate::platform::EbpfPlatform;
use crate::spec::type_descriptors::EbpfMapValueType;
use crate::spec::vm_isa::*;

/// All DataKind values except Types (same as array_domain::iterate_kinds).
fn iterate_kinds() -> Vec<DataKind> {
    crate::crab::type_encoding::iterate_kinds(KIND_VALUE_MIN, KIND_MAX)
}

// ============================================================================
// Stub for make_call (not yet ported)
// ============================================================================

fn make_call(func: i32, platform: &dyn EbpfPlatform) -> Call {
    crate::ir::unmarshal::make_call(func, platform)
}

// ============================================================================
// Helper: movsx_bits
// ============================================================================

fn movsx_bits(op: BinOp) -> i32 {
    match op {
        BinOp::MOVSX8 => 8,
        BinOp::MOVSX16 => 16,
        BinOp::MOVSX32 => 32,
        _ => panic!("movsx_bits called with non-MOVSX op"),
    }
}

// ============================================================================
// Helper: assume_cst_offsets_reg
// ============================================================================

/// Linear constraint for a pointer comparison.
fn assume_cst_offsets_reg(
    op: ConditionOp,
    dst_offset: Variable,
    src_offset: Variable,
) -> LinearConstraint {
    match op {
        ConditionOp::EQ => eq(dst_offset, src_offset),
        ConditionOp::NE => neq(dst_offset, src_offset),
        ConditionOp::GE => geq(dst_offset.into(), src_offset.into()),
        ConditionOp::LE => leq(dst_offset.into(), src_offset.into()),
        ConditionOp::GT => gt(dst_offset.into(), src_offset.into()),
        ConditionOp::LT => gt(src_offset.into(), dst_offset.into()),
        _ => {
            // default: tautology dst_offset - dst_offset == 0
            expr_eq(
                LinearExpression::from(dst_offset) - LinearExpression::from(dst_offset),
                0i64.into(),
            )
        }
    }
}

/// Whether comparing two pointers of type `te` by their primary kind variable (the offset in the
/// region, or the descriptor of a map) decides the comparison.
///
/// It does for the singleton regions only: context, stack and packet each have one base per run, so
/// two pointers into one of them are ordered, and equal, exactly as their offsets are (while both lie
/// within the region, see `is_within_region`).
///
/// It decides nothing for any other type, because the kind variable does not say which object is
/// pointed to:
/// - An offset into a map value, allocated memory, a socket or a kernel object is relative to
///   whichever object the register points into, and two registers may point into different ones.
///   Equal offsets are then different addresses, and unequal offsets may be one address: the elements
///   of an array map lie back to back, so one past the end of an element (offset = value size) is the
///   start of the next (offset 0).
/// - A map descriptor names a shape, not a map. The result of a lookup in a map of maps carries the
///   descriptor of the inner-map template whichever map the slot holds, so equal descriptors may be
///   different maps (or one of them null), and maps looked up in two outer maps with different
///   templates may be the same map (or both null).
fn offsets_decide_pointer_comparison(te: TypeEncoding) -> bool {
    TS_SINGLETON_PTR.contains(te)
}

/// Whether the pointer in `reg`, when it is a `te`, is known to lie within its region or one past its
/// end.
///
/// Only there does what the analysis tracks of a pointer stand for its address. A region is an object
/// in memory: it does not contain address zero and it does not wrap around the address space. So
/// within it two pointers are ordered, and equal, as their offsets are, and a pointer is null only if
/// it was null when the program got it. An offset, though, is an unbounded integer, while the address
/// is the base plus the offset modulo 2^64. Outside the region two different offsets may be one
/// address (r10 + 2^63 + 2^63 is r10), the larger offset may be the lower address, and a pointer that
/// was not null may be zero (r1 + -r1).
///
/// The bounds are at least as wide as those the checker requires of a pointer that an unprivileged
/// program compares (`ValidAccess` of width zero), so a comparison that the checker lets through is
/// decided here as before. They are stated again because the checker requires nothing of a privileged
/// program's comparisons: this is what keeps the transformer sound on its own.
///
/// A packet pointer may be compared past the end of the packet, as `data + 14 > data_end` is, so its
/// ceiling is `max_packet_size`, a distance from the start over which a packet address is taken not to
/// wrap. A pointer known to be inside the packet is a real address whatever the packet's length.
///
/// Only arithmetic moves a pointer, and arithmetic is admitted on these four types alone
/// (`TS_POINTER`: the type constraints of `Bin`, which every program gets). A pointer of any other
/// type is where the runtime put it.
fn is_within_region(
    state: &TypeToNumDomain,
    ctx: &DomainContext,
    reg: &Reg,
    te: TypeEncoding,
    registry: &mut VariableRegistry,
) -> bool {
    let r = reg_pack(reg, registry);
    let between = |offset: Variable,
                   floor: LinearExpression,
                   ceiling: LinearExpression,
                   registry: &VariableRegistry| {
        state.values.entail(&geq(offset.into(), floor), registry)
            && state.values.entail(&leq(offset.into(), ceiling), registry)
    };
    match te {
        TypeEncoding::TStack => between(
            r.stack_offset,
            0i64.into(),
            i64::from(ctx.runtime().total_stack_size()).into(),
            registry,
        ),
        TypeEncoding::TCtx => {
            let desc = ctx
                .program_info
                .program_type
                .ctx_descriptor
                .expect("missing program context descriptor");
            between(
                r.ctx_offset,
                0i64.into(),
                i64::from(desc.size).into(),
                registry,
            )
        }
        TypeEncoding::TPacket => {
            let meta_offset = registry.meta_offset();
            let packet_size = registry.packet_size();
            let max_packet_size = i64::from(ctx.runtime().max_packet_size);
            between(
                r.packet_offset,
                meta_offset.into(),
                packet_size.into(),
                registry,
            ) || between(
                r.packet_offset,
                meta_offset.into(),
                max_packet_size.into(),
                registry,
            )
        }
        TypeEncoding::TShared => between(
            r.shared_offset,
            0i64.into(),
            r.shared_region_size.into(),
            registry,
        ),
        _ => true,
    }
}

/// Narrow a pointer compared with zero: the comparison tests whether it is null, provided the pointer
/// is within its region (see `is_within_region`). Otherwise both outcomes remain.
///
/// Nullness is decided by uvalue alone. svalue is a kind variable of `T_NUM` (`type_to_kinds`): for a
/// pointer it is meaningless, and join, meet and subsumption treat it so. Whatever it still holds,
/// from when the register was a number or from a stack slot, is forgotten first, so that it cannot
/// decide the branch.
fn assume_pointer_null_check(
    state: &mut TypeToNumDomain,
    ctx: &DomainContext,
    cond: &Condition,
    dst_type: TypeEncoding,
    registry: &mut VariableRegistry,
) {
    if admits_pointer_operands(cond) && is_within_region(state, ctx, &cond.left, dst_type, registry)
    {
        let dst = reg_pack(&cond.left, registry);
        state.values.havoc(dst.svalue);
        let constraints = state
            .values
            .assume_cst_imm(cond.op, cond.is64, dst.svalue, dst.uvalue, 0, registry);
        for cst in &constraints {
            state.values.add_constraint(cst, registry);
        }
    }
}

// ============================================================================
// Helper: atomic_to_bin
// ============================================================================

/// Construct a Bin operation that does the main operation that a given Atomic
/// operation does atomically.
fn atomic_to_bin(a: &Atomic) -> Bin {
    let op = match a.op {
        AtomicOp::ADD => BinOp::ADD,
        AtomicOp::OR => BinOp::OR,
        AtomicOp::AND => BinOp::AND,
        AtomicOp::XOR => BinOp::XOR,
        AtomicOp::XCHG | AtomicOp::CMPXCHG => BinOp::MOV,
    };
    Bin {
        dst: R11_ATOMIC_SCRATCH,
        v: Value::Reg(a.valreg),
        is64: a.access.width == AccessSize::DWord,
        lddw: false,
        op,
    }
}

// ============================================================================
// Main entry point
// ============================================================================

/// Apply the abstract transformer for `ins` to `dom`.
///
/// Mirrors C++ `EbpfTransformer::operator()` dispatch. Returns
/// `Err(VerificationError)` for conditions that upstream signals via
/// `throw` and catches at the `verify()` boundary (e.g. missing map
/// descriptor, program-map used as a data map). Panics remain reserved
/// for verifier-internal invariant violations (e.g. unresolved pseudo
/// loads that should have been lowered before analysis).
pub fn ebpf_domain_transform(
    dom: &mut EbpfDomain,
    ins: &Instruction,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) -> Result<(), VerificationError> {
    if dom.is_bottom() {
        return Ok(());
    }
    let pre = dom.clone();
    match ins {
        Instruction::Assume(s) => transform_assume(dom, s, ctx, registry),
        Instruction::Bin(s) => transform_bin(dom, s, ctx, registry)?,
        Instruction::Un(s) => transform_un(dom, s, ctx, registry),
        Instruction::Mem(s) => transform_mem(dom, s, ctx, registry)?,
        Instruction::Call(s) => transform_call(dom, s, ctx, registry)?,
        Instruction::CallLocal(s) => transform_call_local(dom, s, ctx, registry),
        Instruction::Callx(s) => transform_callx(dom, s, ctx, registry)?,
        Instruction::CallBtf(_) => {
            panic!("CallBtf should be rejected before abstract transformation")
        }
        Instruction::Exit(s) => transform_exit(dom, s, ctx, registry),
        Instruction::Jmp(_) => { /* NOP: only holds jump preconditions */ }
        Instruction::Packet(s) => transform_packet(dom, s, ctx, registry),
        Instruction::Atomic(s) => transform_atomic(dom, s, ctx, registry)?,
        Instruction::LoadMapFd(s) => transform_load_map_fd(dom, s, ctx, registry)?,
        Instruction::LoadMapAddress(s) => transform_load_map_address(dom, s, ctx, registry)?,
        Instruction::LoadPseudo(s) => transform_load_pseudo(dom, s, ctx, registry),
        Instruction::Undefined(_) => { /* NOP */ }
        Instruction::IncrementLoopCounter(s) => {
            transform_increment_loop_counter(dom, s, ctx, registry)
        }
    }
    if dom.is_bottom() && !matches!(ins, Instruction::Assume(_)) {
        // Deliberate divergence from upstream: a non-Assume instruction that
        // drives the domain to bottom is an internal precision bug, not a
        // recoverable verification failure — only Assume can legitimately
        // introduce bottom by asserting an impossible constraint. Upstream
        // throws std::logic_error here and lets verify()'s catch block convert
        // it into `return false`, which masks the bug. We panic instead so the
        // underlying domain issue surfaces.
        panic!("Bug! pre-invariant:\n{pre}\n followed by instruction: {ins:?}\nleads to bottom");
    }
    Ok(())
}

/// Initialize a loop counter variable to zero.
pub fn ebpf_domain_initialize_loop_counter(
    dom: &mut EbpfDomain,
    label: &Label,
    registry: &mut VariableRegistry,
) {
    dom.state
        .values
        .assign_i64(registry.loop_counter(&label.to_string()), 0, registry);
}

// ============================================================================
// Per-register helpers
// ============================================================================

fn scratch_caller_saved_registers(dom: &mut EbpfDomain, registry: &mut VariableRegistry) {
    for i in R1_ARG.v..=R5_ARG.v {
        dom.state.havoc_register(&Reg { v: i }, registry);
    }
}

/// Build the (reg_var, frame_var) pairs covering every DataKind (types + values)
/// for callee-saved registers r6..=r9. Used by both save (copy) and restore
/// (bulk rename) so the two paths agree on exactly which variables they move.
fn callee_saved_renaming(
    prefix: &str,
    registry: &mut VariableRegistry,
) -> Vec<(Variable, Variable)> {
    let mut pairs = Vec::new();
    for r in R6.v..=R9.v {
        for kind in crate::crab::type_encoding::iterate_kinds(KIND_MIN, KIND_MAX) {
            let reg_var = if kind == DataKind::Types {
                registry.type_reg(r as i32)
            } else {
                registry.reg(kind, r as i32)
            };
            let frame_var = registry.stack_frame_var(kind, r as i32, prefix);
            pairs.push((reg_var, frame_var));
        }
    }
    pairs
}

fn save_callee_saved_registers(
    dom: &mut EbpfDomain,
    prefix: &str,
    registry: &mut VariableRegistry,
) {
    // Save is a copy (not a rename): the callee must still read the caller's
    // r6-r9 per the BPF calling convention. Copy every kind unconditionally —
    // a variable can carry useful zone edges (relational constraints) even
    // when its interval is top.
    for r in R6.v..=R9.v {
        let reg = Reg { v: r };
        if dom.state.types.is_initialized_reg(&reg, registry) {
            let type_var = registry.type_reg(r as i32);
            let dst_type_var = registry.stack_frame_var(DataKind::Types, r as i32, prefix);
            // Forget the frame slot's previous type-dependent values before
            // installing the new type: a prior save under the same prefix may
            // have left kind values for a type the register no longer has.
            dom.state
                .forget_type_dependent_values(dst_type_var, registry);
            dom.state
                .types
                .assign_type_var(dst_type_var, type_var, registry);
            for te in dom.state.types.iterate_types(&reg, registry) {
                let mut kinds: Vec<DataKind> = type_to_kinds(te).to_vec();
                kinds.push(DataKind::Uvalues);
                for kind in &kinds {
                    let src_var = registry.reg(*kind, r as i32);
                    let dst_var = registry.stack_frame_var(*kind, r as i32, prefix);
                    dom.state.values.assign_var(dst_var, src_var, registry);
                }
            }
        }
    }
}

fn restore_callee_saved_registers(
    dom: &mut EbpfDomain,
    prefix: &str,
    registry: &mut VariableRegistry,
) {
    // Restore is a bulk rename: relabel the frame variables back to register
    // names in both ZoneDomain (vert_map/rev_map swap) and TypeDomain (VarIdMap
    // swap). The SplitDBM graph is untouched, so all zone edges survive —
    // including any relational constraints between a saved register and a loop
    // counter. A per-variable assign+havoc path would lose those edges via the
    // singleton shortcut in ZoneDomain::assign.

    // Clear any callee-created r6..=r9 values first, so the rename re-labels
    // onto fresh slots and never collides with stale callee state.
    for r in R6.v..=R9.v {
        dom.state.havoc_register(&Reg { v: r }, registry);
    }
    let pairs = callee_saved_renaming(prefix, registry);
    let reverse_pairs: Vec<(Variable, Variable)> = pairs
        .into_iter()
        .map(|(reg_var, frame_var)| (frame_var, reg_var))
        .collect();
    dom.state.rename(&reverse_pairs);
}

fn havoc_subprogram_stack(
    dom: &mut EbpfDomain,
    _prefix: &str,
    registry: &mut VariableRegistry,
    big_endian: bool,
    subprogram_stack_size: i32,
) {
    let r10_stack_offset = reg_pack(&R10_STACK_POINTER, registry).stack_offset;
    let intv = dom
        .state
        .values
        .eval_interval_var(r10_stack_offset, registry);
    let Some(r10_offset) = intv.singleton() else {
        return;
    };
    let stack_start = r10_offset.narrow_to_i64() - subprogram_stack_size as i64;
    let idx = Interval::from_i64(stack_start);
    let width = Interval::from_i64(subprogram_stack_size as i64);
    dom.stack.havoc_type(
        &mut dom.state.types,
        &idx,
        &width,
        &mut StackAccess::new(registry, big_endian),
    );
    for kind in iterate_kinds() {
        dom.stack.havoc(
            &mut dom.state.values,
            kind,
            &idx,
            &width,
            &mut StackAccess::new(registry, big_endian),
        );
    }

    // A pointer into the frame can outlive it (in r0, in a saved r6-r9, or spilled in a caller's
    // frame) and be in bounds again in the next callee, which reuses these offsets. Its
    // stack_numeric_size no longer describes the stack, so forget it as after a non-numeric store
    // (see do_store_stack).
    let stack_end = stack_start + i64::from(subprogram_stack_size);
    for type_variable in dom.state.types.variables_with_type(T_STACK) {
        let stack_offset = registry.kind_var(DataKind::StackOffsets, type_variable);
        let stack_numeric_size = registry.kind_var(DataKind::StackNumericSizes, type_variable);
        let ends_above_start = lt(
            stack_start.into(),
            LinearExpression::from(stack_offset) + LinearExpression::from(stack_numeric_size),
        );
        let starts_below_end = lt(stack_offset.into(), stack_end.into());
        if dom.state.values.intersect(&ends_above_start, registry)
            && dom.state.values.intersect(&starts_below_end, registry)
        {
            dom.state.values.havoc(stack_numeric_size);
            recompute_stack_numeric_size_var(&mut dom.state, &dom.stack, type_variable, registry);
        }
    }
}

fn forget_packet_pointers(
    dom: &mut EbpfDomain,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) {
    dom.state
        .havoc_all_locations_having_type(T_PACKET, registry);
    dom.initialize_packet(ctx, registry);
}

// ============================================================================
// Load/Store helpers
// ============================================================================

fn do_load_mapfd(
    dom: &mut EbpfDomain,
    dst_reg: &Reg,
    mapfd: i32,
    maybe_null: bool,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) -> Result<(), VerificationError> {
    let desc = ctx
        .platform
        .get_map_descriptor(mapfd)
        .ok_or_else(|| VerificationError::new(format!("map_fd {mapfd} not found")))?;
    let map_type = ctx.platform.get_map_type(desc.map_type);
    let dst = reg_pack(dst_reg, registry);
    dom.state
        .forget_type_dependent_values_reg(dst_reg, registry);
    if map_type.value_type == EbpfMapValueType::Program {
        dom.state
            .assign_type_encoding(dst_reg, T_MAP_PROGRAMS, registry);
        dom.state
            .values
            .assign_i64(dst.map_fd_programs, mapfd as i64, registry);
    } else {
        dom.state.assign_type_encoding(dst_reg, T_MAP, registry);
        dom.state
            .values
            .assign_i64(dst.map_fd, mapfd as i64, registry);
    }
    assign_valid_ptr(dom, dst_reg, maybe_null, ctx, registry);
    Ok(())
}

fn do_load_map_address(
    dom: &mut EbpfDomain,
    dst_reg: &Reg,
    mapfd: i32,
    offset: i32,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) -> Result<(), VerificationError> {
    let desc = ctx
        .platform
        .get_map_descriptor(mapfd)
        .ok_or_else(|| VerificationError::new(format!("map_fd {mapfd} not found")))?;
    let map_type = ctx.platform.get_map_type(desc.map_type);
    // A map of maps stores map references, which a later lookup is modelled to return as typed map
    // fds (see transform_call); handing out a data pointer to the same slot would let the program
    // forge them. Only maps whose values are plain data may have their address taken.
    if map_type.value_type != EbpfMapValueType::Any {
        return Err(VerificationError::new(format!(
            "Cannot load address of a value of map type {} - only data maps are supported",
            map_type.name
        )));
    }
    dom.state
        .forget_type_dependent_values_reg(dst_reg, registry);
    dom.state.assign_type_encoding(dst_reg, T_SHARED, registry);
    let dst = reg_pack(dst_reg, registry);
    dom.state
        .values
        .assign_i64(dst.shared_offset, offset as i64, registry);
    dom.state
        .values
        .assign_i64(dst.shared_region_size, desc.value_size as i64, registry);
    dom.state
        .values
        .assign_i64(dst.shared_access, desc.program_access as i64, registry);
    assign_valid_ptr(dom, dst_reg, false, ctx, registry);
    Ok(())
}

fn transform_load_pseudo(
    dom: &mut EbpfDomain,
    pseudo: &LoadPseudo,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) {
    match pseudo.addr.kind {
        PseudoAddressKind::CodeAddr => {
            // The register holds the address of a function, which is never null and which the program
            // must not learn: like any pointer, its uvalue says only that. Which function it is, by
            // the label of its first instruction, is kept apart in func_offset. Holding the label in
            // uvalue would make a pointer to the function at label 0 look null, and its null check
            // prune live code.
            let dst = reg_pack(&pseudo.dst, registry);
            dom.state
                .forget_type_dependent_values_reg(&pseudo.dst, registry);
            dom.state
                .assign_type_encoding(&pseudo.dst, T_FUNC, registry);
            assign_valid_ptr(dom, &pseudo.dst, false, ctx, registry);
            dom.state
                .values
                .assign_i64(dst.func_offset, i64::from(pseudo.addr.imm), registry);
        }
        PseudoAddressKind::FuncAddr => {
            // The address of a function that the loader did not resolve to a label: a function
            // pointer, so not null and not a number, whose func_offset is unknown. It can be tested,
            // copied and spilled, but it is not a valid callback target.
            dom.state
                .forget_type_dependent_values_reg(&pseudo.dst, registry);
            dom.state
                .assign_type_encoding(&pseudo.dst, T_FUNC, registry);
            assign_valid_ptr(dom, &pseudo.dst, false, ctx, registry);
        }
        PseudoAddressKind::ExternAddr => {
            // The address of an extern symbol that the loader resolves: any number.
            dom.state.havoc_register(&pseudo.dst, registry);
            dom.state.assign_type_encoding(&pseudo.dst, T_NUM, registry);
        }
        PseudoAddressKind::VariableAddr
        | PseudoAddressKind::MapByIdx
        | PseudoAddressKind::MapValueByIdx => {
            panic!("unexpected LoadPseudo kind during abstract transformation");
        }
    }
}

fn assign_valid_ptr(
    dom: &mut EbpfDomain,
    dst_reg: &Reg,
    maybe_null: bool,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) {
    let r = reg_pack(dst_reg, registry);
    dom.state.values.havoc(r.uvalue);
    if maybe_null {
        dom.state
            .values
            .add_constraint(&leq(0i64.into(), r.uvalue.into()), registry);
    } else {
        dom.state
            .values
            .add_constraint(&lt(0i64.into(), r.uvalue.into()), registry);
    }
    dom.state.values.add_constraint(
        &leq(r.uvalue.into(), ctx.runtime().ptr_max().into()),
        registry,
    );
}

fn recompute_stack_numeric_size_var(
    state: &mut TypeToNumDomain,
    stack: &ArrayDomain,
    type_variable: Variable,
    registry: &mut VariableRegistry,
) {
    let stack_numeric_size_variable = registry.kind_var(DataKind::StackNumericSizes, type_variable);
    if state
        .types
        .may_have_type_var(type_variable, T_STACK, registry)
    {
        let stack_offset_variable = registry.kind_var(DataKind::StackOffsets, type_variable);
        let numeric_size = stack.min_all_num_size(&state.values, stack_offset_variable, registry);
        if numeric_size > 0 {
            state
                .values
                .assign_i64(stack_numeric_size_variable, numeric_size as i64, registry);
        }
    }
}

fn recompute_stack_numeric_size_reg(
    state: &mut TypeToNumDomain,
    stack: &ArrayDomain,
    reg: &Reg,
    registry: &mut VariableRegistry,
) {
    let type_variable = reg_type(reg, registry);
    recompute_stack_numeric_size_var(state, stack, type_variable, registry);
}

/// Move a stack pointer's stack_numeric_size along with the pointer, which has advanced by `advance`
/// bytes. Precondition: `advance` >= 0 in every state of `state`; the callers havoc the size when the
/// pointer may move down.
///
/// Invariant: every constraint on a register's (or a spilled cell's) stack_numeric_size held by the
/// numeric domain is true of N, the length of the run of numeric bytes that starts at its
/// stack_offset. The domain keeps no constant upper bound on these variables
/// (`VariableRegistry::is_min_only`), since a constant is only ever proved as a lower bound on N, but
/// it does keep relations between them, such as the equality a register copy creates. Join, meet and
/// widening are sound for such true facts, so the transfer functions must not record a relation that
/// can be false.
///
/// Let N be the run at the old offset and N' the run at the new one. If the `advance` skipped bytes
/// are all numeric (advance <= N), then N' = N - advance exactly, and recording that equality is
/// sound. Otherwise N' is unrelated to N: a skipped byte may be a pointer and any number of numeric
/// bytes may follow. Recording N' = N - advance then would bound N from below by N' + advance, so a
/// later proof of numeric bytes at the new pointer (in a meet) would raise the size of the old one,
/// e.g., of a copy that still points at a spilled pointer (ANT-2026-5BZGMKXJ). In that case forget the
/// size and recompute what the stack contents prove.
fn advance_stack_numeric_size(
    state: &mut TypeToNumDomain,
    stack: &ArrayDomain,
    reg: &Reg,
    advance: LinearExpression,
    registry: &mut VariableRegistry,
) {
    let size = reg_pack(reg, registry).stack_numeric_size;
    if state
        .values
        .entail(&leq(advance.clone(), size.into()), registry)
    {
        let remaining = LinearExpression::from(size) - advance;
        state.values.assign_expr(size, &remaining, registry);
    } else {
        state.values.havoc(size);
        recompute_stack_numeric_size_reg(state, stack, reg, registry);
    }
}

// ============================================================================
// Stack load
// ============================================================================

#[expect(
    clippy::too_many_arguments,
    reason = "remaining args are all semantically distinct (state, stack, destination, address, width, base register, offset, access context)"
)]
fn do_load_stack(
    state: &mut TypeToNumDomain,
    stack: &mut ArrayDomain,
    target_reg: &Reg,
    symb_addr: &LinearExpression,
    width: i32,
    src_reg: &Reg,
    offset: i32,
    access: &mut StackAccess<'_>,
) {
    let addr = state.values.eval_interval(symb_addr, access.registry);
    let src_pack = reg_pack(src_reg, access.registry);
    // stack_numeric_size counts numeric bytes from src_reg.stack_offset upwards, while the load starts
    // `offset` bytes away from it: it says nothing about the bytes below, and only size - offset bytes
    // remain above.
    let width_cst = leq(
        i64::from(width).into(),
        LinearExpression::from(src_pack.stack_numeric_size)
            - LinearExpression::from(i64::from(offset)),
    );
    if offset >= 0 && state.values.entail(&width_cst, access.registry) {
        state.assign_type_encoding(target_reg, T_NUM, access.registry);
    } else {
        let loaded_type = stack.load_type(&addr, width, access.registry);
        state.assign_type_opt_expr(target_reg, &loaded_type, access.registry);
        if !state.types.is_initialized_reg(target_reg, access.registry) {
            state.havoc_register(target_reg, access.registry);
            return;
        }
    }

    let target = reg_pack(target_reg, access.registry);
    if width == 1 || width == 2 || width == 4 || width == 8 {
        // Use the addr before we havoc the destination register since we might be getting the
        // addr from that same register.
        let sresult = stack.load(&state.values, DataKind::Svalues, &addr, width, access);
        let uresult = stack.load(&state.values, DataKind::Uvalues, &addr, width, access);
        state.havoc_register_except_type(target_reg, access.registry);
        state
            .values
            .assign_or_havoc(target.svalue, &sresult, access.registry);
        state
            .values
            .assign_or_havoc(target.uvalue, &uresult, access.registry);
        for te in state.types.iterate_types(target_reg, access.registry) {
            for &kind in type_to_kinds(te) {
                let dst_var = access.registry.reg(kind, target_reg.v as i32);
                let loaded = stack.load(&state.values, kind, &addr, width, access);
                state
                    .values
                    .assign_or_havoc(dst_var, &loaded, access.registry);
            }
        }
    } else {
        state.havoc_register_except_type(target_reg, access.registry);
    }
}

/// Narrow the destination of a width-N load to the range implied by that width.
///
/// Zero-extending loads constrain both `svalue` and `uvalue`. Signed loads
/// havoc `uvalue`: a negative sign-extended value's unsigned 64-bit view is not
/// a single interval, so it cannot be represented. The caller must ensure the
/// type is `T_NUM`.
fn narrow_num_by_load_width(
    state: &mut TypeToNumDomain,
    target: &RegPack,
    width: i32,
    is_signed: bool,
    registry: &mut VariableRegistry,
) {
    if is_signed && (width == 1 || width == 2 || width == 4) {
        state
            .values
            .set(target.svalue, &Interval::signed_int(width * 8), registry);
        state.values.havoc(target.uvalue);
    } else if width == 1 || width == 2 {
        let full = Interval::unsigned_int(width * 8);
        state.values.set(target.svalue, &full, registry);
        state.values.set(target.uvalue, &full, registry);
    }
}

// ============================================================================
// Context load
// ============================================================================

/// The byte range a load of `width` bytes reads, over every address the load
/// may use.
fn read_range(addr: &Interval, width: i32) -> Interval {
    addr + &Interval::from_i64_pair(0, (width - 1) as i64)
}

/// Whether a load covering `bytes` can see any byte of the inline pointer slot
/// at `field_offset`. A field the context descriptor does not define is
/// negative.
fn may_read_ptr_field(bytes: &Interval, field_offset: i32, offset_width: i32) -> bool {
    if field_offset < 0 {
        return false;
    }
    let field = Interval::from_i64_pair(
        field_offset as i64,
        (field_offset + offset_width - 1) as i64,
    );
    !bytes.meet(&field).is_bottom()
}

fn do_load_ctx(
    state: &mut TypeToNumDomain,
    target_reg: &Reg,
    addr_vague: &LinearExpression,
    width: i32,
    is_signed: bool,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) {
    if state.values.is_bottom() {
        return;
    }

    let desc = ctx
        .program_info
        .program_type
        .ctx_descriptor
        .expect("missing program context descriptor");
    let target = reg_pack(target_reg, registry);

    if desc.end < 0 {
        state.havoc_register(target_reg, registry);
        state.assign_type_encoding(target_reg, T_NUM, registry);
        narrow_num_by_load_width(state, &target, width, is_signed, registry);
        return;
    }

    let interval = state.values.eval_interval(addr_vague, registry);
    let maybe_addr = interval.singleton();
    state.havoc_register(target_reg, registry);

    // We use offsets for packet data, data_end, and meta during verification,
    // but at runtime they will be 64-bit pointers. We can use the offset values
    // for verification like we use map_fd's as a proxy for maps which at
    // runtime are actually 64-bit memory pointers.
    let offset_width = desc.end - desc.data;

    // A load that reads even one byte of a pointer slot yields pointer bytes,
    // so its result must not be typed as a number: a partial or straddling read
    // would otherwise launder a real pointer into a scalar the program can leak.
    let bytes = read_range(&interval, width);
    let may_touch_ptr = may_read_ptr_field(&bytes, desc.data, offset_width)
        || may_read_ptr_field(&bytes, desc.meta, offset_width)
        || may_read_ptr_field(&bytes, desc.end, offset_width);

    let Some(addr) = maybe_addr else {
        if may_touch_ptr {
            state.types.havoc_type_reg(target_reg, registry);
        } else {
            state.assign_type_encoding(target_reg, T_NUM, registry);
            narrow_num_by_load_width(state, &target, width, is_signed, registry);
        }
        return;
    };

    let data_num = Number::from(desc.data as i64);
    let end_num = Number::from(desc.end as i64);
    let meta_num = Number::from(desc.meta as i64);
    if *addr == data_num {
        if width == offset_width {
            state.values.assign_i64(target.packet_offset, 0, registry);
        }
    } else if *addr == end_num {
        if width == offset_width {
            let packet_size = registry.packet_size();
            state
                .values
                .assign_var(target.packet_offset, packet_size, registry);
            // The packet is not bounded by max_packet_size. Helpers that reallocate it set its length
            // from their arguments (bpf_msg_pull_data, bpf_msg_push_data, bpf_skb_pull_data), and XDP
            // and tc see 65549-byte frames from ordinary loopback traffic. Bounding packet_offset by
            // max_packet_size here would make the code behind `data_end - data > max_packet_size`
            // unreachable, and so never checked. max_packet_size only limits comparison operands that
            // are not known to lie inside the packet (see check_valid_access).
            //
            // The one bound kept is the 32-bit cap the model puts on every pointer (see ptr_max): the
            // linear part of a packet is one kernel allocation, and the largest one Linux can make
            // (KMALLOC_MAX_SIZE: 4 MiB with 4 KiB pages) is far below 2 GiB. It keeps
            // `data_end - data` a number that fits a signed 32-bit register, so `(u32)len` is exact.
            state.values.add_constraint(
                &leq(target.packet_offset.into(), i64::from(i32::MAX).into()),
                registry,
            );
        }
    } else if *addr == meta_num {
        if width == offset_width {
            // The field holds data_meta_offset, which need not be meta_offset (the lowest accessible
            // offset): aliasing the two would make data_meta > data unreachable and leave whatever a
            // program hides behind that guard unchecked. Every load reads the same field value.
            let data_meta_offset = registry.data_meta_offset();
            state
                .values
                .assign_var(target.packet_offset, data_meta_offset, registry);
        }
    } else {
        if may_touch_ptr {
            state.types.havoc_type_reg(target_reg, registry);
        } else {
            // Inline ctx field (not data/data_end/meta): a plain scalar.
            state.assign_type_encoding(target_reg, T_NUM, registry);
            narrow_num_by_load_width(state, &target, width, is_signed, registry);
        }
        return;
    }
    if width == offset_width {
        state.assign_type_encoding(target_reg, T_PACKET, registry);
        // The pointer may be null: Linux hands sk_msg programs data == data_end == NULL when the
        // payload is shared with user space (sendpage/sendfile). A positive lower bound would make
        // the fall-through edge of a `data == 0` test bottom and leave the code behind it unchecked.
        // Packet accesses are bounded through packet_offset/packet_size, not through uvalue.
        state
            .values
            .add_constraint(&leq(0i64.into(), target.uvalue.into()), registry);
        state.values.add_constraint(
            &leq(target.uvalue.into(), ctx.runtime().ptr_max().into()),
            registry,
        );
    }
}

// ============================================================================
// Packet/shared load
// ============================================================================

fn do_load_packet_or_shared(
    state: &mut TypeToNumDomain,
    target_reg: &Reg,
    width: i32,
    is_signed: bool,
    registry: &mut VariableRegistry,
) {
    if state.values.is_bottom() {
        return;
    }
    let target = reg_pack(target_reg, registry);

    state.havoc_register(target_reg, registry);
    state.assign_type_encoding(target_reg, T_NUM, registry);

    // Small copies can be range-limited and useful for later arithmetic.
    narrow_num_by_load_width(state, &target, width, is_signed, registry);
}

// ============================================================================
// do_load: dispatch by base register type
// ============================================================================

fn do_load(
    dom: &mut EbpfDomain,
    b: &Mem,
    target_reg: &Reg,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) {
    let mem_reg = reg_pack(&b.access.basereg, registry);
    let width = b.access.width.bytes();
    let offset = b.access.offset;

    if b.access.basereg == R10_STACK_POINTER {
        let addr =
            LinearExpression::from(mem_reg.stack_offset) + LinearExpression::from(offset as i64);
        do_load_stack(
            &mut dom.state,
            &mut dom.stack,
            target_reg,
            &addr,
            width,
            &b.access.basereg,
            offset,
            &mut StackAccess::new(registry, ctx.runtime().big_endian),
        );
        return;
    }

    let basereg = b.access.basereg;
    let stack = &mut dom.stack;
    dom.state = dom
        .state
        .join_over_types(&basereg, registry, |state, te, registry| {
            match te {
                TypeEncoding::TUninit
                | TypeEncoding::TMap
                | TypeEncoding::TMapPrograms
                | TypeEncoding::TNum
                | TypeEncoding::TFunc => {
                    // no-op
                }
                TypeEncoding::TCtx => {
                    let mr = reg_pack(&basereg, registry);
                    let addr = LinearExpression::from(mr.ctx_offset)
                        + LinearExpression::from(offset as i64);
                    do_load_ctx(state, target_reg, &addr, width, b.is_signed, ctx, registry);
                }
                TypeEncoding::TStack => {
                    let mr = reg_pack(&basereg, registry);
                    let addr = LinearExpression::from(mr.stack_offset)
                        + LinearExpression::from(offset as i64);
                    do_load_stack(
                        state,
                        stack,
                        target_reg,
                        &addr,
                        width,
                        &basereg,
                        offset,
                        &mut StackAccess::new(registry, ctx.runtime().big_endian),
                    );
                }
                TypeEncoding::TPacket => {
                    do_load_packet_or_shared(state, target_reg, width, b.is_signed, registry);
                }
                TypeEncoding::TShared => {
                    do_load_packet_or_shared(state, target_reg, width, b.is_signed, registry);
                }
                TypeEncoding::TSocket | TypeEncoding::TBtfId | TypeEncoding::TAllocMem => {
                    // Upstream parity: placeholders until dedicated load semantics land.
                    do_load_packet_or_shared(state, target_reg, width, b.is_signed, registry);
                }
            }
        });
}

// ============================================================================
// do_store_stack
// ============================================================================

#[expect(
    clippy::too_many_arguments,
    reason = "remaining args are all semantically distinct (state, stack, address, width, two value expressions, optional source reg, access context); further bundling would obscure the call"
)]
fn do_store_stack(
    state: &mut TypeToNumDomain,
    stack: &mut ArrayDomain,
    symb_addr: &LinearExpression,
    exact_width: i32,
    val_svalue: &LinearExpression,
    val_uvalue: &LinearExpression,
    opt_val_reg: &Option<Reg>,
    access: &mut StackAccess<'_>,
) {
    let addr = state.values.eval_interval(symb_addr, access.registry);
    let width = Interval::from_i64(exact_width as i64);

    // no aliasing of val - we don't move from stack to stack, so we can just havoc first
    stack.havoc_type(&mut state.types, &addr, &width, access);
    for kind in iterate_kinds() {
        if kind == DataKind::Svalues || kind == DataKind::Uvalues {
            continue;
        }
        stack.havoc(&mut state.values, kind, &addr, &width, access);
    }

    let must_be_num;
    if let Some(val_reg) = opt_val_reg {
        if !state.types.is_initialized_reg(val_reg, access.registry) {
            // The register may hold anything, including a pointer, so treat this as a non-numeric
            // store of unknown type: every byte the store may reach must stop being numeric.
            // havoc_type above only clears num_bytes for a constant address; store_type also covers
            // the whole range of a non-constant one. The type cell it returns, if any, is left
            // unconstrained.
            stack.store_type(&mut state.types, &addr, &width, false, access);
            stack.havoc(&mut state.values, DataKind::Svalues, &addr, &width, access);
            stack.havoc(&mut state.values, DataKind::Uvalues, &addr, &width, access);
            // Skip the rest when source is uninitialized.
            // Still need to update stack_numeric_size below.
            must_be_num = false;
            update_stack_numeric_size_after_store(
                state,
                stack,
                &addr,
                &width,
                must_be_num,
                access.registry,
            );
            return;
        }
        must_be_num = state.types.is_in_group(val_reg, TS_NUM, access.registry);
    } else {
        // opt_val_reg is unset when storing an immediate value.
        must_be_num = true;
    }

    let val_type: LinearExpression = if must_be_num {
        LinearExpression::from(T_NUM as i64)
    } else {
        let val_reg = opt_val_reg.as_ref().unwrap();
        let type_var = access.registry.type_reg(val_reg.v as i32);
        LinearExpression::from(type_var)
    };

    let store_type_var = stack.store_type(&mut state.types, &addr, &width, must_be_num, access);
    state.assign_type_var_expr(store_type_var, &val_type, access.registry);

    // Forget both numeric views before either strong update below. Killing a cell of one
    // numeric kind also forgets that cell's other numeric kind, so a strong update over a
    // still-present cell of the other kind would erase the value just assigned to the first.
    // This must follow store_type, which marks the written bytes numeric so that the
    // numeric cells partially overlapping them can be split.
    stack.havoc(&mut state.values, DataKind::Svalues, &addr, &width, access);
    stack.havoc(&mut state.values, DataKind::Uvalues, &addr, &width, access);
    if exact_width == 8 {
        if let Some(sv) = stack.store(&mut state.values, DataKind::Svalues, &addr, &width, access) {
            state.values.assign_expr(sv, val_svalue, access.registry);
        }
        if let Some(uv) = stack.store(&mut state.values, DataKind::Uvalues, &addr, &width, access) {
            state.values.assign_expr(uv, val_uvalue, access.registry);
        }

        if !must_be_num {
            let val_reg = opt_val_reg.as_ref().unwrap();
            for te in state.types.iterate_types(val_reg, access.registry) {
                for &kind in type_to_kinds(te) {
                    let src_var = access.registry.reg(kind, val_reg.v as i32);
                    if let Some(dst_var) =
                        stack.store(&mut state.values, kind, &addr, &width, access)
                    {
                        state.values.assign_var(dst_var, src_var, access.registry);
                    }
                }
            }
        }
    } else if (exact_width == 1 || exact_width == 2 || exact_width == 4) && must_be_num {
        // Keep track of numbers on the stack that might be used as array indices.
        if let Some(stack_svalue) =
            stack.store(&mut state.values, DataKind::Svalues, &addr, &width, access)
        {
            state
                .values
                .assign_expr(stack_svalue, val_svalue, access.registry);
            state.values.inner_mut().overflow_bounds(
                stack_svalue,
                exact_width * 8,
                true,
                access.registry,
            );
        }
        if let Some(stack_uvalue) =
            stack.store(&mut state.values, DataKind::Uvalues, &addr, &width, access)
        {
            state
                .values
                .assign_expr(stack_uvalue, val_uvalue, access.registry);
            state.values.inner_mut().overflow_bounds(
                stack_uvalue,
                exact_width * 8,
                false,
                access.registry,
            );
        }
    }

    update_stack_numeric_size_after_store(
        state,
        stack,
        &addr,
        &width,
        must_be_num,
        access.registry,
    );
}

/// Update stack_numeric_size for any stack type variables after a store.
fn update_stack_numeric_size_after_store(
    state: &mut TypeToNumDomain,
    stack: &ArrayDomain,
    addr: &Interval,
    width: &Interval,
    must_be_num: bool,
    registry: &mut VariableRegistry,
) {
    let type_variables = registry.get_type_variables();
    for type_variable in &type_variables {
        if !state.types.is_initialized_var(*type_variable, registry)
            || !state
                .types
                .may_have_type_var(*type_variable, T_STACK, registry)
        {
            continue;
        }
        let stack_offset_variable = registry.kind_var(DataKind::StackOffsets, *type_variable);
        let stack_numeric_size_variable =
            registry.kind_var(DataKind::StackNumericSizes, *type_variable);

        // See if the variable's numeric interval may overlap with changed bytes.
        // Compare interval bounds instead of calling intersect(): intersect() copies the whole
        // numeric domain, and this loop runs on every stack store for every stack-typed variable,
        // including every stack pointer spilled to the stack. The bounds over-approximate the
        // relational answer, so no required update is skipped; a spurious overlap only recomputes.
        let numeric_start = state
            .values
            .eval_interval_var(stack_offset_variable, registry);
        let numeric_end = &numeric_start
            + &state
                .values
                .eval_interval_var(stack_numeric_size_variable, registry);
        if addr.lb() <= numeric_end.ub() && (addr + width).ub() >= numeric_start.lb() {
            if !must_be_num {
                state.values.havoc(stack_numeric_size_variable);
            }
            recompute_stack_numeric_size_var(state, stack, *type_variable, registry);
        }
    }
}

// ============================================================================
// do_mem_store: dispatch by base register type
// ============================================================================

fn do_mem_store(
    dom: &mut EbpfDomain,
    b: &Mem,
    val_svalue: &LinearExpression,
    val_uvalue: &LinearExpression,
    opt_val_reg: &Option<Reg>,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) {
    if dom.is_bottom() {
        return;
    }
    let width = b.access.width.bytes();
    let offset = Number::from(b.access.offset as i64);
    if b.access.basereg == R10_STACK_POINTER {
        let r10_stack_offset = reg_pack(&b.access.basereg, registry).stack_offset;
        let r10_interval = dom
            .state
            .values
            .eval_interval_var(r10_stack_offset, registry);
        if let Some(r10_offset) = r10_interval.singleton() {
            let stack_offset = r10_offset.narrow_to_i64() as i32;
            let base_addr = LinearExpression::from(stack_offset as i64);
            let symb_addr = base_addr + LinearExpression::from(offset);
            do_store_stack(
                &mut dom.state,
                &mut dom.stack,
                &symb_addr,
                width,
                val_svalue,
                val_uvalue,
                opt_val_reg,
                &mut StackAccess::new(registry, ctx.runtime().big_endian),
            );
            return;
        }
    }
    let basereg = b.access.basereg;
    if !dom
        .state
        .types
        .may_have_type_reg(&basereg, T_STACK, registry)
    {
        return;
    }
    // do_store_stack marks the written bytes numeric in the stack domain, which is shared by
    // every type branch and not re-joined by join_over_types. When the base may also be a
    // non-stack pointer, the stack is unchanged on that path, so join the pre-store stack back in.
    let pre_stack = dom
        .state
        .types
        .iterate_types(&basereg, registry)
        .iter()
        .any(|&te| te != T_STACK)
        .then(|| dom.stack.clone());
    let big_endian = ctx.runtime().big_endian;
    let stack = &mut dom.stack;
    dom.state = dom
        .state
        .join_over_types(&basereg, registry, |state, te, registry| {
            if te == T_STACK {
                let base_pack = reg_pack(&basereg, registry);
                let base_addr = LinearExpression::from(base_pack.stack_offset);
                let symb_addr = base_addr + LinearExpression::from(offset);
                do_store_stack(
                    state,
                    stack,
                    &symb_addr,
                    width,
                    val_svalue,
                    val_uvalue,
                    opt_val_reg,
                    &mut StackAccess::new(registry, big_endian),
                );
            }
            // do nothing for any other type
        });
    if let Some(pre_stack) = &pre_stack {
        dom.stack.join_assign(pre_stack);
    }
}

// ============================================================================
// Arithmetic helpers
// ============================================================================

fn add_to_reg(
    dom: &mut EbpfDomain,
    dst_reg: &Reg,
    imm: i64,
    finite_width: i32,
    registry: &mut VariableRegistry,
) {
    let dst = reg_pack(dst_reg, registry);
    let n = Number::from(imm);
    if dom.state.types.is_in_group(dst_reg, TS_NUM, registry) {
        // T_NUM: the standard coupled signed/unsigned overflow on both halves.
        dom.state.values.inner_mut().add_overflow_num(
            dst.svalue,
            dst.uvalue,
            &n,
            finite_width,
            registry,
        );
    } else if dom.state.types.may_have_type_reg(dst_reg, T_NUM, registry) {
        // The destination may also be a pointer (a {number, pointer} union). svalue describes
        // only the numeric alternative while uvalue is shared by every alternative, so advance
        // each on its own: add_overflow() would recompute uvalue from svalue and thereby drop
        // the pointer's address from it.
        let values = dom.state.values.inner_mut();
        for value in [dst.svalue, dst.uvalue] {
            values.apply_binop_var_num(
                FiniteBinOp::Arith(ArithBinOp::ADD),
                value,
                value,
                &n,
                finite_width,
                registry,
            );
        }
        values.overflow_bounds_pair(dst.svalue, dst.uvalue, finite_width, registry);
        // This path does not advance any pointer offset, so invalidate them rather than
        // leaving a stale offset that a later bounds check would reason from.
        dom.state.havoc_offsets(dst_reg, registry);
    } else {
        // Pointer-only: advance the pointer's offset (e.g. packet_offset) and uvalue. svalue
        // carries no meaning for non-T_NUM registers, and is forgotten.
        // Advance the primary kind variable of every type the register may have. Each such
        // variable is meaningful only while the register has its type, so advancing all of them
        // is exact for every alternative and relates no variable to another type's.
        for te in dom.state.types.iterate_types(dst_reg, registry) {
            if let Some(offset) = get_type_offset_variable(dst_reg, te, registry) {
                dom.state.values.inner_mut().add_num(offset, &n, registry);
            }
        }
        dom.state.values.inner_mut().apply_unsigned_var_num(
            FiniteBinOp::Arith(ArithBinOp::ADD),
            dst.svalue,
            dst.uvalue,
            dst.uvalue,
            &n,
            finite_width,
            registry,
        );
        dom.state.values.havoc(dst.svalue); // A pointer has no svalue.
    }
    if dom
        .state
        .types
        .may_have_type_reg(dst_reg, T_STACK, registry)
    {
        if imm > 0 {
            advance_stack_numeric_size(&mut dom.state, &dom.stack, dst_reg, imm.into(), registry);
        } else if imm < 0 {
            dom.state.values.havoc(dst.stack_numeric_size);
        }
        recompute_stack_numeric_size_reg(&mut dom.state, &dom.stack, dst_reg, registry);
    }
}

fn shl_to_reg(
    dom: &mut EbpfDomain,
    dst_reg: &Reg,
    mut imm: i32,
    finite_width: i32,
    registry: &mut VariableRegistry,
) {
    dom.state.havoc_offsets(dst_reg, registry);

    // The BPF ISA requires masking the imm.
    imm &= finite_width - 1;
    let dst = reg_pack(dst_reg, registry);
    if dom.state.types.is_in_group(dst_reg, TS_NUM, registry) {
        dom.state
            .values
            .inner_mut()
            .shl(dst.svalue, dst.uvalue, imm, finite_width, registry);
    } else {
        dom.state.values.havoc(dst.svalue);
        dom.state.values.havoc(dst.uvalue);
    }
}

fn lshr_to_reg(
    dom: &mut EbpfDomain,
    dst_reg: &Reg,
    mut imm: i32,
    finite_width: i32,
    registry: &mut VariableRegistry,
) {
    dom.state.havoc_offsets(dst_reg, registry);

    // The BPF ISA requires masking the imm.
    imm &= finite_width - 1;
    let dst = reg_pack(dst_reg, registry);
    if dom.state.types.is_in_group(dst_reg, TS_NUM, registry) {
        dom.state
            .values
            .inner_mut()
            .lshr(dst.svalue, dst.uvalue, imm, finite_width, registry);
    } else {
        dom.state.values.havoc(dst.svalue);
        dom.state.values.havoc(dst.uvalue);
    }
}

fn ashr_to_reg(
    dom: &mut EbpfDomain,
    dst_reg: &Reg,
    right_svalue: &LinearExpression,
    finite_width: i32,
    registry: &mut VariableRegistry,
) {
    dom.state.havoc_offsets(dst_reg, registry);

    let dst = reg_pack(dst_reg, registry);
    if dom.state.types.is_in_group(dst_reg, TS_NUM, registry) {
        dom.state.values.inner_mut().ashr(
            dst.svalue,
            dst.uvalue,
            right_svalue,
            finite_width,
            registry,
        );
    } else {
        dom.state.values.havoc(dst.svalue);
        dom.state.values.havoc(dst.uvalue);
    }
}

// ============================================================================
// Instruction transformers
// ============================================================================

/// The checker restricts which comparisons unprivileged programs may make, but privileged programs
/// are not checked, so each case below narrows only what holds regardless of where regions lie.
/// A pointer compared with anything but a same-region pointer or zero yields no information, and
/// neither does a pointer that may have left its region (see `is_within_region`).
fn transform_assume(
    dom: &mut EbpfDomain,
    s: &Assume,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) {
    if dom.is_bottom() {
        return;
    }
    let cond = &s.cond;
    let left = &cond.left;
    let dst = reg_pack(left, registry);
    match &cond.right {
        Value::Reg(src_reg) => {
            let src = reg_pack(src_reg, registry);
            dom.state = dom
                .state
                .join_over_types(left, registry, |state, dst_type, registry| {
                    *state =
                        state.join_over_types(src_reg, registry, |state, src_type, registry| {
                            if dst_type == T_NUM && src_type == T_NUM {
                                let constraints = state.values.assume_cst_reg(
                                    cond.op, cond.is64, dst.svalue, dst.uvalue, src.svalue,
                                    src.uvalue, registry,
                                );
                                for cst in &constraints {
                                    state.values.add_constraint(cst, registry);
                                }
                            } else if dst_type == src_type {
                                if admits_pointer_operands(cond)
                                    && offsets_decide_pointer_comparison(dst_type)
                                    && is_within_region(state, ctx, left, dst_type, registry)
                                    && is_within_region(state, ctx, src_reg, src_type, registry)
                                    && let Some(dst_offset) =
                                        get_type_offset_variable(left, dst_type, registry)
                                    && let Some(src_offset) =
                                        get_type_offset_variable(src_reg, src_type, registry)
                                {
                                    state.values.add_constraint(
                                        &assume_cst_offsets_reg(cond.op, dst_offset, src_offset),
                                        registry,
                                    );
                                }
                            } else if src_type == T_NUM {
                                let src_is_zero = expr_eq(src.svalue.into(), 0i64.into());
                                if state.values.entail(&src_is_zero, registry) {
                                    assume_pointer_null_check(state, ctx, cond, dst_type, registry);
                                }
                            }
                        });
                });
        }
        Value::Imm(imm_val) => {
            let imm = imm_val.v as i64;
            dom.state = dom
                .state
                .join_over_types(left, registry, |state, dst_type, registry| {
                    if dst_type == T_NUM {
                        let constraints = state.values.assume_cst_imm(
                            cond.op, cond.is64, dst.svalue, dst.uvalue, imm, registry,
                        );
                        for cst in &constraints {
                            state.values.add_constraint(cst, registry);
                        }
                    } else if imm == 0 {
                        assume_pointer_null_check(state, ctx, cond, dst_type, registry);
                    }
                });
        }
    }
}

fn transform_un(
    dom: &mut EbpfDomain,
    stmt: &Un,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) {
    if dom.is_bottom() {
        return;
    }
    let dst = reg_pack(&stmt.dst, registry);
    let big_endian = ctx.runtime().big_endian;

    // `swap_fn` returns a `Number` rather than an i64: the unsigned value of a 64-bit result
    // can exceed i64::MAX, and recording it as negative would make unsigned comparisons unsound.
    let swap_endianness = |state: &mut TypeToNumDomain,
                           v: Variable,
                           swap_fn: fn(i64) -> Number,
                           dst_reg: &Reg,
                           registry: &mut VariableRegistry| {
        if state.types.is_in_group(dst_reg, TS_NUM, registry) {
            let interval = state.values.eval_interval_var(v, registry);
            if let Some(n) = interval.singleton()
                && n.fits_cast_to(64)
            {
                let val = n.cast_to_signed_width(64).narrow_to_i64();
                let swapped = Interval::from_number(swap_fn(val));
                state.values.set(v, &swapped, registry);
                return;
            }
        }
        state.values.havoc(v);
        state.havoc_offsets(dst_reg, registry);
    };

    match stmt.op {
        UnOp::BE16 => {
            if !big_endian {
                let f = |x: i64| Number::from(u64::from((x as u16).swap_bytes()));
                swap_endianness(&mut dom.state, dst.svalue, f, &stmt.dst, registry);
                swap_endianness(&mut dom.state, dst.uvalue, f, &stmt.dst, registry);
            } else {
                let f = |x: i64| Number::from(u64::from(x as u16));
                swap_endianness(&mut dom.state, dst.svalue, f, &stmt.dst, registry);
                swap_endianness(&mut dom.state, dst.uvalue, f, &stmt.dst, registry);
            }
        }
        UnOp::BE32 => {
            if !big_endian {
                let f = |x: i64| Number::from(u64::from((x as u32).swap_bytes()));
                swap_endianness(&mut dom.state, dst.svalue, f, &stmt.dst, registry);
                swap_endianness(&mut dom.state, dst.uvalue, f, &stmt.dst, registry);
            } else {
                let f = |x: i64| Number::from(u64::from(x as u32));
                swap_endianness(&mut dom.state, dst.svalue, f, &stmt.dst, registry);
                swap_endianness(&mut dom.state, dst.uvalue, f, &stmt.dst, registry);
            }
        }
        UnOp::BE64 => {
            if !big_endian {
                let fs = |x: i64| Number::from(x.swap_bytes());
                let fu = |x: i64| Number::from((x as u64).swap_bytes());
                swap_endianness(&mut dom.state, dst.svalue, fs, &stmt.dst, registry);
                swap_endianness(&mut dom.state, dst.uvalue, fu, &stmt.dst, registry);
            }
        }
        UnOp::LE16 => {
            if big_endian {
                let f = |x: i64| Number::from(u64::from((x as u16).swap_bytes()));
                swap_endianness(&mut dom.state, dst.svalue, f, &stmt.dst, registry);
                swap_endianness(&mut dom.state, dst.uvalue, f, &stmt.dst, registry);
            } else {
                let f = |x: i64| Number::from(u64::from(x as u16));
                swap_endianness(&mut dom.state, dst.svalue, f, &stmt.dst, registry);
                swap_endianness(&mut dom.state, dst.uvalue, f, &stmt.dst, registry);
            }
        }
        UnOp::LE32 => {
            if big_endian {
                let f = |x: i64| Number::from(u64::from((x as u32).swap_bytes()));
                swap_endianness(&mut dom.state, dst.svalue, f, &stmt.dst, registry);
                swap_endianness(&mut dom.state, dst.uvalue, f, &stmt.dst, registry);
            } else {
                let f = |x: i64| Number::from(u64::from(x as u32));
                swap_endianness(&mut dom.state, dst.svalue, f, &stmt.dst, registry);
                swap_endianness(&mut dom.state, dst.uvalue, f, &stmt.dst, registry);
            }
        }
        UnOp::LE64 => {
            if big_endian {
                let fs = |x: i64| Number::from(x.swap_bytes());
                let fu = |x: i64| Number::from((x as u64).swap_bytes());
                swap_endianness(&mut dom.state, dst.svalue, fs, &stmt.dst, registry);
                swap_endianness(&mut dom.state, dst.uvalue, fu, &stmt.dst, registry);
            }
        }
        UnOp::SWAP16 => {
            let f = |x: i64| Number::from(u64::from((x as u16).swap_bytes()));
            swap_endianness(&mut dom.state, dst.svalue, f, &stmt.dst, registry);
            swap_endianness(&mut dom.state, dst.uvalue, f, &stmt.dst, registry);
        }
        UnOp::SWAP32 => {
            let f = |x: i64| Number::from(u64::from((x as u32).swap_bytes()));
            swap_endianness(&mut dom.state, dst.svalue, f, &stmt.dst, registry);
            swap_endianness(&mut dom.state, dst.uvalue, f, &stmt.dst, registry);
        }
        UnOp::SWAP64 => {
            let fs = |x: i64| Number::from(x.swap_bytes());
            let fu = |x: i64| Number::from((x as u64).swap_bytes());
            swap_endianness(&mut dom.state, dst.svalue, fs, &stmt.dst, registry);
            swap_endianness(&mut dom.state, dst.uvalue, fu, &stmt.dst, registry);
        }
        UnOp::NEG => {
            dom.state.values.inner_mut().neg(
                dst.svalue,
                dst.uvalue,
                if stmt.is64 { 64 } else { 32 },
                registry,
            );
            dom.state.havoc_offsets(&stmt.dst, registry);
        }
    }
}

fn transform_exit(
    dom: &mut EbpfDomain,
    a: &Exit,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) {
    if dom.is_bottom() {
        return;
    }
    if a.after_tail_call {
        dom.state
            .havoc_register_except_type(&R0_RETURN_VALUE, registry);
        dom.state
            .assign_type_encoding(&R0_RETURN_VALUE, T_NUM, registry);
    }
    let prefix = &a.stack_frame_prefix;
    if prefix.is_empty() {
        return;
    }
    havoc_subprogram_stack(
        dom,
        prefix,
        registry,
        ctx.runtime().big_endian,
        ctx.runtime().subprogram_stack_size,
    );
    restore_callee_saved_registers(dom, prefix, registry);

    // Restore r10.
    add_to_reg(
        dom,
        &R10_STACK_POINTER,
        i64::from(ctx.runtime().subprogram_stack_size),
        64,
        registry,
    );

    // Scratch r1-r5: the callee may have clobbered them (caller-saved per BPF ABI).
    scratch_caller_saved_registers(dom, registry);
}

fn transform_packet(
    dom: &mut EbpfDomain,
    _a: &Packet,
    _ctx: &DomainContext,
    registry: &mut VariableRegistry,
) {
    if dom.is_bottom() {
        return;
    }
    let r0_reg = R0_RETURN_VALUE;
    dom.state.havoc_register_except_type(&r0_reg, registry);
    dom.state.assign_type_encoding(&r0_reg, T_NUM, registry);
    scratch_caller_saved_registers(dom, registry);
}

fn transform_mem(
    dom: &mut EbpfDomain,
    b: &Mem,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) -> Result<(), VerificationError> {
    if dom.is_bottom() {
        return Ok(());
    }
    match &b.value {
        Value::Reg(preg) => {
            if b.is_load {
                do_load(dom, b, preg, ctx, registry);
                if b.is_signed {
                    let op = match b.access.width {
                        AccessSize::Byte => BinOp::MOVSX8,
                        AccessSize::Half => BinOp::MOVSX16,
                        AccessSize::Word => BinOp::MOVSX32,
                        // Mirrors upstream CRAB_ERROR("unexpected MEMSX width").
                        // Both unmarshallers reject MEMSX DWord, so this arm is
                        // defensive; surfacing it as a verification failure
                        // keeps parity with upstream instead of aborting.
                        AccessSize::DWord => {
                            return Err(VerificationError::new(
                                "unexpected MEMSX width".to_string(),
                            ));
                        }
                    };
                    transform_bin(
                        dom,
                        &Bin {
                            op,
                            dst: *preg,
                            v: Value::Reg(*preg),
                            is64: true,
                            lddw: false,
                        },
                        ctx,
                        registry,
                    )?;
                }
            } else {
                let data_reg = reg_pack(preg, registry);
                let svalue: LinearExpression = data_reg.svalue.into();
                let uvalue: LinearExpression = data_reg.uvalue.into();
                let opt = Some(*preg);
                do_mem_store(dom, b, &svalue, &uvalue, &opt, ctx, registry);
            }
        }
        Value::Imm(imm) => {
            let v = imm.v;
            let svalue: LinearExpression = (v as i64).into();
            let uvalue: LinearExpression = Number::from(v).into();
            do_mem_store(dom, b, &svalue, &uvalue, &None, ctx, registry);
        }
    }
    Ok(())
}

fn transform_atomic(
    dom: &mut EbpfDomain,
    a: &Atomic,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) -> Result<(), VerificationError> {
    if dom.is_bottom() {
        return Ok(());
    }
    if !dom
        .state
        .types
        .is_in_group(&a.access.basereg, TS_DEREFERENCEABLE, registry)
        || !dom.state.types.is_in_group(&a.valreg, TS_NUM, registry)
    {
        return Ok(());
    }
    if !dom
        .state
        .types
        .may_have_type_reg(&a.access.basereg, T_STACK, registry)
    {
        // Non-stack memory contents are not tracked here. A fetch/CMPXCHG
        // therefore reads an unknown old value into the result register.
        if a.op == AtomicOp::CMPXCHG {
            dom.state
                .havoc_register_except_type(&R0_RETURN_VALUE, registry);
        } else if a.fetch {
            dom.state.havoc_register_except_type(&a.valreg, registry);
        }
        return Ok(());
    }

    // Fetch the current value into the R11 pseudo-register.
    let r11 = R11_ATOMIC_SCRATCH;
    let load_mem = Mem {
        access: a.access.clone(),
        value: Value::Reg(r11),
        is_load: true,
        is_signed: false,
    };
    transform_mem(dom, &load_mem, ctx, registry)?;

    // Compute the new value in R11.
    let bin = atomic_to_bin(a);
    transform_bin(dom, &bin, ctx, registry)?;

    if a.op == AtomicOp::CMPXCHG {
        // For CMPXCHG, store the original value in r0.
        let load_r0 = Mem {
            access: a.access.clone(),
            value: Value::Reg(R0_RETURN_VALUE),
            is_load: true,
            is_signed: false,
        };
        transform_mem(dom, &load_r0, ctx, registry)?;

        // For now we just havoc the value of R11.
        dom.state.havoc_register_except_type(&r11, registry);
    } else if a.fetch {
        // For other FETCH operations, store the original value in the src register.
        let load_valreg = Mem {
            access: a.access.clone(),
            value: Value::Reg(a.valreg),
            is_load: true,
            is_signed: false,
        };
        transform_mem(dom, &load_valreg, ctx, registry)?;
    }

    // Store the new value back in the original shared memory location.
    let store_mem = Mem {
        access: a.access.clone(),
        value: Value::Reg(r11),
        is_load: false,
        is_signed: false,
    };
    transform_mem(dom, &store_mem, ctx, registry)?;

    // Clear the R11 pseudo-register.
    dom.state.havoc_register(&r11, registry);
    Ok(())
}

fn transform_call(
    dom: &mut EbpfDomain,
    call: &Call,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) -> Result<(), VerificationError> {
    if dom.is_bottom() {
        return Ok(());
    }

    let mut maybe_fd_reg: Option<Reg> = None;
    for param in &call.contract.singles {
        match param.kind {
            ArgSingleKind::MapFd => {
                maybe_fd_reg = Some(param.reg);
            }
            ArgSingleKind::Anything
            | ArgSingleKind::MapFdPrograms
            | ArgSingleKind::PtrToMapKey
            | ArgSingleKind::PtrToMapValue
            | ArgSingleKind::PtrToFunc
            | ArgSingleKind::PtrToCtx
            | ArgSingleKind::PtrToStack
            | ArgSingleKind::PtrToSocket
            | ArgSingleKind::PtrToBtfId
            | ArgSingleKind::PtrToAllocMem
            | ArgSingleKind::PtrToSpinLock
            | ArgSingleKind::PtrToTimer
            | ArgSingleKind::ConstSizeOrZero => {
                // Do nothing.
            }
            ArgSingleKind::PtrToWritableMapValue => {
                // Map-value-sized writable pointer: the helper may store a number at the pointed-to
                // location. ValidMapKeyValue already requires these bytes to be numeric, and they
                // remain so whether or not the helper writes them; only their previous contents must
                // be forgotten.
                let width = match &maybe_fd_reg {
                    Some(fd_reg) => dom.get_map_value_size(fd_reg, ctx, registry),
                    None => Interval::top(),
                };
                let reg = param.reg;
                let big_endian = ctx.runtime().big_endian;
                let stack = &mut dom.stack;
                dom.state = dom
                    .state
                    .join_over_types(&reg, registry, |state, te, registry| {
                        if te != T_STACK {
                            return;
                        }
                        let Some(offset) = get_type_offset_variable(&reg, te, registry) else {
                            return;
                        };
                        let addr = state.values.eval_interval_var(offset, registry);
                        for kind in iterate_kinds() {
                            stack.havoc(
                                &mut state.values,
                                kind,
                                &addr,
                                &width,
                                &mut StackAccess::new(registry, big_endian),
                            );
                        }
                    });
            }
            ArgSingleKind::PtrToWritableLong | ArgSingleKind::PtrToWritableInt => {
                // Fixed-width writable pointer: helper may store a number there.
                let width = if matches!(param.kind, ArgSingleKind::PtrToWritableLong) {
                    Interval::from_i64(8)
                } else {
                    Interval::from_i64(4)
                };
                let reg = param.reg;
                let big_endian = ctx.runtime().big_endian;
                let stack = &mut dom.stack;
                let mut only_stack = true;
                let mut stack_addr: Option<Interval> = None;
                dom.state = dom
                    .state
                    .join_over_types(&reg, registry, |state, te, registry| {
                        if te != T_STACK {
                            only_stack = false;
                            return;
                        }
                        let Some(offset) = get_type_offset_variable(&reg, te, registry) else {
                            only_stack = false;
                            return;
                        };
                        let addr = state.values.eval_interval_var(offset, registry);
                        stack_addr = Some(addr);
                        for kind in iterate_kinds() {
                            stack.havoc(
                                &mut state.values,
                                kind,
                                &addr,
                                &width,
                                &mut StackAccess::new(registry, big_endian),
                            );
                        }
                        // iterate_kinds() covers the value kinds only; forget the type cells as
                        // well (see PtrToWritableMem below).
                        stack.havoc_type(
                            &mut state.types,
                            &addr,
                            &width,
                            &mut StackAccess::new(registry, big_endian),
                        );
                    });
                // As for PtrToWritableMem below: store_numbers mutates the shared stack domain,
                // so it runs only when the pointer is definitely stack.
                if only_stack && let Some(addr) = stack_addr {
                    dom.stack.store_numbers(&addr, &width);
                }
            }
        }
    }

    for param in &call.contract.pairs {
        match param.kind {
            ArgPairKind::PtrToReadableMem => {
                // Do nothing. No side effect allowed.
            }
            ArgPairKind::PtrToWritableMem | ArgPairKind::PtrToReadWriteMem => {
                // The called function may overwrite the pointed-to memory, so a
                // stack-typed pointer requires havocing the covered stack cells.
                // Compute the stack address per type inside join_over_types
                // (mirroring PtrToWritableLong/Int above): the checker only
                // requires mem in {stack, packet, shared}, so param.mem's type
                // need not be a singleton. Havocing per type fixes the stale-value
                // leak for a non-singleton type such as {stack, shared} (a no-type
                // lookup bails on None and never havocs, leaving stale stack
                // values a later load could read).
                let size_pack = reg_pack(&param.size, registry);
                let width = dom
                    .state
                    .values
                    .eval_interval_var(size_pack.svalue, registry);

                let mem_reg = param.mem;
                let big_endian = ctx.runtime().big_endian;
                let stack = &mut dom.stack;
                let mut only_stack = true;
                let mut stack_addr: Option<Interval> = None;
                dom.state = dom
                    .state
                    .join_over_types(&mem_reg, registry, |state, te, registry| {
                        if te == T_STACK {
                            let Some(offset) = get_type_offset_variable(&mem_reg, te, registry)
                            else {
                                only_stack = false;
                                return;
                            };
                            let addr = state.values.eval_interval_var(offset, registry);
                            stack_addr = Some(addr);
                            for kind in iterate_kinds() {
                                stack.havoc(
                                    &mut state.values,
                                    kind,
                                    &addr,
                                    &width,
                                    &mut StackAccess::new(registry, big_endian),
                                );
                            }
                            // iterate_kinds() covers the value kinds only. The type cells must go
                            // too: store_numbers below only marks the bytes numeric for a constant
                            // address and width, so otherwise a spilled pointer would keep its type
                            // after the helper overwrote its bytes. This must follow the value havoc,
                            // which can only split a partially overwritten numeric cell while its
                            // bytes are still marked numeric.
                            stack.havoc_type(
                                &mut state.types,
                                &addr,
                                &width,
                                &mut StackAccess::new(registry, big_endian),
                            );
                        } else {
                            only_stack = false;
                        }
                    });
                // store_numbers marks the covered stack cells initialized-numeric.
                // Unlike the per-type havoc above, it mutates the shared stack
                // domain that join_over_types does not re-join, so it must run
                // only when mem is definitely stack -- otherwise a {stack, shared}
                // pointer would mark the stack numeric even on the shared path,
                // letting a later stack read wrongly pass ValidAccess.
                if only_stack && let Some(addr) = stack_addr {
                    dom.stack.store_numbers(&addr, &width);
                }
            }
        }
    }

    let r0_reg = R0_RETURN_VALUE;
    let r0_pack = reg_pack(&r0_reg, registry);
    dom.state.values.havoc(r0_pack.stack_numeric_size);

    // Set r0 as a nullable T_SHARED pointer at offset 0.
    let assign_nullable_shared_pointer = |dom: &mut EbpfDomain, registry: &mut VariableRegistry| {
        dom.state
            .forget_type_dependent_values_reg(&r0_reg, registry);
        dom.state.assign_type_encoding(&r0_reg, T_SHARED, registry);
        assign_valid_ptr(dom, &r0_reg, true, ctx, registry);
        dom.state
            .values
            .assign_i64(r0_pack.shared_offset, 0, registry);
    };
    // r0 points into a region of unknown size and access; havoc both to prevent stale values.
    let assign_unknown_shared_value = |dom: &mut EbpfDomain, registry: &mut VariableRegistry| {
        assign_nullable_shared_pointer(dom, registry);
        dom.state.values.havoc(r0_pack.shared_region_size);
        dom.state.values.havoc(r0_pack.shared_access);
    };

    if call.contract.is_map_lookup {
        // Map lookup is the only way to get a null pointer.
        let resolved = 'resolve: {
            let Some(ref fd_reg) = maybe_fd_reg else {
                break 'resolve false;
            };
            let Some(map_type) = dom.get_map_type(fd_reg, ctx, registry) else {
                break 'resolve false;
            };
            if ctx.platform.get_map_type(map_type).value_type == EbpfMapValueType::Map {
                // Map-of-maps: r0 is an inner map fd if known, otherwise an opaque shared pointer.
                if let Some(inner_map_fd) = dom.get_map_inner_map_fd(fd_reg, ctx, registry) {
                    do_load_mapfd(
                        dom,
                        &r0_reg,
                        inner_map_fd as i64 as i32,
                        true,
                        ctx,
                        registry,
                    )?;
                } else {
                    assign_unknown_shared_value(dom, registry);
                }
                break 'resolve true;
            }
            // Regular map: r0 points into a value of one of the maps that fd_reg may refer to.
            assign_nullable_shared_pointer(dom, registry);
            let value_size = dom.get_map_value_size(fd_reg, ctx, registry);
            dom.state
                .values
                .set(r0_pack.shared_region_size, &value_size, registry);
            let access = dom.get_map_program_access(fd_reg, ctx, registry);
            dom.state
                .values
                .set(r0_pack.shared_access, &access, registry);
            true
        };
        if !resolved {
            assign_unknown_shared_value(dom, registry);
        }
    } else if let Some(return_arg) = &call.contract.return_arg {
        // r0 is the argument itself, so it keeps the argument's type and offsets.
        dom.state.assign_reg(&r0_reg, return_arg, registry);
    } else if let Some(return_ptr_type) = call.contract.return_ptr_type {
        dom.state
            .forget_type_dependent_values_reg(&r0_reg, registry);
        dom.state
            .assign_type_encoding(&r0_reg, return_ptr_type, registry);
        assign_valid_ptr(dom, &r0_reg, call.contract.return_nullable, ctx, registry);
        if return_ptr_type == T_ALLOC_MEM
            && let Some(alloc_size_reg) = &call.contract.alloc_size_reg
        {
            let r0_pack = reg_pack(&r0_reg, registry);
            dom.state
                .values
                .assign_i64(r0_pack.alloc_mem_offset, 0, registry);
            let size_value = dom
                .state
                .values
                .eval_interval_var(reg_pack(alloc_size_reg, registry).uvalue, registry);
            dom.state
                .values
                .set(r0_pack.alloc_mem_size, &size_value, registry);
        } else if return_ptr_type == T_SOCKET {
            let r0_pack = reg_pack(&r0_reg, registry);
            dom.state
                .values
                .assign_i64(r0_pack.socket_offset, 0, registry);
        } else {
            dom.state.havoc_offsets(&r0_reg, registry);
        }
    } else if call.contract.return_void {
        // The call may fall through without writing r0 (a failed tail call), so r0 still holds
        // whatever it held before and must not be retyped as a number: treat it like the scratched
        // r1-r5.
        dom.state.havoc_register(&r0_reg, registry);
    } else {
        dom.state.havoc_register_except_type(&r0_reg, registry);
        dom.state.assign_type_encoding(&r0_reg, T_NUM, registry);
    }

    scratch_caller_saved_registers(dom, registry);
    if call.contract.reallocate_packet {
        forget_packet_pointers(dom, ctx, registry);
    }
    Ok(())
}

fn transform_call_local(
    dom: &mut EbpfDomain,
    call: &CallLocal,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) {
    if dom.is_bottom() {
        return;
    }
    save_callee_saved_registers(dom, &call.stack_frame_prefix, registry);

    // Update r10.
    add_to_reg(
        dom,
        &R10_STACK_POINTER,
        -i64::from(ctx.runtime().subprogram_stack_size),
        64,
        registry,
    );
}

fn transform_callx(
    dom: &mut EbpfDomain,
    callx: &Callx,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) -> Result<(), VerificationError> {
    if dom.is_bottom() {
        return Ok(());
    }

    // Look up the helper function id. Use uvalue (type-independent) so dispatch
    // agrees with FuncConstraint's validation of the same register.
    let reg = reg_pack(&callx.func, registry);
    let src_interval = dom.state.values.eval_interval_var(reg.uvalue, registry);
    if let Some(sn) = src_interval.singleton()
        && let Some(imm) = sn.to_i32()
    {
        let call = make_call(imm, ctx.platform);
        if !call.is_supported {
            return Ok(());
        }
        transform_call(dom, &call, ctx, registry)?;
    }
    Ok(())
}

fn transform_load_map_fd(
    dom: &mut EbpfDomain,
    ins: &LoadMapFd,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) -> Result<(), VerificationError> {
    if dom.is_bottom() {
        return Ok(());
    }
    do_load_mapfd(dom, &ins.dst, ins.mapfd, false, ctx, registry)
}

fn transform_load_map_address(
    dom: &mut EbpfDomain,
    ins: &LoadMapAddress,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) -> Result<(), VerificationError> {
    if dom.is_bottom() {
        return Ok(());
    }
    do_load_map_address(dom, &ins.dst, ins.mapfd, ins.offset, ctx, registry)
}

fn transform_increment_loop_counter(
    dom: &mut EbpfDomain,
    ins: &IncrementLoopCounter,
    _ctx: &DomainContext,
    registry: &mut VariableRegistry,
) {
    if dom.is_bottom() {
        return;
    }
    let counter = registry.loop_counter(&ins.name.to_string());
    dom.state
        .values
        .inner_mut()
        .add_num(counter, &Number::from(1i64), registry);
}

// ============================================================================
// Bin (the big one)
// ============================================================================

fn transform_bin(
    dom: &mut EbpfDomain,
    bin: &Bin,
    _ctx: &DomainContext,
    registry: &mut VariableRegistry,
) -> Result<(), VerificationError> {
    if dom.is_bottom() {
        return Ok(());
    }

    let dst = reg_pack(&bin.dst, registry);
    let finite_width = if bin.is64 { 64 } else { 32 };

    // If dst is not initialized and op is not MOV/MOVSX, havoc and return.
    if !dom.state.types.is_initialized_reg(&bin.dst, registry)
        && !matches!(
            bin.op,
            BinOp::MOV | BinOp::MOVSX8 | BinOp::MOVSX16 | BinOp::MOVSX32
        )
    {
        dom.state.havoc_register(&bin.dst, registry);
        return Ok(());
    }

    match &bin.v {
        Value::Imm(pimm) => {
            // dst op= K
            let imm: i64;
            if bin.is64 {
                imm = pimm.v as i64;
            } else {
                imm = pimm.v as i32 as i64;
                if dom.state.types.is_in_group(&bin.dst, TS_NUM, registry) {
                    dom.state.values.inner_mut().bitwise_and_num(
                        dst.svalue,
                        dst.uvalue,
                        &Number::from(u32::MAX as i64),
                        registry,
                    );
                } else {
                    dom.state.havoc_register(&bin.dst, registry);
                }
            }
            match bin.op {
                BinOp::MOV => {
                    dom.state.values.assign_i64(dst.svalue, imm, registry);
                    dom.state.values.assign_i64(dst.uvalue, imm, registry);
                    dom.state.values.inner_mut().overflow_bounds(
                        dst.uvalue,
                        if bin.is64 { 64 } else { 32 },
                        false,
                        registry,
                    );
                    dom.state.assign_type_encoding(&bin.dst, T_NUM, registry);
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::MOVSX8 | BinOp::MOVSX16 | BinOp::MOVSX32 => {
                    // Mirrors upstream CRAB_ERROR("Unsupported operation") in
                    // ebpf_transformer.cpp for MOVSX32 with an immediate operand;
                    // neither the C++ nor the Rust unmarshaller rejects this
                    // encoding, so the transformer signals the verification
                    // failure directly.
                    return Err(VerificationError::new(
                        "Unsupported operation: MOVSX with immediate".to_string(),
                    ));
                }
                BinOp::ADD => {
                    if imm == 0 {
                        return Ok(());
                    }
                    add_to_reg(dom, &bin.dst, imm, finite_width, registry);
                }
                BinOp::SUB => {
                    if imm == 0 {
                        return Ok(());
                    }
                    // Negate in 64 bits: imm is a sign-extended 32-bit value, so -i32::MIN
                    // is representable here even though it does not fit in an i32.
                    add_to_reg(dom, &bin.dst, -imm, finite_width, registry);
                }
                BinOp::MUL => {
                    dom.state.values.inner_mut().mul_num(
                        dst.svalue,
                        dst.uvalue,
                        &Number::from(imm),
                        finite_width,
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::UDIV => {
                    dom.state.values.inner_mut().udiv_num(
                        dst.svalue,
                        dst.uvalue,
                        &Number::from(imm),
                        finite_width,
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::UMOD => {
                    dom.state.values.inner_mut().urem_num(
                        dst.svalue,
                        dst.uvalue,
                        &Number::from(imm),
                        finite_width,
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::SDIV => {
                    dom.state.values.inner_mut().sdiv_num(
                        dst.svalue,
                        dst.uvalue,
                        &Number::from(imm),
                        finite_width,
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::SMOD => {
                    dom.state.values.inner_mut().srem_num(
                        dst.svalue,
                        dst.uvalue,
                        &Number::from(imm),
                        finite_width,
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::OR => {
                    dom.state.values.inner_mut().bitwise_or_num(
                        dst.svalue,
                        dst.uvalue,
                        &Number::from(imm),
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::AND => {
                    dom.state.values.inner_mut().bitwise_and_num(
                        dst.svalue,
                        dst.uvalue,
                        &Number::from(imm),
                        registry,
                    );
                    if (imm as i32) > 0 {
                        dom.state
                            .values
                            .add_constraint(&leq(dst.svalue.into(), imm.into()), registry);
                        dom.state
                            .values
                            .add_constraint(&leq(dst.uvalue.into(), imm.into()), registry);
                        dom.state
                            .values
                            .add_constraint(&leq(0i64.into(), dst.svalue.into()), registry);
                        dom.state
                            .values
                            .add_constraint(&leq(0i64.into(), dst.uvalue.into()), registry);
                    }
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::LSH => {
                    shl_to_reg(dom, &bin.dst, imm as i32, finite_width, registry);
                }
                BinOp::RSH => {
                    lshr_to_reg(dom, &bin.dst, imm as i32, finite_width, registry);
                }
                BinOp::ARSH => {
                    ashr_to_reg(
                        dom,
                        &bin.dst,
                        &(imm as i32 as i64).into(),
                        finite_width,
                        registry,
                    );
                }
                BinOp::XOR => {
                    dom.state.values.inner_mut().bitwise_xor_num(
                        dst.svalue,
                        dst.uvalue,
                        &Number::from(imm),
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
            }
        }
        Value::Reg(src_reg_val) => {
            // dst op= src
            let src_reg = *src_reg_val;
            let src = reg_pack(&src_reg, registry);
            if !dom.state.types.is_initialized_reg(&src_reg, registry) {
                dom.state.havoc_register(&bin.dst, registry);
                return Ok(());
            }
            match bin.op {
                BinOp::ADD => {
                    if dom.state.types.same_type(&bin.dst, &src_reg, registry) {
                        // both must have been checked to be numbers
                        dom.state.values.inner_mut().add_overflow_var(
                            dst.svalue,
                            dst.uvalue,
                            src.svalue,
                            finite_width,
                            registry,
                        );
                    } else {
                        // Here we're not sure that lhs and rhs are the same type.
                        let dst_reg_copy = bin.dst;
                        let stack = &mut dom.stack;
                        dom.state = dom.state.join_over_types(
                            &dst_reg_copy,
                            registry,
                            |state, dst_type, registry| {
                                *state = state.join_over_types(
                                    &src_reg,
                                    registry,
                                    |state, src_type, registry| {
                                        if dst_type == T_NUM && src_type != T_NUM {
                                            // num += ptr — dst takes pointer's type
                                            state.assign_type_encoding(
                                                &dst_reg_copy,
                                                src_type,
                                                registry,
                                            );
                                            let dst_p = reg_pack(&dst_reg_copy, registry);
                                            let src_p = reg_pack(&src_reg, registry);
                                            if let Some(dst_offset) = get_type_offset_variable(
                                                &dst_reg_copy,
                                                src_type,
                                                registry,
                                            ) {
                                                let src_offset = get_type_offset_variable(
                                                    &src_reg, src_type, registry,
                                                )
                                                .unwrap();
                                                state.values.apply_binop_var_var(
                                                    FiniteBinOp::Arith(ArithBinOp::ADD),
                                                    dst_offset,
                                                    dst_p.svalue,
                                                    src_offset,
                                                    0,
                                                    registry,
                                                );
                                            }
                                            state.values.inner_mut().apply_unsigned_var_var(
                                                FiniteBinOp::Arith(ArithBinOp::ADD),
                                                dst_p.svalue,
                                                dst_p.uvalue,
                                                dst_p.uvalue,
                                                src_p.uvalue,
                                                finite_width,
                                                registry,
                                            );
                                            // A pointer has no svalue.
                                            state.values.havoc(dst_p.svalue);
                                            if src_type == T_SHARED {
                                                state.values.assign_var(
                                                    dst_p.shared_region_size,
                                                    src_p.shared_region_size,
                                                    registry,
                                                );
                                                state.values.assign_var(
                                                    dst_p.shared_access,
                                                    src_p.shared_access,
                                                    registry,
                                                );
                                            }
                                        } else if dst_type != T_NUM && src_type == T_NUM {
                                            // ptr += num
                                            state.assign_type_encoding(
                                                &dst_reg_copy,
                                                dst_type,
                                                registry,
                                            );
                                            let dst_p = reg_pack(&dst_reg_copy, registry);
                                            let src_p = reg_pack(&src_reg, registry);
                                            if let Some(dst_offset) = get_type_offset_variable(
                                                &dst_reg_copy,
                                                dst_type,
                                                registry,
                                            ) {
                                                state.values.apply_binop_var_var(
                                                    FiniteBinOp::Arith(ArithBinOp::ADD),
                                                    dst_offset,
                                                    dst_offset,
                                                    src_p.svalue,
                                                    0,
                                                    registry,
                                                );
                                                if dst_type == T_STACK {
                                                    let neg_cst =
                                                        lt(src_p.svalue.into(), 0i64.into());
                                                    if state.values.intersect(&neg_cst, registry) {
                                                        state
                                                            .values
                                                            .havoc(dst_p.stack_numeric_size);
                                                        recompute_stack_numeric_size_reg(
                                                            state,
                                                            stack,
                                                            &dst_reg_copy,
                                                            registry,
                                                        );
                                                    } else {
                                                        advance_stack_numeric_size(
                                                            state,
                                                            stack,
                                                            &dst_reg_copy,
                                                            src_p.svalue.into(),
                                                            registry,
                                                        );
                                                    }
                                                }
                                            }
                                            state.values.inner_mut().apply_unsigned_var_var(
                                                FiniteBinOp::Arith(ArithBinOp::ADD),
                                                dst_p.svalue,
                                                dst_p.uvalue,
                                                dst_p.uvalue,
                                                src_p.uvalue,
                                                finite_width,
                                                registry,
                                            );
                                            // A pointer has no svalue.
                                            state.values.havoc(dst_p.svalue);
                                        } else if dst_type == T_NUM && src_type == T_NUM {
                                            let dst_p = reg_pack(&dst_reg_copy, registry);
                                            let src_p = reg_pack(&src_reg, registry);
                                            state.values.inner_mut().apply_signed_var_var(
                                                FiniteBinOp::Arith(ArithBinOp::ADD),
                                                dst_p.svalue,
                                                dst_p.uvalue,
                                                dst_p.svalue,
                                                src_p.svalue,
                                                finite_width,
                                                registry,
                                            );
                                        } else {
                                            state.values.set_to_bottom();
                                        }
                                    },
                                );
                            },
                        );
                    }
                }
                BinOp::SUB => {
                    if dom.state.types.same_type(&bin.dst, &src_reg, registry) {
                        // src and dest have the same type.
                        let dst_reg_copy = bin.dst;
                        dom.state = dom.state.join_over_types(
                            &dst_reg_copy,
                            registry,
                            |state, te, registry| {
                                match te {
                                    TypeEncoding::TNum => {
                                        let dst_p = reg_pack(&dst_reg_copy, registry);
                                        let src_p = reg_pack(&src_reg, registry);
                                        state.values.inner_mut().apply_signed_var_var(
                                            crate::crab::finite_domain::FiniteBinOp::Arith(
                                                crate::crab::zone_domain::ArithBinOp::SUB,
                                            ),
                                            dst_p.svalue,
                                            dst_p.uvalue,
                                            dst_p.svalue,
                                            src_p.svalue,
                                            finite_width,
                                            registry,
                                        );
                                        state.assign_type_encoding(&dst_reg_copy, T_NUM, registry);
                                        state.havoc_offsets(&dst_reg_copy, registry);
                                    }
                                    _ => {
                                        // ptr -= ptr
                                        if let Some(dst_offset) =
                                            get_type_offset_variable(&dst_reg_copy, te, registry)
                                        {
                                            let src_offset =
                                                get_type_offset_variable(&src_reg, te, registry)
                                                    .unwrap();
                                            let dst_p = reg_pack(&dst_reg_copy, registry);
                                            state.values.inner_mut().apply_signed_var_var(
                                                crate::crab::finite_domain::FiniteBinOp::Arith(
                                                    crate::crab::zone_domain::ArithBinOp::SUB,
                                                ),
                                                dst_p.svalue,
                                                dst_p.uvalue,
                                                dst_offset,
                                                src_offset,
                                                finite_width,
                                                registry,
                                            );
                                            state.values.havoc(dst_offset);
                                        }
                                        state.havoc_offsets(&dst_reg_copy, registry);
                                        state.assign_type_encoding(&dst_reg_copy, T_NUM, registry);
                                    }
                                }
                            },
                        );
                    } else {
                        // We're not sure that lhs and rhs are the same type.
                        if dom.state.types.is_in_group(&src_reg, TS_NUM, registry) {
                            if dom.state.types.is_in_group(&bin.dst, TS_NUM, registry) {
                                dom.state.values.inner_mut().sub_overflow_var(
                                    dst.svalue,
                                    dst.uvalue,
                                    src.svalue,
                                    finite_width,
                                    registry,
                                );
                            } else if dom.state.types.may_have_type_reg(&bin.dst, T_NUM, registry) {
                                // {number, pointer} union: advance the number-only svalue and the
                                // shared uvalue each on its own, and invalidate the pointer offsets,
                                // which are not advanced, rather than leaving a stale offset (see
                                // add_to_reg()).
                                let values = dom.state.values.inner_mut();
                                for (value, operand) in
                                    [(dst.svalue, src.svalue), (dst.uvalue, src.uvalue)]
                                {
                                    values.apply_binop_var_var(
                                        FiniteBinOp::Arith(ArithBinOp::SUB),
                                        value,
                                        value,
                                        operand,
                                        finite_width,
                                        registry,
                                    );
                                }
                                values.overflow_bounds_pair(
                                    dst.svalue,
                                    dst.uvalue,
                                    finite_width,
                                    registry,
                                );
                                dom.state.havoc_offsets(&bin.dst, registry);
                            } else {
                                if let Some(dst_offset) =
                                    dom.state.get_type_offset_variable(&bin.dst, registry)
                                {
                                    dom.state
                                        .values
                                        .inner_mut()
                                        .sub_var(dst_offset, src.svalue, registry);
                                } else {
                                    // Non-singleton typeset: no single offset variable to update.
                                    // Invalidate all offsets rather than leaving them stale (see add()).
                                    dom.state.havoc_offsets(&bin.dst, registry);
                                }
                                dom.state.values.inner_mut().apply_unsigned_var_var(
                                    FiniteBinOp::Arith(ArithBinOp::SUB),
                                    dst.svalue,
                                    dst.uvalue,
                                    dst.uvalue,
                                    src.uvalue,
                                    finite_width,
                                    registry,
                                );
                                dom.state.values.havoc(dst.svalue); // A pointer has no svalue.
                            }
                            if dom
                                .state
                                .types
                                .may_have_type_reg(&bin.dst, T_STACK, registry)
                            {
                                let pos_cst = gt(src.svalue.into(), 0i64.into());
                                if dom.state.values.intersect(&pos_cst, registry) {
                                    dom.state.values.havoc(dst.stack_numeric_size);
                                    recompute_stack_numeric_size_reg(
                                        &mut dom.state,
                                        &dom.stack,
                                        &bin.dst,
                                        registry,
                                    );
                                } else {
                                    advance_stack_numeric_size(
                                        &mut dom.state,
                                        &dom.stack,
                                        &bin.dst,
                                        LinearExpression::from(0i64)
                                            - LinearExpression::from(src.svalue),
                                        registry,
                                    );
                                }
                            }
                        } else {
                            dom.state.havoc_register(&bin.dst, registry);
                        }
                    }
                }
                BinOp::MUL => {
                    dom.state.values.inner_mut().mul_var(
                        dst.svalue,
                        dst.uvalue,
                        src.svalue,
                        finite_width,
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::UDIV => {
                    dom.state.values.inner_mut().udiv_var(
                        dst.svalue,
                        dst.uvalue,
                        src.uvalue,
                        finite_width,
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::UMOD => {
                    dom.state.values.inner_mut().urem_var(
                        dst.svalue,
                        dst.uvalue,
                        src.uvalue,
                        finite_width,
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::SDIV => {
                    dom.state.values.inner_mut().sdiv_var(
                        dst.svalue,
                        dst.uvalue,
                        src.svalue,
                        finite_width,
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::SMOD => {
                    dom.state.values.inner_mut().srem_var(
                        dst.svalue,
                        dst.uvalue,
                        src.svalue,
                        finite_width,
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::OR => {
                    dom.state.values.inner_mut().bitwise_or_var(
                        dst.svalue,
                        dst.uvalue,
                        src.uvalue,
                        finite_width,
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::AND => {
                    dom.state.values.inner_mut().bitwise_and_var(
                        dst.svalue,
                        dst.uvalue,
                        src.uvalue,
                        finite_width,
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::LSH => {
                    if dom.state.types.is_in_group(&src_reg, TS_NUM, registry) {
                        let src_interval = dom
                            .state
                            .values
                            .eval_interval_var(src.uvalue, registry)
                            .truncate_to_unsigned(64);
                        if let Some(sn) = src_interval.singleton() {
                            let imm = sn.narrow_to_u64() & if bin.is64 { 63 } else { 31 };
                            if imm <= i32::MAX as u64 {
                                if !bin.is64 {
                                    dom.state.values.inner_mut().bitwise_and_num(
                                        dst.svalue,
                                        dst.uvalue,
                                        &Number::from(u32::MAX as i64),
                                        registry,
                                    );
                                }
                                shl_to_reg(dom, &bin.dst, imm as i32, finite_width, registry);
                            } else {
                                dom.state
                                    .values
                                    .inner_mut()
                                    .shl_overflow_var(dst.svalue, dst.uvalue, src.uvalue, registry);
                                dom.state.havoc_offsets(&bin.dst, registry);
                            }
                        } else {
                            dom.state
                                .values
                                .inner_mut()
                                .shl_overflow_var(dst.svalue, dst.uvalue, src.uvalue, registry);
                            dom.state.havoc_offsets(&bin.dst, registry);
                        }
                    } else {
                        dom.state
                            .values
                            .inner_mut()
                            .shl_overflow_var(dst.svalue, dst.uvalue, src.uvalue, registry);
                        dom.state.havoc_offsets(&bin.dst, registry);
                    }
                }
                BinOp::RSH => {
                    if dom.state.types.is_in_group(&src_reg, TS_NUM, registry) {
                        let src_interval = dom
                            .state
                            .values
                            .eval_interval_var(src.uvalue, registry)
                            .truncate_to_unsigned(64);
                        if let Some(sn) = src_interval.singleton() {
                            let imm = sn.narrow_to_u64() & if bin.is64 { 63 } else { 31 };
                            if imm <= i32::MAX as u64 {
                                if !bin.is64 {
                                    dom.state.values.inner_mut().bitwise_and_num(
                                        dst.svalue,
                                        dst.uvalue,
                                        &Number::from(u32::MAX as i64),
                                        registry,
                                    );
                                }
                                lshr_to_reg(dom, &bin.dst, imm as i32, finite_width, registry);
                            } else {
                                dom.state.havoc_register_except_type(&bin.dst, registry);
                            }
                        } else {
                            dom.state.havoc_register_except_type(&bin.dst, registry);
                        }
                    } else {
                        dom.state.havoc_register_except_type(&bin.dst, registry);
                    }
                }
                BinOp::ARSH => {
                    if dom.state.types.is_in_group(&src_reg, TS_NUM, registry) {
                        ashr_to_reg(dom, &bin.dst, &src.svalue.into(), finite_width, registry);
                    } else {
                        dom.state.havoc_register_except_type(&bin.dst, registry);
                    }
                }
                BinOp::XOR => {
                    dom.state.values.inner_mut().bitwise_xor_var(
                        dst.svalue,
                        dst.uvalue,
                        src.uvalue,
                        finite_width,
                        registry,
                    );
                    dom.state.havoc_offsets(&bin.dst, registry);
                }
                BinOp::MOVSX8 | BinOp::MOVSX16 | BinOp::MOVSX32 => {
                    let source_width = movsx_bits(bin.op);
                    // Keep relational information if operation is a no-op.
                    // Only when the result is 64 bits wide: a 32-bit MOVSX must
                    // still zero-extend its 32-bit result into the upper half,
                    // and returning here would skip the truncation applied at
                    // the end of this function.
                    // Only for a proven number: svalue is the kind variable of T_NUM, so for a
                    // register that may also be a pointer it bounds the numeric alternative alone
                    // and says nothing about the pointer, which sign extension does not preserve.
                    // The MOVSX that models a sign-extending load (see transform_mem) arrives here
                    // with no number TypeConstraint on it.
                    if bin.is64
                        && dst.svalue == src.svalue
                        && dom.state.types.is_in_group(&src_reg, TS_NUM, registry)
                    {
                        let dst_interval = dom.state.values.eval_interval_var(dst.svalue, registry);
                        let signed_range = Interval::signed_int(source_width);
                        if dst_interval.is_included_in(&signed_range) {
                            return Ok(());
                        }
                    }
                    if dom.state.types.is_in_group(&src_reg, TS_NUM, registry) {
                        dom.state.havoc_offsets(&bin.dst, registry);
                        dom.state.assign_type_encoding(&bin.dst, T_NUM, registry);
                        dom.state.values.inner_mut().sign_extend(
                            dst.svalue,
                            dst.uvalue,
                            &src.svalue.into(),
                            finite_width,
                            source_width,
                            registry,
                        );
                    } else {
                        dom.state.havoc_register(&bin.dst, registry);
                    }
                }
                BinOp::MOV => {
                    // Keep relational information if operation is a no-op.
                    if bin.is64 || dom.state.types.is_in_group(&src_reg, TS_NUM, registry) {
                        if bin.dst != src_reg {
                            dom.state.assign_reg(&bin.dst, &src_reg, registry);
                        }
                    } else {
                        // If src is not a number, we don't know how to truncate a pointer.
                        dom.state.havoc_register(&bin.dst, registry);
                    }
                }
            }
        }
    }

    if !bin.is64 {
        if dom.state.types.is_in_group(&bin.dst, TS_NUM, registry) {
            // A genuine scalar: the 32-bit result is zero-extended, so masking off the upper
            // half models it precisely.
            let dst = reg_pack(&bin.dst, registry);
            dom.state.values.inner_mut().bitwise_and_num(
                dst.svalue,
                dst.uvalue,
                &Number::from(u32::MAX as i64),
                registry,
            );
        } else {
            // The input may be a pointer, so a 32-bit op yields the low 32 bits of a (possibly
            // kernel) address. That value is neither a usable pointer (the upper half is gone)
            // nor a safe-to-leak scalar (it carries pointer bits), and this type model has no
            // "tainted scalar". Retyping it as T_NUM would launder the address into a number
            // that could be stored or returned, leaking kernel addresses; keeping it a pointer
            // would let a later dereference pass. So forget it entirely (unknown type): a later
            // dereference then fails as a non-pointer and a later leak fails as a non-number,
            // matching the kernel, which forbids the operation outright. Mirrors the immediate
            // ADD/SUB and MOV paths.
            dom.state.havoc_register(&bin.dst, registry);
        }
    }
    Ok(())
}
