// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Constraints checker for eBPF domain.
//!
//! Ported from `src/crab/ebpf_checker.cpp`.

use crate::arith::linear_constraint::{LinearConstraint, expr_eq, expr_neq, geq, gt, leq, lt};
use crate::arith::linear_expression::LinearExpression;
use crate::arith::number::Number;
use crate::arith::variable::Variable;
use crate::cfg::label::Label;
use crate::crab::ebpf_domain::{DomainContext, EbpfDomain, VerificationError};
use crate::crab::interval::Interval;
use crate::crab::type_domain::reg_type;
use crate::crab::type_encoding::{
    DataKind, T_NUM, T_STACK, TS_MAP, TS_NUM, TS_POINTER, TS_SINGLETON_PTR, TypeEncoding, TypeSet,
};
use crate::crab::type_to_number::{RegPack, reg_pack};
use crate::crab::var_registry::VariableRegistry;
use crate::ir::assertions::get_assertions;
use crate::ir::program::tail_call_stack_violation;
use crate::ir::syntax::{
    AccessType, Addable, Assertion, BoundedLoopCount, Comparable, FuncConstraint, Imm, Instruction,
    NonNull, Reg, TypeConstraint, ValidAccess, ValidArgNonNull, ValidArgZero, ValidCallbackTarget,
    ValidDivisor, ValidMapKeyValue, ValidMapType, ValidReturnValue, ValidSize, ValidStore, Value,
    ZeroCtxOffset,
};
use crate::ir::unmarshal::make_call;
use crate::spec::type_descriptors::{
    EbpfMapAccess, EbpfStructDescriptor, EbpfStructFieldDescriptor, EbpfStructFieldPermission,
};
use crate::spec::vm_isa::{R0_RETURN_VALUE, R10_STACK_POINTER};

fn is_power_of_two(size: i32) -> bool {
    size > 0 && (size & (size - 1)) == 0
}

fn field_is_present(field: &EbpfStructFieldDescriptor) -> bool {
    field.offset >= 0 && field.span > 0
}

/// One past the last byte of a field, over all of its elements.
fn field_end(field: &EbpfStructFieldDescriptor) -> i32 {
    field.offset + field.span * field.count
}

fn field_allows_access(
    field: &EbpfStructFieldDescriptor,
    offset: i32,
    size: i32,
    access_type: AccessType,
    sign_extending: bool,
) -> bool {
    if !field_is_present(field) || (sign_extending && field.no_sign_extension) {
        return false;
    }
    let mut field_offset = field.offset;
    if field.count != 1 {
        // An array: the access is judged against the element that holds its first byte.
        if field.count < 1 || offset < field.offset || offset >= field_end(field) {
            return false;
        }
        field_offset += (offset - field.offset) / field.span * field.span;
    }
    if access_type == AccessType::Write && field.permission == EbpfStructFieldPermission::ReadOnly {
        return false;
    }
    let narrow = if access_type == AccessType::Write {
        field.allow_narrow_store
    } else {
        field.allow_narrow_access
    };
    if narrow {
        if size <= field.max_access_width
            && is_power_of_two(size)
            && offset >= field_offset
            && offset + size <= field_offset + field.span
        {
            return true;
        }
    } else if offset == field_offset && size == field.max_access_width {
        return true;
    }
    access_type == AccessType::Read
        && is_power_of_two(size)
        && field.extra_read_widths_at_start & size != 0
        && offset == field_offset
}

/// Whether a field of `descriptor` admits the access. `sign_extending` says that it is a load whose
/// result is sign-extended from `size` bytes.
fn is_valid_struct_access(
    descriptor: &EbpfStructDescriptor,
    offset: i32,
    size: i32,
    access_type: AccessType,
    sign_extending: bool,
) -> bool {
    if descriptor.fields.is_empty()
        || size <= 0
        || offset < 0
        || offset >= descriptor.size
        || offset + size > descriptor.size
        || offset % size != 0
    {
        return false;
    }
    descriptor
        .fields
        .iter()
        .any(|field| field_allows_access(field, offset, size, access_type, sign_extending))
}

fn write_may_touch_readonly_field(
    values: &crate::crab::add_bottom::NumAbsDomain,
    registry: &VariableRegistry,
    lb: &LinearExpression,
    ub: &LinearExpression,
    fields: &[EbpfStructFieldDescriptor],
) -> bool {
    fields.iter().any(|field| {
        field_is_present(field)
            && field.permission == EbpfStructFieldPermission::ReadOnly
            && values.intersect(
                &gt(ub.clone(), LinearExpression::from(field.offset as i64)),
                registry,
            )
            && values.intersect(
                &lt(lb.clone(), LinearExpression::from(field_end(field) as i64)),
                registry,
            )
    })
}

/// The types that `reg` may have in any of `states`.
fn types_over(states: &[&EbpfDomain], reg: &Reg, registry: &mut VariableRegistry) -> TypeSet {
    states.iter().fold(TypeSet::empty(), |types, state| {
        state
            .state
            .enumerate_types(reg, registry)
            .into_iter()
            .fold(types, |types, te| types.union(TypeSet::singleton(te)))
    })
}

/// The base register of an instruction that accesses memory through one, if it is such an
/// instruction.
fn memory_base(ins: &Instruction) -> Option<Reg> {
    match ins {
        Instruction::Mem(mem) => Some(mem.access.basereg),
        Instruction::Atomic(atomic) => Some(atomic.access.basereg),
        _ => None,
    }
}

/// Check what an instruction needs over all the states in which it may run, which no assertion on
/// one state can show. `states` are the pre-states of all the copies of the instruction.
pub fn ebpf_domain_check_instruction(
    states: &[&EbpfDomain],
    ins: &Instruction,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) -> Option<VerificationError> {
    // A runtime that lowers context and socket fields per instruction (see
    // EbpfPlatform::runs_ctx_access_as_written) lowers each load or store once, whatever state it
    // runs in. So a base that is such a structure in one state must be the same kind of pointer in
    // all of them. ValidAccess accepts each possible type of a base on its own, and sees one state
    // of one copy.
    if !ctx.program_info.rewrites_ctx_access() {
        return None;
    }
    let base = memory_base(ins)?;
    let lowered = TypeSet::of(&[TypeEncoding::TCtx, TypeEncoding::TSocket]);
    let base_types = types_over(states, &base, registry);
    if base_types.intersect(lowered).is_empty() || base_types.is_singleton() {
        return None;
    }
    Some(VerificationError::new(format!(
        "Same instruction cannot be used with base pointers of types {base_types}"
    )))
}

pub fn ebpf_domain_check(
    dom: &EbpfDomain,
    assertion: &Assertion,
    where_label: &Label,
    ctx: &DomainContext,
    registry: &mut VariableRegistry,
) -> Option<VerificationError> {
    if dom.is_bottom() {
        return None;
    }
    let mut checker = EbpfChecker {
        dom,
        assertion,
        ctx,
        registry,
    };
    match checker.visit() {
        Ok(_) => None,
        Err(mut e) => {
            e.label = Some(where_label.clone());
            Some(e)
        }
    }
}

struct EbpfChecker<'a> {
    dom: &'a EbpfDomain,
    assertion: &'a Assertion,
    ctx: &'a DomainContext<'a>,
    registry: &'a mut VariableRegistry,
}

impl<'a> EbpfChecker<'a> {
    fn visit(&mut self) -> Result<(), VerificationError> {
        match self.assertion {
            Assertion::Addable(a) => self.check_addable(a),
            Assertion::BoundedLoopCount(a) => self.check_bounded_loop_count(a),
            Assertion::Comparable(a) => self.check_comparable(a),
            Assertion::FuncConstraint(a) => self.check_func_constraint(a),
            Assertion::NonNull(a) => self.check_non_null(a),
            Assertion::ValidDivisor(a) => self.check_valid_divisor(a),
            Assertion::TypeConstraint(a) => self.check_type_constraint(a),
            Assertion::ValidAccess(a) => self.check_valid_access(a),
            Assertion::ValidCallbackTarget(a) => self.check_valid_callback_target(a),
            Assertion::ValidMapKeyValue(a) => self.check_valid_map_key_value(a),
            Assertion::ValidSize(a) => self.check_valid_size(a),
            Assertion::ValidArgZero(a) => self.check_valid_arg_zero(a),
            Assertion::ValidArgNonNull(a) => self.check_valid_arg_non_null(a),
            Assertion::ValidReturnValue(a) => self.check_valid_return_value(a),
            Assertion::ValidMapType(a) => self.check_valid_map_type(a),
            Assertion::ValidStore(a) => self.check_valid_store(a),
            Assertion::ZeroCtxOffset(a) => self.check_zero_ctx_offset(a),
        }
    }

    fn throw_fail(&self, msg: &str) -> Result<(), VerificationError> {
        Err(VerificationError::new(format!(
            "{} ({})",
            msg, self.assertion
        )))
    }

    fn require_value(&mut self, cst: LinearConstraint, msg: &str) -> Result<(), VerificationError> {
        if !self.dom.state.values.entail(&cst, self.registry) {
            self.throw_fail(msg)
        } else {
            Ok(())
        }
    }

    fn require_type_is(
        &mut self,
        reg: &crate::ir::syntax::Reg,
        te: TypeEncoding,
        msg: &str,
    ) -> Result<(), VerificationError> {
        let v = reg_type(reg, self.registry);
        if !self.dom.state.types.entail_type(v, te) {
            self.throw_fail(msg)
        } else {
            Ok(())
        }
    }

    /// Whether the pointer in the register is proved not to be null.
    fn non_null(reg: &RegPack) -> LinearConstraint {
        gt(
            LinearExpression::from(reg.uvalue),
            LinearExpression::from(0),
        )
    }

    /// Map memory may be read or written only as the map lets the program (see `EbpfMapAccess`).
    fn require_shared_access(
        &mut self,
        reg: &RegPack,
        access_type: AccessType,
    ) -> Result<(), VerificationError> {
        let access = LinearExpression::from(reg.shared_access);
        let zero = LinearExpression::from(0);
        match access_type {
            AccessType::Compare => Ok(()),
            AccessType::Read => {
                self.require_value(leq(access, zero), "Shared memory is write-only")
            }
            AccessType::Write => {
                self.require_value(geq(access, zero), "Shared memory is read-only")
            }
        }
    }

    /// A null pointer access is only valid with zero width.
    fn require_zero_width(&mut self, width: &Value) -> Result<(), VerificationError> {
        const MESSAGE: &str = "Non-zero access size with null pointer";
        match width {
            Value::Imm(imm) if imm.v != 0 => self.throw_fail(MESSAGE),
            Value::Imm(_) => Ok(()),
            Value::Reg(reg) => {
                let width_svalue = reg_pack(reg, self.registry).svalue;
                self.require_value(
                    expr_eq(
                        LinearExpression::from(width_svalue),
                        LinearExpression::from(0),
                    ),
                    MESSAGE,
                )
            }
        }
    }

    /// A nullable pointer (e.g. an unchecked map lookup result) keeps its pointer type,
    /// so null is ruled out by value. Where null is admitted, a pointer that may be null
    /// is held to the same rule as a literal null: the access width must be zero.
    fn require_non_null_or_zero_width(&mut self, s: &ValidAccess) -> Result<(), VerificationError> {
        let non_null = Self::non_null(&reg_pack(&s.reg, self.registry));
        if s.or_null && !self.dom.state.values.entail(&non_null, self.registry) {
            self.require_zero_width(&s.width)
        } else {
            self.require_value(non_null, "Possible null access")
        }
    }

    // Memory checks

    fn check_access_stack(
        &mut self,
        lb: LinearExpression,
        ub: LinearExpression,
    ) -> Result<(), VerificationError> {
        let r10 = reg_pack(&R10_STACK_POINTER, self.registry);
        // r10.stack_offset - subprogram_stack_size <= lb
        let lhs = LinearExpression::from(r10.stack_offset)
            - LinearExpression::from(self.ctx.runtime().subprogram_stack_size as i64);

        self.require_value(
            leq(lhs, lb),
            "Lower bound must be at least r10.stack_offset - subprogram_stack_size",
        )?;
        self.require_value(
            leq(
                ub,
                LinearExpression::from(self.ctx.runtime().total_stack_size() as i64),
            ),
            "Upper bound must be at most total_stack_size",
        )
    }

    fn check_access_context(
        &mut self,
        lb: LinearExpression,
        ub: LinearExpression,
    ) -> Result<(), VerificationError> {
        // Safe context descriptor access
        let desc_size = self
            .ctx
            .program_info
            .program_type
            .ctx_descriptor
            .expect("missing program context descriptor")
            .size;

        self.require_value(
            geq(lb.clone(), LinearExpression::from(0)),
            "Lower bound must be at least 0",
        )?;
        self.require_value(
            leq(ub, LinearExpression::from(desc_size as i64)),
            &format!("Upper bound must be at most {desc_size}"),
        )
    }

    /// The data/data_end/meta fields are read-only pointer slots: a *load* of those
    /// offsets synthesizes a typed packet pointer (see do_load_ctx). Writes are not
    /// tracked by the abstract transformer (do_mem_store models only stack stores),
    /// so an accepted write to e.g. ctx->data followed by a reload would hand out a
    /// fresh "valid" packet pointer for a field the program corrupted at runtime,
    /// a false PASS for an out-of-bounds dereference. Writes to other (scalar)
    /// context fields are sound, since their loads are havoced to numbers, and real
    /// programs do write them; so reject only writes that may overlap a pointer
    /// slot. A write of [lb, ub) overlaps slot [f, f + field_width) unless we can
    /// prove it lies entirely before (ub <= f) or entirely after (lb >= f + width).
    ///
    /// field_width is the size of a pointer slot, taken as end - data: this is the
    /// data/data_end adjacency that do_load_ctx also relies on. If a descriptor ever
    /// violated it (non-positive width), the overlap math would be meaningless, so
    /// fall back to rejecting the write outright rather than reasoning from a bogus
    /// slot width.
    fn check_ctx_write_not_pointer_field(
        &self,
        lb: &LinearExpression,
        ub: &LinearExpression,
    ) -> Result<(), VerificationError> {
        let desc = self
            .ctx
            .program_info
            .program_type
            .ctx_descriptor
            .expect("missing program context descriptor");
        if desc.end < 0 {
            return Ok(());
        }
        let field_width = desc.end - desc.data;
        if field_width <= 0 {
            return self.throw_fail("Cannot write to context with unexpected pointer-field layout");
        }
        let packet_pointer_fields = [desc.data, desc.end, desc.meta]
            .map(|offset| EbpfStructFieldDescriptor::exact(offset, field_width));
        if write_may_touch_readonly_field(
            &self.dom.state.values,
            self.registry,
            lb,
            ub,
            &packet_pointer_fields,
        ) {
            return self.throw_fail("Cannot write to context pointer field");
        }
        Ok(())
    }

    fn check_access_packet(
        &mut self,
        lb: LinearExpression,
        ub: LinearExpression,
        is_comparison_check: bool,
    ) -> Result<(), VerificationError> {
        let meta_offset = self.registry.meta_offset();
        self.require_value(
            geq(lb.clone(), LinearExpression::from(meta_offset)),
            "Lower bound must be at least meta_offset",
        )?;
        let packet_size = LinearExpression::from(self.registry.packet_size());
        if !is_comparison_check {
            return self.require_value(
                leq(ub, packet_size),
                "Upper bound must be at most packet_size",
            );
        }
        // Pointer-comparison checks (width == 0) may legitimately reach past the runtime
        // packet_size, as `data + 14 > data_end` does. Such an operand must stay within
        // max_packet_size of data so that its address cannot wrap around. An operand provably
        // inside the packet (data_end itself, or a pointer already checked against it) is a real
        // address in the packet buffer and cannot wrap, whatever the packet's length, which
        // max_packet_size does not bound (see do_load_ctx).
        if self
            .dom
            .state
            .values
            .entail(&leq(ub.clone(), packet_size), self.registry)
        {
            return Ok(());
        }
        let max_packet = self.ctx.runtime().max_packet_size;
        self.require_value(
            leq(ub, LinearExpression::from(max_packet as i64)),
            &format!("Upper bound must be at most {max_packet}"),
        )
    }

    /// Whether the program may write to the packet, which its type decides.
    fn require_packet_access(&self, access_type: AccessType) -> Result<(), VerificationError> {
        if access_type == AccessType::Write && !self.ctx.program_info.program_type.packet_writable {
            return self.throw_fail("Packet is read-only");
        }
        Ok(())
    }

    fn check_access_shared(
        &mut self,
        lb: LinearExpression,
        ub: LinearExpression,
        shared_region_size: Variable,
    ) -> Result<(), VerificationError> {
        self.require_value(
            geq(lb.clone(), LinearExpression::from(0)),
            "Lower bound must be at least 0",
        )?;
        self.require_value(
            leq(ub, LinearExpression::from(shared_region_size)),
            &format!(
                "Upper bound must be at most {}",
                self.registry.name(shared_region_size)
            ),
        )
    }

    // Handlers

    fn check_addable(&mut self, s: &Addable) -> Result<(), VerificationError> {
        let ptr_var = reg_type(&s.ptr, self.registry);
        let num_var = reg_type(&s.num, self.registry);
        if !self.dom.state.types.implies_superset(
            ptr_var,
            TS_POINTER,
            num_var,
            TypeSet::singleton(T_NUM),
        ) {
            self.throw_fail("Only numbers can be added to pointers")
        } else {
            Ok(())
        }
    }

    fn check_non_null(&mut self, s: &NonNull) -> Result<(), VerificationError> {
        // Numbers and pointers to the singleton regions need no null check. Stack and packet
        // pointers are never null; the context pointer may be null at entry, but it is never
        // dereferenced then (see the TCtx case of check_valid_access). Any other pointer is null
        // unless uvalue > 0 has been established, the same fact a dereference requires.
        if self
            .dom
            .state
            .types
            .is_in_group(&s.reg, TS_NUM.union(TS_SINGLETON_PTR), self.registry)
        {
            return Ok(());
        }
        let r = reg_pack(&s.reg, self.registry);
        self.require_value(
            Self::non_null(&r),
            "Pointer arithmetic on a possibly null pointer",
        )
    }

    fn check_bounded_loop_count(&mut self, s: &BoundedLoopCount) -> Result<(), VerificationError> {
        // s.name is a Label, we need string representation for variable lookup
        let counter_name = s.name.to_string();
        let counter = self.registry.loop_counter(&counter_name);

        self.require_value(
            leq(
                LinearExpression::from(counter),
                LinearExpression::from(s.limit as i64),
            ),
            "Loop counter is too large (max_loop_iterations)",
        )
    }

    fn check_comparable(&mut self, s: &Comparable) -> Result<(), VerificationError> {
        if self.dom.state.types.same_type(&s.r1, &s.r2, self.registry) {
            // Same type. If both are numbers, that's okay. Otherwise:
            let mut non_number_types = self.dom.state.types.clone();
            let r2_type_var = reg_type(&s.r2, self.registry);
            non_number_types.remove_type(r2_type_var, T_NUM);

            // We must check that they belong to a singleton region:
            if !non_number_types.is_in_group(&s.r1, TS_SINGLETON_PTR, self.registry)
                && !non_number_types.is_in_group(&s.r1, TS_MAP, self.registry)
            {
                return self.throw_fail("Cannot subtract pointers to non-singleton regions");
            }
            // And, to avoid wraparound errors, they must be within bounds.
            let va1 = ValidAccess {
                call_stack_depth: self.ctx.runtime().max_call_stack_frames,
                reg: s.r1,
                offset: 0,
                width: Value::Imm(Imm { v: 0 }),
                or_null: false,
                access_type: AccessType::Compare,
                sign_extending: false,
            };
            self.check_valid_access(&va1)?;
            let va2 = ValidAccess {
                call_stack_depth: self.ctx.runtime().max_call_stack_frames,
                reg: s.r2,
                offset: 0,
                width: Value::Imm(Imm { v: 0 }),
                or_null: false,
                access_type: AccessType::Compare,
                sign_extending: false,
            };
            self.check_valid_access(&va2)?;
            Ok(())
        } else if s.or_r2_is_number {
            // _Maybe_ different types, so r2 must be a number.
            self.require_type_is(
                &s.r2,
                T_NUM,
                "Cannot subtract pointers to different regions",
            )
        } else {
            // _Maybe_ different types. A pointer compared with a number is a null check, so the
            // number must be exactly zero: any other value would be compared with an address.
            const MESSAGE: &str = "Cannot compare values of different types";
            self.require_type_is(&s.r2, T_NUM, MESSAGE)?;
            let r2 = reg_pack(&s.r2, self.registry);
            self.require_value(
                expr_eq(LinearExpression::from(r2.svalue), LinearExpression::from(0)),
                MESSAGE,
            )
        }
    }

    fn check_func_constraint(&mut self, s: &FuncConstraint) -> Result<(), VerificationError> {
        if self.dom.is_bottom() {
            return Ok(());
        }
        let r = reg_pack(&s.reg, self.registry);
        let src_interval = self
            .dom
            .state
            .values
            .eval_interval_var(r.uvalue, self.registry);

        if let Some(sn) = src_interval.singleton()
            && let Some(imm) = sn.to_i32()
        {
            let program_type = &self.ctx.program_info.program_type;
            if !self.ctx.platform.is_helper_usable(imm, program_type) {
                return self.throw_fail(&format!("invalid helper function id {imm}"));
            }
            // Check sub assertions for call arguments
            let call = make_call(imm, self.ctx.platform);
            // The id was unknown to check_instruction_feature_support, so apply its gate here: an
            // unsupported call has an empty contract and would produce no preconditions below.
            if !call.is_supported {
                return self.throw_fail(&call.unsupported_reason);
            }
            // Likewise the limit on the stack that a tail call may leave to its callers, which the
            // CFG builder applies to a call whose helper is named in the instruction.
            if call.contract.is_tail_call
                && let Some(violation) =
                    tail_call_stack_violation(s.call_stack_depth, self.ctx.runtime())
            {
                return self.throw_fail(&violation);
            }
            let sub_assertions = get_assertions(
                &Instruction::Call(call),
                self.ctx.program_info,
                self.ctx.runtime(),
                &None,
            );
            for sub_assertion in &sub_assertions {
                let mut sub_checker = EbpfChecker {
                    dom: self.dom,
                    assertion: sub_assertion,
                    ctx: self.ctx,
                    registry: self.registry,
                };
                sub_checker.visit()?;
            }
            return Ok(());
        }
        self.throw_fail("callx helper function id is not a valid singleton")
    }

    fn check_valid_divisor(&mut self, s: &ValidDivisor) -> Result<(), VerificationError> {
        let divisor = match s.divisor {
            Value::Imm(imm) => {
                // As for a register below, a 32-bit division divides by the immediate's low half.
                let divisor = if s.is64 { imm.v } else { imm.v & 0xffff_ffff };
                if !self.ctx.runtime().allow_division_by_zero && divisor == 0 {
                    return self.throw_fail("Possible division by zero");
                }
                return Ok(());
            }
            // The divisor's type is checked by the TypeConstraint emitted alongside this assertion.
            Value::Reg(reg) => reg,
        };
        if !self.ctx.runtime().allow_division_by_zero {
            let r = reg_pack(&divisor, self.registry);
            if s.is64 {
                // Entailment, not an interval test: it first projects the same
                // interval, then falls back to asking whether the relational
                // domain can satisfy `v == 0` at all. That proves non-zeroness
                // in cases where the projection alone cannot.
                let v = if s.is_signed { r.svalue } else { r.uvalue };
                self.require_value(
                    expr_neq(LinearExpression::from(v), LinearExpression::from(0i64)),
                    "Possible division by zero",
                )?;
            } else if self.may_be_zero_at_32_bits(&r) {
                // A 32-bit division divides by the register's low half, the same
                // view the transformer divides by. Testing all 64 bits instead
                // would accept a divisor like 0x1_0000_0000, whose low half --
                // the actual divisor -- is zero.
                return self.throw_fail("Possible division by zero");
            }
        }
        Ok(())
    }

    /// Whether the low half of a register can be zero.
    ///
    /// Zero has the same representation in the signed and the unsigned view, so
    /// either view excluding it proves the low half nonzero. Consulting both
    /// matters: a range like `[1, 0xffffffff]` crosses the 32-bit sign
    /// boundary, so sign-extending it yields the whole signed range, while
    /// zero-extending keeps it exact.
    fn may_be_zero_at_32_bits(&self, reg: &RegPack) -> bool {
        let zero = Number::from(0);
        let values = self.dom.state.values.inner();
        values
            .eval_interval_with_width(reg.uvalue, 32, self.registry)
            .contains(&zero)
            && values
                .eval_interval_with_width(reg.svalue, 32, self.registry)
                .contains(&zero)
    }

    fn check_type_constraint(&mut self, s: &TypeConstraint) -> Result<(), VerificationError> {
        if !self
            .dom
            .state
            .types
            .is_in_group(&s.reg, s.types.to_typeset(), self.registry)
        {
            self.throw_fail("Invalid type")
        } else {
            Ok(())
        }
    }

    fn lb_ub_access_pair(
        &mut self,
        s: &ValidAccess,
        offset_var: Variable,
    ) -> (LinearExpression, LinearExpression) {
        let lb = LinearExpression::from(offset_var) + LinearExpression::from(s.offset as i64);
        let ub = match s.width {
            Value::Imm(imm) => lb.clone() + LinearExpression::from(imm.v as i64),
            Value::Reg(ref r) => {
                let rp = reg_pack(r, self.registry);
                lb.clone() + LinearExpression::from(rp.svalue)
            }
        };
        (lb, ub)
    }

    /// Require the access to be one that a field of `layout` admits, which takes a known offset and
    /// width. `subject` and `name` are what the messages call the structure.
    fn check_struct_access(
        &self,
        s: &ValidAccess,
        lb: &LinearExpression,
        layout: &EbpfStructDescriptor,
        subject: &str,
        name: &str,
    ) -> Result<(), VerificationError> {
        let Value::Imm(width) = s.width else {
            return self.throw_fail(&format!("{subject} access size must be constant"));
        };
        let offset = self.dom.state.values.eval_interval(lb, self.registry);
        let Some(exact_offset) = offset
            .singleton()
            .filter(|n| n.fits_cast_to(32))
            .and_then(|n| n.to_i64())
        else {
            return self.throw_fail(&format!("{subject} access offset must be precise"));
        };
        if !is_valid_struct_access(
            layout,
            exact_offset as i32,
            width.v as i32,
            s.access_type,
            s.sign_extending,
        ) {
            return self.throw_fail(&format!("Invalid {name} access"));
        }
        Ok(())
    }

    fn require_zero_ctx_offset(&mut self, r: &RegPack) -> Result<(), VerificationError> {
        self.require_value(
            expr_eq(
                LinearExpression::from(r.ctx_offset),
                LinearExpression::from(0),
            ),
            "Nonzero context offset",
        )
    }

    fn check_valid_access(&mut self, s: &ValidAccess) -> Result<(), VerificationError> {
        let is_comparison_check = s.width == Value::Imm(Imm { v: 0 });

        let r = reg_pack(&s.reg, self.registry);
        for type_enc in self.dom.state.enumerate_types(&s.reg, self.registry) {
            match type_enc {
                TypeEncoding::TPacket => {
                    let (lb, ub) = self.lb_ub_access_pair(s, r.packet_offset);
                    self.check_access_packet(lb, ub, is_comparison_check)?;
                    self.require_packet_access(s.access_type)?;
                }
                TypeEncoding::TStack => {
                    let (lb, ub) = self.lb_ub_access_pair(s, r.stack_offset);
                    self.check_access_stack(lb.clone(), ub.clone())?;
                    if s.access_type == AccessType::Read
                        && !self.dom.stack.all_num_lb_ub(
                            &self.dom.state.values.eval_interval(&lb, self.registry),
                            &self.dom.state.values.eval_interval(&ub, self.registry),
                        )
                    {
                        if s.offset < 0 {
                            return self.throw_fail("Stack content is not numeric");
                        } else {
                            let w = match s.width {
                                Value::Imm(imm) => LinearExpression::from(imm.v as i64),
                                Value::Reg(ref wr) => {
                                    let wrp = reg_pack(wr, self.registry);
                                    LinearExpression::from(wrp.svalue)
                                }
                            };
                            self.require_value(
                                leq(
                                    w,
                                    LinearExpression::from(r.stack_numeric_size)
                                        - LinearExpression::from(s.offset as i64),
                                ),
                                "Stack content is not numeric",
                            )?;
                        }
                    }
                }
                TypeEncoding::TCtx => {
                    let rewrites_access =
                        !is_comparison_check && self.ctx.program_info.rewrites_ctx_access();
                    if rewrites_access {
                        // Linux rewrites a context access according to its instruction
                        // offset alone. A shifted base would select a different runtime
                        // field than the total offset used by our abstract transformer.
                        self.require_zero_ctx_offset(&r)?;
                        // The rewrite also needs the base to be the context in every state in which
                        // the instruction runs. One state cannot show that: see
                        // ebpf_domain_check_instruction().
                    }
                    let (lb, ub) = self.lb_ub_access_pair(s, r.ctx_offset);
                    if s.access_type == AccessType::Write {
                        self.check_ctx_write_not_pointer_field(&lb, &ub)?;
                    }
                    self.check_access_context(lb.clone(), ub)?;
                    let program_type = &self.ctx.program_info.program_type;
                    // Being in bounds does not make a store safe when the context is live kernel
                    // state (the pt_regs of a probed function, the saved arguments of a traced one).
                    if s.access_type == AccessType::Write && !program_type.ctx_writable {
                        return self.throw_fail("Context is read-only");
                    }
                    // Where the runtime rewrites a context access by the field it names, being in
                    // bounds is not enough: what executes is an access to whatever backs that field,
                    // of the width the runtime chooses. So the access must be one that a field of
                    // the layout admits, which takes a known offset and width.
                    if let Some(layout) = program_type.ctx_layout {
                        if !is_comparison_check {
                            self.check_struct_access(s, &lb, layout, "Context", "context")?;
                        }
                    } else if rewrites_access {
                        // Such a runtime does not run the access as written, and without a layout
                        // nothing says what it runs instead: the bounds above describe memory that
                        // the context is not.
                        return self.throw_fail("Context layout is unavailable");
                    }
                    // TCtx: no null test. The entry state admits a null context (see
                    // EbpfDomain::setup_entry), but the access is still sound under the runtime
                    // contract: a program is started without a context only if it accesses none of
                    // it (Linux refuses the run unless ctx_size_in >= max_ctx_offset), so an access
                    // here never executes with a null base.
                }
                TypeEncoding::TShared => {
                    let (lb, ub) = self.lb_ub_access_pair(s, r.shared_offset);
                    self.check_access_shared(lb, ub, r.shared_region_size)?;
                    self.require_shared_access(&r, s.access_type)?;
                    if !is_comparison_check {
                        self.require_non_null_or_zero_width(s)?;
                    }
                }
                TypeEncoding::TNum => {
                    if !is_comparison_check {
                        if s.or_null {
                            self.require_value(
                                expr_eq(
                                    LinearExpression::from(r.svalue),
                                    LinearExpression::from(0),
                                ),
                                "Non-null number",
                            )?;
                            self.require_zero_width(&s.width)?;
                        } else {
                            return self.throw_fail("Only pointers can be dereferenced");
                        }
                    }
                }
                TypeEncoding::TMap | TypeEncoding::TMapPrograms => {
                    if !is_comparison_check {
                        return self.throw_fail("FDs cannot be dereferenced directly");
                    }
                }
                TypeEncoding::TSocket => {
                    let Some(socket_layout) = self.ctx.platform.sock_common_layout() else {
                        return self.throw_fail("Socket layout is unavailable");
                    };
                    let (lb, ub) = self.lb_ub_access_pair(s, r.socket_offset);
                    self.require_value(
                        geq(lb.clone(), LinearExpression::from(0)),
                        "Lower bound must be at least 0",
                    )?;
                    self.require_value(
                        leq(
                            ub.clone(),
                            LinearExpression::from(socket_layout.size as i64),
                        ),
                        &format!("Upper bound must be at most {}", socket_layout.size),
                    )?;
                    if !is_comparison_check {
                        if s.access_type == AccessType::Write {
                            return self.throw_fail("Socket memory is read-only");
                        }
                        self.check_struct_access(s, &lb, socket_layout, "Socket", "socket")?;
                        self.require_non_null_or_zero_width(s)?;
                    }
                }
                TypeEncoding::TBtfId => {
                    if !is_comparison_check {
                        return self.throw_fail("Unsupported pointer type for memory access");
                    }
                }
                TypeEncoding::TAllocMem => {
                    let (lb, ub) = self.lb_ub_access_pair(s, r.alloc_mem_offset);
                    self.check_access_shared(lb, ub, r.alloc_mem_size)?;
                    if !is_comparison_check {
                        self.require_non_null_or_zero_width(s)?;
                    }
                }
                TypeEncoding::TFunc => {
                    if !is_comparison_check {
                        return self.throw_fail("Function pointers cannot be dereferenced");
                    }
                }
                _ => {
                    return self.throw_fail("Invalid type");
                }
            }
        }
        Ok(())
    }

    /// Join of max_entries over the array maps the fd register may name, or `None` if none of them is
    /// an array. The key must be proved in range for every array map the register may hold, so a
    /// single array in a mixed-type range is enough to require the check, and an unknown range
    /// counts as an unbounded array.
    fn array_map_max_entries(&mut self, map_fd_reg: &Reg) -> Option<Interval> {
        let Some((start_fd, end_fd)) =
            self.dom
                .get_map_fd_range(map_fd_reg, self.ctx, self.registry)
        else {
            return Some(Interval::top());
        };
        let mut result: Option<Interval> = None;
        for map_fd in start_fd..=end_fd {
            let Some(map) = self.ctx.map_descriptor(map_fd) else {
                return Some(Interval::top());
            };
            if self.ctx.platform.get_map_type(map.map_type).is_array {
                let max_entries = Interval::from_i64(i64::from(map.max_entries));
                result = Some(match result {
                    Some(joined) => &joined | &max_entries,
                    None => max_entries,
                });
            }
        }
        result
    }

    fn check_valid_map_key_value(&mut self, s: &ValidMapKeyValue) -> Result<(), VerificationError> {
        // In strict mode, an array-map key must be a known in-range index.
        let array_max_entries = if self.ctx.runtime().strict {
            self.array_map_max_entries(&s.map_fd_reg)
        } else {
            None
        };

        let access_reg = reg_pack(&s.access_reg, self.registry);
        let width: i64 = if s.key {
            let key_size_intv = self
                .dom
                .get_map_key_size(&s.map_fd_reg, self.ctx, self.registry);
            match key_size_intv.singleton() {
                // The access width must fit a u32; a larger size would silently
                // truncate and let an out-of-range access slip through.
                Some(n) if n.fits_unsigned(32) => n.narrow_to_i64(),
                Some(_) => return self.throw_fail("Map key size is out of supported range"),
                None => return self.throw_fail("Map key size is not singleton"),
            }
        } else {
            let value_size_intv =
                self.dom
                    .get_map_value_size(&s.map_fd_reg, self.ctx, self.registry);
            match value_size_intv.singleton() {
                Some(n) if n.fits_unsigned(32) => n.narrow_to_i64(),
                Some(_) => return self.throw_fail("Map value size is out of supported range"),
                None => return self.throw_fail("Map value size is not singleton"),
            }
        };

        for access_reg_type in self.dom.state.enumerate_types(&s.access_reg, self.registry) {
            match access_reg_type {
                TypeEncoding::TStack => {
                    // The helper reads or writes all `width` bytes through the pointer, so the whole
                    // range must lie inside the stack, with the same floor and ceiling as a direct
                    // dereference. all_num_width() alone is not enough: it clips the range to the
                    // stack before testing it.
                    let lb = LinearExpression::from(access_reg.stack_offset);
                    let ub = lb.clone() + LinearExpression::from(width);
                    self.check_access_stack(lb, ub)?;
                    let offset = self
                        .dom
                        .state
                        .values
                        .eval_interval_var(access_reg.stack_offset, self.registry);
                    if !self
                        .dom
                        .stack
                        .all_num_width(&offset, &Interval::from_i64(width))
                    {
                        let lb_s = offset
                            .lb()
                            .number()
                            .and_then(|n| n.to_i64())
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "-oo".to_string());
                        let width_intv = Interval::from_i64(width);
                        let ub_interval = &offset + &width_intv;
                        let ub_s = ub_interval
                            .ub()
                            .number()
                            .and_then(|n| n.to_i64())
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "oo".to_string());
                        self.require_value(
                            LinearConstraint::false_const(),
                            &format!(
                                "Illegal map update with a non-numerical value [{lb_s}-{ub_s})"
                            ),
                        )?;
                    } else if let Some(array_max_entries) = &array_max_entries {
                        let Some(offset_val) = offset.singleton().cloned() else {
                            return self.throw_fail("Pointer must be a singleton");
                        };
                        if s.key {
                            // Look up the value pointed to by the key pointer.
                            let key_value = LinearExpression::from(self.registry.cell_var(
                                DataKind::Svalues,
                                &offset_val,
                                &Number::from(size_of::<u32>() as i64),
                            ));
                            let Some(max_entries) = array_max_entries.lb().number().cloned() else {
                                return self.throw_fail("Max entries is not finite");
                            };
                            self.require_value(
                                lt(key_value.clone(), LinearExpression::from(max_entries)),
                                "Array index overflow",
                            )?;
                            self.require_value(
                                geq(key_value, LinearExpression::from(0)),
                                "Array index underflow",
                            )?;
                        }
                    }
                }
                TypeEncoding::TPacket => {
                    let lb = LinearExpression::from(access_reg.packet_offset);
                    let ub = lb.clone() + LinearExpression::from(width);
                    // Helper map key/value pointers are real reads/writes, so
                    // bound the upper edge by the runtime packet_size — same
                    // as ValidAccess's T_PACKET dereference path. Using
                    // max_packet_size here was unsoundly loose (upstream #1099).
                    self.check_access_packet(lb, ub, false)?;
                    self.require_packet_access(s.access_type)?;
                    if array_max_entries.is_some() && s.key {
                        // Packet contents are not tracked, so the index cannot be bounded.
                        return self.throw_fail("Array index must be on the stack");
                    }
                }
                TypeEncoding::TShared => {
                    let lb = LinearExpression::from(access_reg.shared_offset);
                    let ub = lb.clone() + LinearExpression::from(width);
                    self.check_access_shared(lb, ub, access_reg.shared_region_size)?;
                    self.require_value(Self::non_null(&access_reg), "Possible null access")?;
                    // Shared memory is zero-initialized when created, so it may be read and written
                    // as the map allows.
                    self.require_shared_access(&access_reg, s.access_type)?;
                    if array_max_entries.is_some() && s.key {
                        // Shared memory contents are not tracked, so the index cannot be bounded.
                        return self.throw_fail("Array index must be on the stack");
                    }
                }
                _ => {
                    return self
                        .throw_fail("Only stack, packet, or shared can be used as a parameter");
                }
            }
        }
        Ok(())
    }

    fn check_valid_arg_zero(&mut self, s: &ValidArgZero) -> Result<(), VerificationError> {
        let r = reg_pack(&s.reg, self.registry);
        self.require_value(
            expr_eq(LinearExpression::from(r.svalue), LinearExpression::from(0)),
            "Argument must be zero",
        )
    }

    fn check_valid_arg_non_null(&mut self, s: &ValidArgNonNull) -> Result<(), VerificationError> {
        let r = reg_pack(&s.reg, self.registry);
        self.require_value(Self::non_null(&r), "Possible null argument")
    }

    fn check_valid_return_value(&mut self, s: &ValidReturnValue) -> Result<(), VerificationError> {
        const MESSAGE: &str = "Invalid return value for the program type";
        // The whole register is held to the range, whichever part of it the runtime reads.
        let value = LinearExpression::from(reg_pack(&R0_RETURN_VALUE, self.registry).svalue);
        self.require_value(
            geq(value.clone(), LinearExpression::from(i64::from(s.min))),
            MESSAGE,
        )?;
        self.require_value(
            leq(value, LinearExpression::from(i64::from(s.max))),
            MESSAGE,
        )
    }

    fn check_valid_map_type(&mut self, s: &ValidMapType) -> Result<(), VerificationError> {
        if self.dom.state.is_bottom() {
            return Ok(());
        }
        // The register may refer to any map in its fd range, so every one of them must be allowed;
        // an unknown range cannot be proven compatible.
        let Some((start_fd, end_fd)) =
            self.dom
                .get_map_fd_range(&s.map_fd_reg, self.ctx, self.registry)
        else {
            let max_maps = self.ctx.runtime().max_map_fd_range;
            let map_fd = reg_pack(&s.map_fd_reg, self.registry).map_fd;
            let span = self
                .dom
                .state
                .values
                .eval_interval_var(map_fd, self.registry)
                .finite_size();
            if span.is_some_and(|span| span >= Number::from(i64::from(max_maps))) {
                return self.throw_fail(&format!(
                    "map fd range exceeds {max_maps} maps (max_map_fd_range) for {}",
                    s.helper_name
                ));
            }
            return self.throw_fail(&format!("map type is not known for {}", s.helper_name));
        };
        for map_fd in start_fd..=end_fd {
            let Some(map) = self.ctx.map_descriptor(map_fd) else {
                return self.throw_fail(&format!("map type is not known for {}", s.helper_name));
            };
            if s.modifies_map && map.program_access == EbpfMapAccess::ReadOnly {
                return self.throw_fail(&format!("Map is read-only for {}", s.helper_name));
            }
            let map_type = map.map_type;
            // Map type 0 (UNSPEC) means the ELF metadata did not say; allow it rather than reject
            // every such program.
            if s.allowed_map_types == 0 || map_type == 0 {
                continue;
            }
            if map_type >= 64 {
                return self.throw_fail(&format!(
                    "map type {map_type} is out of supported range for {}",
                    s.helper_name
                ));
            }
            if s.allowed_map_types & (1u64 << map_type) == 0 {
                return self.throw_fail(&format!(
                    "map type {map_type} is not allowed for {}",
                    s.helper_name
                ));
            }
        }
        Ok(())
    }

    fn check_valid_size(&mut self, s: &ValidSize) -> Result<(), VerificationError> {
        let r = reg_pack(&s.reg, self.registry);
        if s.can_be_zero {
            self.require_value(
                geq(LinearExpression::from(r.svalue), LinearExpression::from(0)),
                "Invalid size",
            )
        } else {
            self.require_value(
                geq(LinearExpression::from(r.svalue), LinearExpression::from(1)),
                "Invalid size",
            )
        }
    }

    fn check_valid_callback_target(
        &mut self,
        s: &ValidCallbackTarget,
    ) -> Result<(), VerificationError> {
        let callback_interval = self
            .dom
            .state
            .values
            .eval_interval_var(reg_pack(&s.reg, self.registry).func_offset, self.registry);
        let Some(callback_label) = callback_interval.singleton().and_then(|n| n.to_i32()) else {
            return self.throw_fail("callback function pointer must be a singleton code address");
        };

        if !self
            .ctx
            .program
            .callback_target_labels()
            .contains(&callback_label)
        {
            return self
                .throw_fail("callback function pointer does not reference a valid callback entry");
        }
        if !self
            .ctx
            .program
            .callback_targets_with_exit()
            .contains(&callback_label)
        {
            return self.throw_fail("callback function does not have a reachable exit");
        }
        Ok(())
    }

    fn check_valid_store(&mut self, s: &ValidStore) -> Result<(), VerificationError> {
        let mem_var = reg_type(&s.mem, self.registry);
        let val_var = reg_type(&s.val, self.registry);
        if !self.dom.state.types.implies_not_type(
            mem_var,
            T_STACK,
            val_var,
            TypeSet::singleton(T_NUM),
        ) {
            self.throw_fail("Only numbers can be stored to externally-visible regions")
        } else {
            Ok(())
        }
    }

    fn check_zero_ctx_offset(&mut self, s: &ZeroCtxOffset) -> Result<(), VerificationError> {
        let r = reg_pack(&s.reg, self.registry);
        // A kind variable is only meaningful on the paths where the register has that type:
        // after a join of ctx and number, ctx_offset says nothing about the number paths and
        // svalue nothing about the ctx paths. So, as in check_valid_access, every possible type is
        // checked against its own variable rather than relying on ctx_offset alone.
        for te in self.dom.state.enumerate_types(&s.reg, self.registry) {
            match te {
                TypeEncoding::TCtx => self.require_zero_ctx_offset(&r)?,
                TypeEncoding::TNum if s.or_null => self.require_value(
                    expr_eq(LinearExpression::from(r.svalue), LinearExpression::from(0)),
                    "Non-null number",
                )?,
                _ => return self.throw_fail("Invalid type"),
            }
        }
        Ok(())
    }
}
