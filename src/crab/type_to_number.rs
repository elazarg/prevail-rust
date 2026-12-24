// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! TypeToNumDomain.
//!
//! Ported from `src/crab/type_to_number.hpp` and `src/crab/type_to_number.cpp`.
//! This is eBPF-specific, not derived from CRAB.
//!
//! Combines a TypeDomain (type information) with a NumAbsDomain (numeric values)
//! to form the core abstract domain for eBPF verification.

use crate::arith::linear_expression::LinearExpression;
use crate::arith::variable::Variable;
use crate::crab::add_bottom::NumAbsDomain;
use crate::crab::interval::Interval;
use crate::crab::string_constraints::StringInvariant;
use crate::crab::type_domain::{TypeDomain, reg_type};
use crate::crab::type_encoding::*;
use crate::crab::var_registry::VariableRegistry;
use crate::ir::syntax::Reg;

// ============================================================================
// RegPack: per-register variable pack
// ============================================================================

/// A pack of variables associated with a single register.
/// Each register has variables for svalue, uvalue, and type-specific offsets.
pub struct RegPack {
    pub svalue: Variable,
    pub uvalue: Variable,
    pub ctx_offset: Variable,
    pub map_fd: Variable,
    pub map_fd_programs: Variable,
    pub packet_offset: Variable,
    pub shared_offset: Variable,
    pub stack_offset: Variable,
    pub shared_region_size: Variable,
    /// What the program may do with the region, as an `EbpfMapAccess` value.
    pub shared_access: Variable,
    pub stack_numeric_size: Variable,
    pub socket_offset: Variable,
    pub btf_id_offset: Variable,
    pub alloc_mem_offset: Variable,
    pub alloc_mem_size: Variable,
    /// The label of the function a `T_FUNC` register points to.
    pub func_offset: Variable,
}

impl RegPack {
    /// Look up the variable for a given data kind.
    /// Panics if `kind` is `Types` (use `reg_type()` instead).
    pub fn get(&self, kind: DataKind) -> Variable {
        match kind {
            DataKind::Svalues => self.svalue,
            DataKind::Uvalues => self.uvalue,
            DataKind::CtxOffsets => self.ctx_offset,
            DataKind::MapFds => self.map_fd,
            DataKind::MapFdPrograms => self.map_fd_programs,
            DataKind::PacketOffsets => self.packet_offset,
            DataKind::SharedOffsets => self.shared_offset,
            DataKind::StackOffsets => self.stack_offset,
            DataKind::SharedRegionSizes => self.shared_region_size,
            DataKind::StackNumericSizes => self.stack_numeric_size,
            DataKind::SocketOffsets => self.socket_offset,
            DataKind::BtfIdOffsets => self.btf_id_offset,
            DataKind::AllocMemOffsets => self.alloc_mem_offset,
            DataKind::AllocMemSizes => self.alloc_mem_size,
            DataKind::SharedAccesses => self.shared_access,
            DataKind::FuncOffsets => self.func_offset,
            DataKind::Types => panic!("RegPack does not hold Types; use reg_type()"),
        }
    }
}

/// Build a RegPack for a register. All register variables are pre-registered,
/// so this only does immutable lookups.
pub fn reg_pack(r: &Reg, registry: &VariableRegistry) -> RegPack {
    let i = r.v as i32;
    RegPack {
        svalue: registry.reg_ref(DataKind::Svalues, i),
        uvalue: registry.reg_ref(DataKind::Uvalues, i),
        ctx_offset: registry.reg_ref(DataKind::CtxOffsets, i),
        map_fd: registry.reg_ref(DataKind::MapFds, i),
        map_fd_programs: registry.reg_ref(DataKind::MapFdPrograms, i),
        packet_offset: registry.reg_ref(DataKind::PacketOffsets, i),
        shared_offset: registry.reg_ref(DataKind::SharedOffsets, i),
        stack_offset: registry.reg_ref(DataKind::StackOffsets, i),
        shared_region_size: registry.reg_ref(DataKind::SharedRegionSizes, i),
        stack_numeric_size: registry.reg_ref(DataKind::StackNumericSizes, i),
        socket_offset: registry.reg_ref(DataKind::SocketOffsets, i),
        btf_id_offset: registry.reg_ref(DataKind::BtfIdOffsets, i),
        alloc_mem_offset: registry.reg_ref(DataKind::AllocMemOffsets, i),
        alloc_mem_size: registry.reg_ref(DataKind::AllocMemSizes, i),
        shared_access: registry.reg_ref(DataKind::SharedAccesses, i),
        func_offset: registry.reg_ref(DataKind::FuncOffsets, i),
    }
}

// ============================================================================
// Type-to-kinds mapping
// ============================================================================

/// For each TypeEncoding, the data kinds that are meaningful.
///
/// `Svalues` is T_NUM-only: at a join where one branch is T_NUM and another is a
/// pointer, the pointer branch contributes bottom for svalue, so the T_NUM
/// branch's svalue survives instead of being widened by the zone join.
/// Pointer types carry their runtime address through the universal `Uvalues`.
pub fn type_to_kinds(te: TypeEncoding) -> &'static [DataKind] {
    match te {
        TypeEncoding::TCtx => &[DataKind::CtxOffsets],
        TypeEncoding::TMap => &[DataKind::MapFds],
        TypeEncoding::TMapPrograms => &[DataKind::MapFdPrograms],
        TypeEncoding::TPacket => &[DataKind::PacketOffsets],
        TypeEncoding::TShared => &[
            DataKind::SharedOffsets,
            DataKind::SharedRegionSizes,
            DataKind::SharedAccesses,
        ],
        TypeEncoding::TStack => &[DataKind::StackOffsets, DataKind::StackNumericSizes],
        TypeEncoding::TSocket => &[DataKind::SocketOffsets],
        TypeEncoding::TBtfId => &[DataKind::BtfIdOffsets],
        TypeEncoding::TAllocMem => &[DataKind::AllocMemOffsets, DataKind::AllocMemSizes],
        TypeEncoding::TFunc => &[DataKind::FuncOffsets],
        TypeEncoding::TNum => &[DataKind::Svalues],
        TypeEncoding::TUninit => &[],
    }
}

/// All type encodings that have associated kinds.
const TYPES_WITH_KINDS: [TypeEncoding; 11] = [
    TypeEncoding::TCtx,
    TypeEncoding::TMap,
    TypeEncoding::TMapPrograms,
    TypeEncoding::TPacket,
    TypeEncoding::TShared,
    TypeEncoding::TStack,
    TypeEncoding::TSocket,
    TypeEncoding::TBtfId,
    TypeEncoding::TAllocMem,
    TypeEncoding::TNum,
    TypeEncoding::TFunc,
];

/// Map a type encoding to its primary kind variable, if any.
pub fn type_to_offset_kind(te: TypeEncoding) -> Option<DataKind> {
    match te {
        TypeEncoding::TCtx => Some(DataKind::CtxOffsets),
        TypeEncoding::TMap => Some(DataKind::MapFds),
        TypeEncoding::TMapPrograms => Some(DataKind::MapFdPrograms),
        TypeEncoding::TPacket => Some(DataKind::PacketOffsets),
        TypeEncoding::TShared => Some(DataKind::SharedOffsets),
        TypeEncoding::TStack => Some(DataKind::StackOffsets),
        TypeEncoding::TSocket => Some(DataKind::SocketOffsets),
        TypeEncoding::TBtfId => Some(DataKind::BtfIdOffsets),
        TypeEncoding::TAllocMem => Some(DataKind::AllocMemOffsets),
        TypeEncoding::TNum => Some(DataKind::Svalues),
        _ => None,
    }
}

/// Get the type offset variable for a register given a specific type.
pub fn get_type_offset_variable(
    reg: &Reg,
    type_val: TypeEncoding,
    registry: &VariableRegistry,
) -> Option<Variable> {
    let kind = type_to_offset_kind(type_val)?;
    Some(reg_pack(reg, registry).get(kind))
}

// ============================================================================
// TypeToNumDomain
// ============================================================================

/// Reduced Cartesian Product of TypeDomain and NumAbsDomain.
///
/// The type domain tracks which types each register can have;
/// the numeric domain tracks the actual values and offsets.
#[derive(Clone)]
pub struct TypeToNumDomain {
    pub types: TypeDomain,
    pub values: NumAbsDomain,
}

impl TypeToNumDomain {
    pub fn new() -> Self {
        TypeToNumDomain {
            types: TypeDomain::top(),
            values: NumAbsDomain::top(),
        }
    }

    pub fn bottom() -> Self {
        TypeToNumDomain {
            types: TypeDomain::top(),
            values: NumAbsDomain::bottom(),
        }
    }

    pub fn top() -> Self {
        TypeToNumDomain {
            types: TypeDomain::top(),
            values: NumAbsDomain::top(),
        }
    }

    pub fn is_bottom(&self) -> bool {
        self.values.is_bottom()
    }

    pub fn is_top(&self) -> bool {
        self.values.is_top()
    }

    pub fn set_to_top(&mut self) {
        self.types.set_to_top();
        self.values.set_to_top();
    }

    pub fn set_to_bottom(&mut self) {
        self.values.set_to_bottom();
    }

    // ========================================================================
    // Lattice operations
    // ========================================================================

    /// Type-aware subsumption check: `self <= other`.
    ///
    /// Kind variables associated with types that are not present in `self`
    /// are conceptually bottom; we havoc them in `other` (making them top)
    /// so that `bottom <= top` holds correctly.
    pub fn is_included_in(&self, other: &TypeToNumDomain, registry: &mut VariableRegistry) -> bool {
        if self.is_bottom() {
            return true;
        }
        if other.is_bottom() {
            return false;
        }
        if !self.types.is_included_in(&other.types) {
            return false;
        }
        let mut tmp = other.clone();
        for v in self.get_nonexistent_kind_variables(registry) {
            tmp.values.havoc(v);
        }
        self.values.is_included_in(&tmp.values)
    }

    /// Type-aware join that preserves type-specific constraints.
    pub fn join_selective(&mut self, right: &TypeToNumDomain, registry: &mut VariableRegistry) {
        if self.is_bottom() {
            *self = right.clone();
            return;
        }
        if right.is_bottom() {
            return;
        }
        let extra = self.collect_type_dependent_constraints(right, registry);
        self.values.join_assign(&right.values);
        for (variable, interval) in &extra {
            self.values.set(*variable, interval, registry);
        }
    }

    pub fn join_assign(&mut self, other: &TypeToNumDomain, registry: &mut VariableRegistry) {
        if self.is_bottom() {
            *self = other.clone();
        }
        if other.is_bottom() {
            return;
        }
        self.join_selective(other, registry);
        self.types.join_assign(&other.types);
    }

    /// Type-aware meet.
    ///
    /// Kind variables of types absent from the resulting type set are havocked in
    /// both operands first, so that a value held for a ruled-out alternative cannot
    /// refute the remaining ones. Kind variables of a type that remains one of
    /// several alternatives keep only the intersection of their intervals: in a
    /// state of another alternative each operand may hold them at a different value,
    /// so conjoining the relations they take part in could refute a state that both
    /// operands contain.
    pub fn meet(
        &self,
        other: &TypeToNumDomain,
        registry: &mut VariableRegistry,
    ) -> TypeToNumDomain {
        let Some(types) = self.types.meet(&other.types) else {
            return TypeToNumDomain::bottom();
        };
        let mut res = TypeToNumDomain {
            types,
            values: self.values.clone(),
        };
        let mut other_values = other.values.clone();
        // A kind variable whose type did not survive the meet is meaningless in the
        // result: whatever either operand says about it describes an alternative that
        // no longer exists. Forget it on both sides before the numeric meet, so that it
        // can neither drive the meet to bottom nor be read as a fact about a type that
        // remains.
        for v in res.get_nonexistent_kind_variables(registry) {
            res.values.havoc(v);
            other_values.havoc(v);
        }
        // A kind variable of a type that is one of several alternatives is free in the
        // states of the other alternatives, so the operands may hold it at different
        // values there, each related to variables that are always meaningful; conjoining
        // those relations would refute states that both operands contain. Keep only the
        // intersection of its intervals, as join does: an interval alone cannot constrain
        // another variable, and an empty intersection rules out the alternative, not the
        // state.
        let mut alternative_intervals: Vec<(Variable, Interval)> = Vec::new();
        for type_var in res.types.variables() {
            for &te in &TYPES_WITH_KINDS {
                if res.types.entail_type(type_var, te)
                    || !res.types.may_have_type_var(type_var, te, registry)
                {
                    continue;
                }
                for &kind in type_to_kinds(te) {
                    let var = registry.kind_var(kind, type_var);
                    let interval = res
                        .values
                        .eval_interval_var(var, registry)
                        .meet(&other_values.eval_interval_var(var, registry));
                    if !interval.is_bottom() && !interval.is_top() {
                        alternative_intervals.push((var, interval));
                    }
                    res.values.havoc(var);
                    other_values.havoc(var);
                }
            }
        }
        res.values = res.values.meet(&other_values);
        for (var, interval) in &alternative_intervals {
            res.values.set(*var, interval, registry);
        }
        res
    }

    pub fn widen(
        &self,
        other: &TypeToNumDomain,
        _registry: &mut VariableRegistry,
    ) -> TypeToNumDomain {
        // Unlike join, widen must NOT re-add type-dependent constraints:
        // narrowing the widened result can defeat termination (see upstream #960).
        TypeToNumDomain {
            types: self.types.widen(&other.types),
            values: self.values.widen(&other.values),
        }
    }

    pub fn narrow(
        &self,
        other: &TypeToNumDomain,
        registry: &mut VariableRegistry,
    ) -> TypeToNumDomain {
        let mut res = TypeToNumDomain {
            types: self.types.narrow(&other.types),
            values: self.values.narrow(&other.values),
        };
        // As in meet: narrowing the type sets must take the kind variables of the
        // removed types with it.
        for v in res.get_nonexistent_kind_variables(registry) {
            res.values.havoc(v);
        }
        res
    }

    // ========================================================================
    // Type-aware helpers
    // ========================================================================

    /// Get the type offset variable for a register based on its current type.
    pub fn get_type_offset_variable(
        &self,
        reg: &Reg,
        registry: &mut VariableRegistry,
    ) -> Option<Variable> {
        let te = self.types.get_type(reg, registry)?;
        get_type_offset_variable(reg, te, registry)
    }

    /// Identify kind variables that are meaningless (conceptually bottom)
    /// because the register doesn't have the corresponding type.
    pub fn get_nonexistent_kind_variables(&self, registry: &mut VariableRegistry) -> Vec<Variable> {
        let mut res = Vec::new();
        // A variable TypeDomain doesn't track is implicitly top (may_have_type_var
        // is true for every type), so it never contributes a "nonexistent" kind
        // here regardless -- restricting to tracked variables changes nothing
        // observable and avoids re-scanning every registered variable.
        let type_vars = self.types.variables();
        for v in &type_vars {
            for &te in &TYPES_WITH_KINDS {
                if self.types.may_have_type_var(*v, te, registry) {
                    continue;
                }
                for &kind in type_to_kinds(te) {
                    let type_offset = registry.kind_var(kind, *v);
                    res.push(type_offset);
                }
            }
        }
        res
    }

    /// Collect type-dependent constraints that exist in one domain but not the other.
    /// Used by join and widen to preserve precision.
    pub fn collect_type_dependent_constraints(
        &self,
        right: &TypeToNumDomain,
        registry: &mut VariableRegistry,
    ) -> Vec<(Variable, Interval)> {
        let mut result = Vec::new();
        // A variable tracked by neither side is implicitly top on both, so
        // in_left == in_right == true for every type and it never contributes
        // a constraint; the union of each side's tracked variables is exactly
        // the set that can produce a difference here.
        let mut type_vars = self.types.variables();
        type_vars.extend(right.types.variables());
        type_vars.sort_unstable();
        type_vars.dedup();
        for type_var in &type_vars {
            for &te in &TYPES_WITH_KINDS {
                let kinds = type_to_kinds(te);
                if kinds.is_empty() {
                    continue;
                }
                let in_left = self.types.may_have_type_var(*type_var, te, registry);
                let in_right = right.types.may_have_type_var(*type_var, te, registry);
                if in_left != in_right {
                    let source = if in_left { &self.values } else { &right.values };
                    for &kind in kinds {
                        let var = registry.kind_var(kind, *type_var);
                        let value = source.eval_interval_var(var, registry);
                        if !value.is_top() {
                            result.push((var, value));
                        }
                    }
                }
            }
        }
        result
    }

    /// Enumerate possible types for a register.
    pub fn enumerate_types(&self, reg: &Reg, registry: &mut VariableRegistry) -> Vec<TypeEncoding> {
        if !self.types.is_initialized_reg(reg, registry) {
            return vec![T_UNINIT];
        }
        self.types.iterate_types(reg, registry)
    }

    /// Apply a transition function for each possible type of a register,
    /// joining the results.
    pub fn join_over_types<F>(
        &self,
        reg: &Reg,
        registry: &mut VariableRegistry,
        mut transition: F,
    ) -> TypeToNumDomain
    where
        F: FnMut(&mut TypeToNumDomain, TypeEncoding, &mut VariableRegistry),
    {
        if !self.types.is_initialized_reg(reg, registry) {
            let mut res = self.clone();
            transition(&mut res, T_UNINIT, registry);
            return res;
        }
        let mut res = TypeToNumDomain::bottom();
        let valid_types = self.types.iterate_types(reg, registry);
        for &te in &valid_types {
            let mut tmp = self.clone();
            let type_var = reg_type(reg, registry);
            tmp.types.restrict_to(type_var, TypeSet::singleton(te));
            // This changed the type variable of reg, and of every variable known to have
            // the same type as reg. Forget the kind variables of the types they lost.
            for &other_type in &valid_types {
                if other_type == te {
                    continue;
                }
                for v in self.types.variables_with_type(other_type) {
                    if tmp.types.may_have_type_var(v, other_type, registry) {
                        continue;
                    }
                    for &kind in type_to_kinds(other_type) {
                        let kind_var = registry.kind_var(kind, v);
                        tmp.values.havoc(kind_var);
                    }
                }
            }
            transition(&mut tmp, te, registry);
            res.join_assign(&tmp, registry);
        }
        res
    }

    /// Havoc all register locations that may have a given type.
    pub fn havoc_all_locations_having_type(
        &mut self,
        te: TypeEncoding,
        registry: &mut VariableRegistry,
    ) {
        let type_vars = registry.get_type_variables();
        for type_variable in &type_vars {
            if self.types.may_have_type_var(*type_variable, te, registry) {
                self.types.havoc_type_var(*type_variable);
                let uv = registry.kind_var(DataKind::Uvalues, *type_variable);
                self.values.havoc(uv);
                self.forget_type_dependent_values(*type_variable, registry);
            }
        }
    }

    /// Havoc every type-dependent kind value (offsets, sizes, svalue) attached to
    /// `type_variable`, regardless of which type it currently has. Call this
    /// before installing a new type on a register or frame slot: otherwise a
    /// stale kind value from a previous type (e.g. a stack offset) can survive
    /// under the new type and be misinterpreted, since a havoc scoped to only the
    /// *current* (pre- or post-change) type set can miss it. `uvalue` is
    /// intentionally left untouched -- its meaning is type-independent.
    pub fn forget_type_dependent_values(
        &mut self,
        type_variable: Variable,
        registry: &mut VariableRegistry,
    ) {
        for &te in &TYPES_WITH_KINDS {
            for &kind in type_to_kinds(te) {
                let v = registry.kind_var(kind, type_variable);
                self.values.havoc(v);
            }
        }
    }

    /// Convenience: `forget_type_dependent_values` for a register's type variable.
    pub fn forget_type_dependent_values_reg(&mut self, reg: &Reg, registry: &mut VariableRegistry) {
        let type_variable = reg_type(reg, registry);
        self.forget_type_dependent_values(type_variable, registry);
    }

    /// Assign one register to another (copy type and all values).
    pub fn assign_reg(&mut self, lhs: &Reg, rhs: &Reg, registry: &mut VariableRegistry) {
        if lhs.v == rhs.v {
            return;
        }
        // Forget lhs's type-dependent values before the type changes: a havoc
        // scoped to iterate_types(lhs) computed *after* assign_type_from_reg would
        // only cover rhs's (the new) types, leaving a stale kind value from lhs's
        // previous type (e.g. a stack offset) unwatched.
        self.forget_type_dependent_values_reg(lhs, registry);
        self.types.assign_type_from_reg(lhs, rhs, registry);

        let lhs_pack = reg_pack(lhs, registry);
        let rhs_pack = reg_pack(rhs, registry);
        self.values
            .assign_var(lhs_pack.uvalue, rhs_pack.uvalue, registry);

        let lhs_type_var = reg_type(lhs, registry);
        for &te in &self.types.iterate_types(rhs, registry) {
            let rhs_type_var = reg_type(rhs, registry);
            for &kind in type_to_kinds(te) {
                let lhs_var = registry.kind_var(kind, lhs_type_var);
                let rhs_var = registry.kind_var(kind, rhs_type_var);
                self.values.assign_var(lhs_var, rhs_var, registry);
            }
        }
    }

    /// Convenience: assign type encoding to a register.
    pub fn assign_type_encoding(
        &mut self,
        reg: &Reg,
        encoding: TypeEncoding,
        registry: &mut VariableRegistry,
    ) {
        self.types.assign_type_encoding(reg, encoding, registry);
    }

    /// Convenience: assign type from register to register.
    pub fn assign_type_from_reg(&mut self, lhs: &Reg, rhs: &Reg, registry: &mut VariableRegistry) {
        self.types.assign_type_from_reg(lhs, rhs, registry);
    }

    /// Convenience: assign type via optional variable and expression.
    pub fn assign_type_var_expr(
        &mut self,
        lhs: Option<Variable>,
        expr: &LinearExpression,
        registry: &mut VariableRegistry,
    ) {
        self.types.assign_type_var_expr(lhs, expr, registry);
    }

    /// Convenience: assign type of register from a type variable.
    pub fn assign_type_from_var(
        &mut self,
        reg: &Reg,
        type_var: Variable,
        registry: &mut VariableRegistry,
    ) {
        let lhs = reg_type(reg, registry);
        self.types.assign_type_var(lhs, type_var, registry);
    }

    /// Convenience: assign type via optional expression.
    pub fn assign_type_opt_expr(
        &mut self,
        lhs: &Reg,
        rhs: &Option<LinearExpression>,
        registry: &mut VariableRegistry,
    ) {
        self.types.assign_type_opt_expr(lhs, rhs, registry);
    }

    /// Havoc all offsets for a register (ctx_offset, map_fd, etc.).
    pub fn havoc_offsets(&mut self, reg: &Reg, registry: &mut VariableRegistry) {
        let r = reg_pack(reg, registry);
        self.values.havoc(r.ctx_offset);
        self.values.havoc(r.map_fd);
        self.values.havoc(r.map_fd_programs);
        self.values.havoc(r.packet_offset);
        self.values.havoc(r.shared_offset);
        self.values.havoc(r.shared_region_size);
        self.values.havoc(r.shared_access);
        self.values.havoc(r.stack_offset);
        self.values.havoc(r.stack_numeric_size);
        self.values.havoc(r.socket_offset);
        self.values.havoc(r.btf_id_offset);
        self.values.havoc(r.alloc_mem_offset);
        self.values.havoc(r.alloc_mem_size);
        self.values.havoc(r.func_offset);
    }

    /// Havoc all register values except the type.
    pub fn havoc_register_except_type(&mut self, reg: &Reg, registry: &mut VariableRegistry) {
        for kind in crate::crab::type_encoding::iterate_kinds(
            crate::crab::type_encoding::KIND_VALUE_MIN,
            crate::crab::type_encoding::KIND_MAX,
        ) {
            let v = registry.reg(kind, reg.v as i32);
            self.values.havoc(v);
        }
    }

    /// Havoc everything about a register including type.
    pub fn havoc_register(&mut self, reg: &Reg, registry: &mut VariableRegistry) {
        self.types.havoc_type_reg(reg, registry);
        self.havoc_register_except_type(reg, registry);
    }

    /// Relabel variables in-place in both sub-domains. Used by the local-call
    /// return path to restore callee-saved registers without losing zone
    /// relationships (the underlying DBM graph is untouched).
    pub fn rename(&mut self, renaming: &[(Variable, Variable)]) {
        self.types.rename(renaming);
        self.values.rename(renaming);
    }

    pub fn to_set(&self, reg: &VariableRegistry) -> StringInvariant {
        if self.is_bottom() {
            return StringInvariant::bottom();
        }
        self.types.to_set(reg) + self.values.to_set(reg)
    }
}

impl Default for TypeToNumDomain {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for TypeToNumDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_bottom() {
            write!(f, "_|_")
        } else {
            write!(f, "{}{}", self.types, self.values)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arith::linear_expression::LinearExpression;
    use crate::arith::number::Number;
    use crate::crab::interval::Interval;
    use crate::crab::type_encoding::{T_CTX, T_NUM};

    const R0: Reg = Reg { v: 0 };
    const R1: Reg = Reg { v: 1 };

    /// Both orders of the meet, which must agree.
    fn meets(
        a: &TypeToNumDomain,
        b: &TypeToNumDomain,
        reg: &mut VariableRegistry,
    ) -> [TypeToNumDomain; 2] {
        [a.meet(b, reg), b.meet(a, reg)]
    }

    /// r0 is either a number or a pointer to the context.
    fn num_or_ctx(reg: &mut VariableRegistry) -> TypeToNumDomain {
        let mut dom = TypeToNumDomain::new();
        let r0_type = reg_type(&R0, reg);
        dom.types.restrict_to(r0_type, TypeSet::of(&[T_NUM, T_CTX]));
        dom
    }

    /// r0 is either the number 0 or a pointer to the start of the context.
    fn zero_or_ctx(reg: &mut VariableRegistry) -> TypeToNumDomain {
        let mut dom = num_or_ctx(reg);
        let pack = reg_pack(&R0, reg);
        dom.values.assign_i64(pack.svalue, 0, reg);
        dom.values.assign_i64(pack.ctx_offset, 0, reg);
        dom
    }

    /// r0 is a pointer to the start of the context.
    fn ctx(reg: &mut VariableRegistry) -> TypeToNumDomain {
        let mut dom = TypeToNumDomain::new();
        dom.assign_type_encoding(&R0, T_CTX, reg);
        let pack = reg_pack(&R0, reg);
        dom.values.assign_i64(pack.ctx_offset, 0, reg);
        dom
    }

    #[test]
    fn meet_keeps_only_the_interval_of_a_kind_value_of_a_type_alternative() {
        let mut registry = VariableRegistry::new();
        let reg = &mut registry;
        let (alt, num) = (reg_pack(&R0, reg), reg_pack(&R1, reg));
        let range = Interval::from_i64_pair(-4096, 8);

        // r0.svalue describes r0 only where it is a number, so both operands contain "r0 is a ctx
        // pointer, r1 is -4096": the first with r0.svalue=0, the second with r0.svalue=4104.
        let mut related = num_or_ctx(reg);
        related.assign_type_encoding(&R1, T_NUM, reg);
        related.values.set(num.svalue, &range, reg);
        let shifted = LinearExpression::from(num.svalue).plus_constant(&Number::from(4096i64));
        related.values.assign_expr(alt.svalue, &shifted, reg);

        let mut constant = num_or_ctx(reg);
        constant.assign_type_encoding(&R1, T_NUM, reg);
        constant.values.set(num.svalue, &range, reg);
        constant.values.assign_i64(alt.svalue, 4104, reg);

        for res in meets(&related, &constant, reg) {
            let value = res.values.eval_interval_var(alt.svalue, reg);
            assert_eq!(value, Interval::from_i64(4104));
            assert_eq!(res.values.eval_interval_var(num.svalue, reg), range);
        }

        // Disjoint intervals rule out the number alternative, not the ctx pointer.
        constant.values.assign_i64(alt.svalue, 4105, reg);
        for res in meets(&related, &constant, reg) {
            assert!(!res.is_bottom());
            assert_eq!(res.values.eval_interval_var(num.svalue, reg), range);
        }

        // Once the type is certain, the variable means the same in both operands.
        constant.values.assign_i64(alt.svalue, 4104, reg);
        related.assign_type_encoding(&R0, T_NUM, reg);
        for res in meets(&related, &constant, reg) {
            assert_eq!(res.types.get_type(&R0, reg), Some(T_NUM));
            let value = res.values.eval_interval_var(num.svalue, reg);
            assert_eq!(value, Interval::from_i64(8));
        }
    }

    /// The number alternative of one operand is dead in the other: what is known about it describes no
    /// state of the meet, and must neither survive nor refute it.
    #[test]
    fn meet_forgets_kind_values_of_removed_types() {
        let mut registry = VariableRegistry::new();
        let reg = &mut registry;
        let pack = reg_pack(&R0, reg);
        for stale in [None, Some(1), Some(4096)] {
            let mut pointer = ctx(reg);
            if let Some(value) = stale {
                pointer.values.assign_i64(pack.svalue, value, reg);
            }
            let either = zero_or_ctx(reg);
            for res in meets(&either, &pointer, reg) {
                assert!(!res.is_bottom());
                assert_eq!(res.types.get_type(&R0, reg), Some(T_CTX));
                let offset = res.values.eval_interval_var(pack.ctx_offset, reg);
                assert_eq!(offset, Interval::from_i64(0));
                assert!(res.values.eval_interval_var(pack.svalue, reg).is_top());
            }
        }
    }

    #[test]
    fn narrow_forgets_kind_values_of_removed_types() {
        let mut registry = VariableRegistry::new();
        let reg = &mut registry;
        let pack = reg_pack(&R0, reg);
        let pointer = ctx(reg);
        let res = zero_or_ctx(reg).narrow(&pointer, reg);
        assert_eq!(res.types.get_type(&R0, reg), Some(T_CTX));
        let offset = res.values.eval_interval_var(pack.ctx_offset, reg);
        assert_eq!(offset, Interval::from_i64(0));
        assert!(res.values.eval_interval_var(pack.svalue, reg).is_top());
    }

    #[test]
    fn join_over_types_forgets_kind_values_of_all_registers_sharing_the_type() {
        let mut registry = VariableRegistry::new();
        let reg = &mut registry;
        let pack = reg_pack(&R1, reg);
        let mut dom = zero_or_ctx(reg);
        dom.assign_reg(&R1, &R0, reg);
        assert!(dom.types.same_type(&R0, &R1, reg));

        let res = dom.join_over_types(&R0, reg, |state, te, reg| {
            assert_eq!(state.types.get_type(&R1, reg), Some(te));
            let is_unknown = |v| state.values.eval_interval_var(v, reg).is_top();
            assert_eq!(is_unknown(pack.svalue), te != T_NUM);
            assert_eq!(is_unknown(pack.ctx_offset), te != T_CTX);
            if te == T_NUM {
                state.set_to_bottom();
            }
        });
        assert_eq!(res.types.get_type(&R1, reg), Some(T_CTX));
        let offset = res.values.eval_interval_var(pack.ctx_offset, reg);
        assert_eq!(offset, Interval::from_i64(0));
        assert!(res.values.eval_interval_var(pack.svalue, reg).is_top());
    }
}
