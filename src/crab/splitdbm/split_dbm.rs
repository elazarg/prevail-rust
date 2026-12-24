// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Split Difference Bound Matrix implementation.
//!
//! Ported from `split_dbm.hpp` / `split_dbm.cpp`.

use crate::arith::extended_number::ExtendedNumber;
use crate::arith::number::Number;

use super::graph::Graph;
use super::graph_ops::{
    self, EdgeVector, ScratchSpace, close_after_assign, close_after_meet, close_after_widen,
    close_over_edge, graph_join, graph_meet, graph_widen, select_potentials,
};
use super::graph_views::{GraphPerm, ReadableGraph, SubGraph};
use super::{VertId, VertSet, Weight, derived_weight};

// =============================================================================
// Side enum
// =============================================================================

/// Edge direction relative to vertex 0.
///
/// In a DBM graph, each vertex `v` has two bounds:
/// - `LEFT`: edge `v → 0` with weight `w` means `v >= -w` (lower bound)
/// - `RIGHT`: edge `0 → v` with weight `w` means `v <= w` (upper bound)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Left,
    Right,
}

// =============================================================================
// SplitDBM
// =============================================================================

/// The Split Difference Bound Matrix implementation.
///
/// Maintains a sparse weighted graph with a potential function for efficient
/// constraint propagation. Operates on vertices and sides (edge directions
/// relative to vertex 0).
pub struct SplitDBM {
    g: Graph,
    potential: Vec<Weight>,
    unstable: VertSet,
}

fn pot_func(p: &[Weight]) -> impl Fn(VertId) -> Weight + '_ {
    move |v: VertId| p[v as usize]
}

/// Compute deferred relations: for each non-zero edge s→d in `g_rel`,
/// if `g_bounds` has edges s→0 and 0→d, emit edge s→d with weight ws+wd.
fn compute_deferred(g_bounds: &dyn ReadableGraph, g_rel: &dyn ReadableGraph, sz: usize) -> Graph {
    let mut g_deferred = Graph::new();
    g_deferred.grow_to(sz);
    for s in g_rel.verts() {
        if s == 0 {
            continue;
        }
        for d in g_rel.succs(s) {
            if d == 0 {
                continue;
            }
            if let Some(ws) = g_bounds.lookup(s, 0)
                && let Some(wd) = g_bounds.lookup(0, d)
                && let Some(w) = derived_weight(ws + wd)
            {
                g_deferred.add_edge(s, w, d);
            }
        }
    }
    g_deferred
}

/// Meet `g_base` with `g_deferred`, then close the result.
fn close_deferred(
    scratch: &mut ScratchSpace,
    g_base: &dyn ReadableGraph,
    g_deferred: &Graph,
    pot: &[Weight],
) -> Graph {
    let (mut g_closed, is_closed) = graph_meet(g_base, g_deferred);
    if !is_closed {
        let sg = SubGraph::new(&g_closed, 0);
        let delta = close_after_meet(scratch, &sg, &pot_func(pot), g_base, g_deferred);
        graph_ops::apply_delta(&mut g_closed, &delta);
    }
    g_closed
}

impl SplitDBM {
    /// Create a new SplitDBM with only vertex 0 allocated.
    pub fn new() -> Self {
        let mut g = Graph::new();
        g.grow_to(1);
        SplitDBM {
            g,
            potential: vec![Number::from(0)],
            unstable: VertSet::new(),
        }
    }

    /// Create from pre-built components. Calls `normalize()`.
    pub fn from_parts(g: Graph, potential: Vec<Weight>, unstable: VertSet) -> Self {
        let mut dbm = SplitDBM {
            g,
            potential,
            unstable,
        };
        dbm.normalize();
        dbm
    }

    pub fn is_top(&self) -> bool {
        self.g.is_empty()
    }

    // =========================================================================
    // Core one-sided bound operations
    // =========================================================================

    /// Get the bound value for vertex `v` on the given side.
    ///
    /// - `Left` (v→0): returns lower bound (−edge_weight), or `MinusInfinity`
    /// - `Right` (0→v): returns upper bound (edge_weight), or `PlusInfinity`
    pub fn get_bound(&self, v: VertId, side: Side) -> ExtendedNumber {
        match side {
            Side::Left => {
                if self.g.elem(v, 0) {
                    ExtendedNumber::Finite(-self.g.edge_val(v, 0))
                } else {
                    ExtendedNumber::MinusInfinity
                }
            }
            Side::Right => {
                if self.g.elem(0, v) {
                    ExtendedNumber::Finite(self.g.edge_val(0, v))
                } else {
                    ExtendedNumber::PlusInfinity
                }
            }
        }
    }

    /// Set the bound value for vertex `v` on the given side.
    ///
    /// - `Left`: sets edge `v → 0` with weight = −bound_value
    /// - `Right`: sets edge `0 → v` with weight = bound_value
    pub fn set_bound(&mut self, v: VertId, side: Side, bound_value: &Weight) {
        match side {
            Side::Left => {
                self.g.set_edge(v, -bound_value, 0);
            }
            Side::Right => {
                self.g.set_edge(0, *bound_value, v);
            }
        }
        self.potential[v as usize] = self.potential[0] + bound_value;
    }

    // =========================================================================
    // Vertex management
    // =========================================================================

    pub fn new_vertex(&mut self) -> VertId {
        let vert = self.g.new_vertex();
        if vert as usize >= self.potential.len() {
            self.potential.push(Number::from(0));
        } else {
            self.potential[vert as usize] = Number::from(0);
        }
        vert
    }

    pub fn forget(&mut self, v: VertId) {
        self.g.forget(v);
    }

    // =========================================================================
    // Graph access
    // =========================================================================

    pub fn graph(&self) -> &Graph {
        &self.g
    }

    // =========================================================================
    // Potential repair
    // =========================================================================

    pub fn repair_potential(&mut self, src: VertId, dest: VertId) -> bool {
        let mut scratch = ScratchSpace::new();
        graph_ops::repair_potential(&mut scratch, &self.g, &mut self.potential, src, dest)
    }

    // =========================================================================
    // High-level constraint operations
    // =========================================================================

    /// Update bound only if the new value is tighter. Returns false if infeasible.
    pub fn update_bound_if_tighter(&mut self, v: VertId, side: Side, new_bound: &Weight) -> bool {
        match side {
            Side::Left => {
                if let Some(w) = self.g.lookup(v, 0)
                    && *w <= -new_bound
                {
                    return true;
                }
                self.g.set_edge(v, -new_bound, 0);
                self.repair_potential(v, 0)
            }
            Side::Right => {
                if let Some(w) = self.g.lookup(0, v)
                    && *w <= *new_bound
                {
                    return true;
                }
                self.g.set_edge(0, *new_bound, v);
                self.repair_potential(0, v)
            }
        }
    }

    /// Add a difference constraint: `dest - src <= k`.
    ///
    /// Returns false if infeasible.
    pub fn add_difference_constraint(&mut self, src: VertId, dest: VertId, k: &Weight) -> bool {
        self.g.update_edge(src, *k, dest);
        if !self.repair_potential(src, dest) {
            return false;
        }
        close_over_edge(&mut self.g, src, dest);
        true
    }

    /// Apply final closure after bound updates.
    pub fn close_after_bound_updates(&mut self) {
        let mut scratch = ScratchSpace::new();
        let delta = close_after_assign(&mut scratch, &self.g, &pot_func(&self.potential), 0);
        self.apply_delta(&delta);
    }

    fn apply_delta(&mut self, delta: &EdgeVector) {
        graph_ops::apply_delta(&mut self.g, delta);
    }

    fn close_after_assign_vertex(&mut self, v: VertId) {
        let mut scratch = ScratchSpace::new();
        let sg = SubGraph::new(&self.g, 0);
        let delta = close_after_assign(&mut scratch, &sg, &pot_func(&self.potential), v);
        self.apply_delta(&delta);
    }

    /// Assign a fresh vertex with difference constraints and optional bounds.
    ///
    /// Returns the new `VertId`.
    /// - `diffs_from`: edges `new_vert → dest` with given weight
    /// - `diffs_to`: edges `src → new_vert` with given weight
    /// - `lb_edge`/`ub_edge` are raw edge weights
    pub fn assign_vertex(
        &mut self,
        potential_value: &Weight,
        diffs_from: &[(VertId, Weight)],
        diffs_to: &[(VertId, Weight)],
        lb_edge: Option<&Weight>,
        ub_edge: Option<&Weight>,
    ) -> VertId {
        let vert = self.new_vertex();
        self.potential[vert as usize] = *potential_value;

        let mut delta = Vec::with_capacity(diffs_from.len() + diffs_to.len());
        for (dest, w) in diffs_from {
            delta.push((vert, *dest, *w));
        }
        for (src, w) in diffs_to {
            delta.push((*src, vert, *w));
        }
        self.apply_delta(&delta);
        self.close_after_assign_vertex(vert);

        if let Some(lb) = lb_edge {
            self.g.update_edge(vert, *lb, 0);
        }
        if let Some(ub) = ub_edge {
            self.g.update_edge(0, *ub, vert);
        }
        vert
    }

    pub fn potential_at(&self, v: VertId) -> Weight {
        self.potential[v as usize]
    }

    pub fn potential_at_zero(&self) -> Weight {
        self.potential[0]
    }

    // =========================================================================
    // Size and edge accessors
    // =========================================================================

    pub fn graph_size(&self) -> usize {
        self.g.size()
    }

    #[cfg(test)]
    pub fn num_edges(&self) -> usize {
        self.g.num_edges()
    }

    pub fn vertex_has_edges(&self, v: VertId) -> bool {
        self.g.succs_len(v) > 0 || self.g.preds_len(v) > 0
    }

    /// Get all vertices with no edges (excluding vertex 0).
    pub fn get_disconnected_vertices(&self) -> Vec<VertId> {
        self.g
            .verts()
            .filter(|&v| v != 0 && !self.vertex_has_edges(v))
            .collect()
    }

    /// Strengthen a bound and propagate to neighboring edges.
    ///
    /// Returns false if infeasible.
    pub fn strengthen_bound(&mut self, v: VertId, side: Side, bound_value: &Weight) -> bool {
        // One scratch space for every repair_potential call in this method: going
        // through the self.repair_potential wrapper (a fresh ScratchSpace per call)
        // would reallocate it on every predecessor/successor.
        let mut scratch = ScratchSpace::new();
        match side {
            Side::Left => {
                let edge_weight = -bound_value;
                let w = self.g.lookup(v, 0);
                if w.is_none_or(|w| edge_weight >= *w) {
                    return true;
                }
                self.g.set_edge(v, edge_weight, 0);
                if !graph_ops::repair_potential(&mut scratch, &self.g, &mut self.potential, v, 0) {
                    return false;
                }
                // Propagate to predecessors
                let preds: Vec<(VertId, Weight)> = self
                    .g
                    .e_preds(v)
                    .filter(|e| e.vert != 0)
                    .map(|e| (e.vert, e.val))
                    .collect();
                for (pred, pred_val) in preds {
                    let Some(derived) = derived_weight(pred_val + edge_weight) else {
                        continue;
                    };
                    self.g.update_edge(pred, derived, 0);
                    if !graph_ops::repair_potential(
                        &mut scratch,
                        &self.g,
                        &mut self.potential,
                        pred,
                        0,
                    ) {
                        return false;
                    }
                }
            }
            Side::Right => {
                let w = self.g.lookup(0, v);
                if w.is_none_or(|w| *bound_value >= *w) {
                    return true;
                }
                self.g.set_edge(0, *bound_value, v);
                if !graph_ops::repair_potential(&mut scratch, &self.g, &mut self.potential, 0, v) {
                    return false;
                }
                // Propagate to successors
                let succs: Vec<(VertId, Weight)> = self
                    .g
                    .e_succs(v)
                    .filter(|e| e.vert != 0)
                    .map(|e| (e.vert, e.val))
                    .collect();
                for (succ, succ_val) in succs {
                    let Some(derived) = derived_weight(succ_val + bound_value) else {
                        continue;
                    };
                    self.g.update_edge(0, derived, succ);
                    if !graph_ops::repair_potential(
                        &mut scratch,
                        &self.g,
                        &mut self.potential,
                        0,
                        succ,
                    ) {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Normalize: run closure on unstable vertices.
    ///
    /// WARNING: Known bug — eager normalization defeats widening convergence.
    pub fn normalize(&mut self) {
        if self.unstable.is_empty() {
            return;
        }

        let mut scratch = ScratchSpace::new();

        let sg = SubGraph::new(&self.g, 0);
        let delta_widen = close_after_widen(
            &mut scratch,
            &sg,
            &pot_func(&self.potential),
            &self.unstable,
        );
        self.apply_delta(&delta_widen);

        let delta_assign = close_after_assign(&mut scratch, &self.g, &pot_func(&self.potential), 0);
        self.apply_delta(&delta_assign);

        self.unstable.clear();
    }

    // =========================================================================
    // Static lattice operations
    // =========================================================================

    /// Check if `left` is subsumed by `right` under the given permutation.
    pub fn is_subsumed_by(left: &SplitDBM, right: &SplitDBM, perm: &[VertId]) -> bool {
        let g = &left.g;
        let og = &right.g;

        for ox in og.verts() {
            if og.succs_len(ox) == 0 {
                continue;
            }

            let x = perm[ox as usize];
            for e in og.e_succs(ox) {
                let oy = e.vert;
                let y = perm[oy as usize];
                let ow = e.val;

                if let Some(w) = g.lookup(x, y)
                    && *w <= ow
                {
                    continue;
                }

                if let Some(wx) = g.lookup(x, 0)
                    && let Some(wy) = g.lookup(0, y)
                    && wx + wy <= ow
                {
                    continue;
                }
                return false;
            }
        }
        true
    }

    /// Join two aligned SplitDBMs.
    pub fn join(aligned: &AlignedPair) -> SplitDBM {
        let perm_x = &aligned.left_perm;
        let perm_y = &aligned.right_perm;
        let left = aligned.left;
        let right = aligned.right;
        let sz = aligned.size();

        // Build potentials for aligned vertices
        let mut pot_left: Vec<Weight> = Vec::with_capacity(sz);
        let mut pot_right: Vec<Weight> = Vec::with_capacity(sz);
        for i in 0..sz {
            pot_left.push(left.potential[perm_x[i] as usize] - left.potential[0]);
            pot_right.push(right.potential[perm_y[i] as usize] - right.potential[0]);
        }
        pot_left[0] = Number::from(0);
        pot_right[0] = Number::from(0);

        // Build aligned views
        let gx = GraphPerm::new(perm_x, &left.g);
        let gy = GraphPerm::new(perm_y, &right.g);

        // Compute and close deferred relations for each side
        let mut scratch = ScratchSpace::new();

        let g_deferred_right = compute_deferred(&gx, &gy, sz);
        let g_closed_left = close_deferred(&mut scratch, &gx, &g_deferred_right, &pot_left);

        let g_deferred_left = compute_deferred(&gy, &gx, sz);
        let g_closed_right = close_deferred(&mut scratch, &gy, &g_deferred_left, &pot_right);

        // Syntactic join of the closed graphs
        let mut result_g = graph_join(&g_closed_left, &g_closed_right);

        // Reapply missing independent relations
        let mut lb_up = Vec::new();
        let mut lb_down = Vec::new();
        let mut ub_up = Vec::new();
        let mut ub_down = Vec::new();

        for v in gx.verts() {
            if v == 0 {
                continue;
            }
            if let (Some(wx), Some(wy)) = (gx.lookup(0, v), gy.lookup(0, v)) {
                if wx < wy {
                    ub_up.push(v);
                }
                if wy < wx {
                    ub_down.push(v);
                }
            }
            if let (Some(wx), Some(wy)) = (gx.lookup(v, 0), gy.lookup(v, 0)) {
                if wx < wy {
                    lb_down.push(v);
                }
                if wy < wx {
                    lb_up.push(v);
                }
            }
        }

        // Reapply independent relations via vertex 0 for each (lb, ub) pair.
        let apply_lb_ub = |sources: &[VertId], dests: &[VertId], result: &mut Graph| {
            for &s in sources {
                let left_lb = gx.edge_val(s, 0);
                let right_lb = gy.edge_val(s, 0);
                for &d in dests {
                    if s != d {
                        let left_val = left_lb + gx.edge_val(0, d);
                        let right_val = right_lb + gy.edge_val(0, d);
                        if let Some(w) = derived_weight(std::cmp::max(left_val, right_val)) {
                            result.update_edge(s, w, d);
                        }
                    }
                }
            }
        };
        apply_lb_ub(&lb_up, &ub_up, &mut result_g);
        apply_lb_ub(&lb_down, &ub_down, &mut result_g);

        SplitDBM {
            g: result_g,
            potential: pot_left,
            unstable: VertSet::new(),
        }
    }

    /// Widen two aligned SplitDBMs.
    pub fn widen(aligned: &AlignedPair) -> SplitDBM {
        let perm_left = &aligned.left_perm;
        let perm_right = &aligned.right_perm;
        let left = aligned.left;
        let right = aligned.right;
        let sz = aligned.size();

        // Build potentials from left
        let mut result_pot: Vec<Weight> = perm_left
            .iter()
            .take(sz)
            .map(|&p| left.potential[p as usize] - left.potential[0])
            .collect();
        result_pot[0] = Number::from(0);

        let gx = GraphPerm::new(perm_left, &left.g);
        let gy = GraphPerm::new(perm_right, &right.g);

        let mut result_unstable = left.unstable.clone();
        let result_g = graph_widen(&gx, &gy, &mut result_unstable);

        SplitDBM::from_parts(result_g, result_pot, result_unstable)
    }

    /// Meet two aligned SplitDBMs. Returns `None` if infeasible.
    pub fn meet(aligned: &mut AlignedPair) -> Option<SplitDBM> {
        let perm_left = &aligned.left_perm;
        let perm_right = &aligned.right_perm;
        let left = aligned.left;
        let right = aligned.right;

        let gx = GraphPerm::new(perm_left, &left.g);
        let gy = GraphPerm::new(perm_right, &right.g);

        let (mut result_g, is_closed) = graph_meet(&gx, &gy);

        let mut scratch = ScratchSpace::new();
        let result_pot = &mut aligned.initial_potentials;
        let feasible = select_potentials(&mut scratch, &result_g, result_pot);
        if !feasible {
            return None;
        }

        if !is_closed {
            let sg = SubGraph::new(&result_g, 0);
            let delta_meet = close_after_meet(&mut scratch, &sg, &pot_func(result_pot), &gx, &gy);
            graph_ops::apply_delta(&mut result_g, &delta_meet);

            let delta_assign =
                close_after_assign(&mut scratch, &result_g, &pot_func(result_pot), 0);
            graph_ops::apply_delta(&mut result_g, &delta_assign);
        }

        Some(SplitDBM {
            g: result_g,
            potential: std::mem::take(result_pot),
            unstable: VertSet::new(),
        })
    }
}

impl Default for SplitDBM {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for SplitDBM {
    fn clone(&self) -> Self {
        SplitDBM {
            g: self.g.clone(),
            potential: self.potential.clone(),
            unstable: self.unstable.clone(),
        }
    }
}

// =============================================================================
// AlignedPair
// =============================================================================

/// Two SplitDBMs viewed in a common vertex space for binary operations.
pub struct AlignedPair<'a> {
    pub left: &'a SplitDBM,
    pub right: &'a SplitDBM,
    pub left_perm: Vec<VertId>,
    pub right_perm: Vec<VertId>,
    pub initial_potentials: Vec<Weight>,
}

impl<'a> AlignedPair<'a> {
    pub fn size(&self) -> usize {
        self.left_perm.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arith::extended_number::ExtendedNumber;
    use crate::arith::number::Number;

    fn w(n: i64) -> Weight {
        Number::from(n)
    }

    #[test]
    fn test_new_is_top() {
        let dbm = SplitDBM::new();
        assert!(dbm.is_top());
        assert_eq!(dbm.graph_size(), 1);
        assert_eq!(dbm.num_edges(), 0);
    }

    #[test]
    fn test_set_get_bound_right() {
        let mut dbm = SplitDBM::new();
        let v = dbm.new_vertex();
        dbm.set_bound(v, Side::Right, &w(10));

        assert_eq!(dbm.get_bound(v, Side::Right), ExtendedNumber::Finite(w(10)));
    }

    #[test]
    fn test_set_get_bound_left() {
        let mut dbm = SplitDBM::new();
        let v = dbm.new_vertex();
        dbm.set_bound(v, Side::Left, &w(-5));

        assert_eq!(dbm.get_bound(v, Side::Left), ExtendedNumber::Finite(w(-5)));
    }

    #[test]
    fn test_no_bound_is_infinite() {
        let mut dbm = SplitDBM::new();
        let v = dbm.new_vertex();
        assert_eq!(dbm.get_bound(v, Side::Left), ExtendedNumber::MinusInfinity);
        assert_eq!(dbm.get_bound(v, Side::Right), ExtendedNumber::PlusInfinity);
    }

    #[test]
    fn test_update_bound_if_tighter() {
        let mut dbm = SplitDBM::new();
        let v = dbm.new_vertex();

        // Set upper bound to 10
        assert!(dbm.update_bound_if_tighter(v, Side::Right, &w(10)));
        assert_eq!(dbm.get_bound(v, Side::Right), ExtendedNumber::Finite(w(10)));

        // Tighten to 5
        assert!(dbm.update_bound_if_tighter(v, Side::Right, &w(5)));
        assert_eq!(dbm.get_bound(v, Side::Right), ExtendedNumber::Finite(w(5)));

        // Try to loosen to 20 — should not change
        assert!(dbm.update_bound_if_tighter(v, Side::Right, &w(20)));
        assert_eq!(dbm.get_bound(v, Side::Right), ExtendedNumber::Finite(w(5)));
    }

    #[test]
    fn test_add_difference_constraint() {
        let mut dbm = SplitDBM::new();
        let v1 = dbm.new_vertex();
        let v2 = dbm.new_vertex();

        // v2 - v1 <= 3
        assert!(dbm.add_difference_constraint(v1, v2, &w(3)));

        // Check the edge exists in the graph
        assert!(dbm.graph().elem(v1, v2));
    }

    #[test]
    fn test_forget_vertex() {
        let mut dbm = SplitDBM::new();
        let v1 = dbm.new_vertex();
        dbm.set_bound(v1, Side::Right, &w(10));

        dbm.forget(v1);
        // After forget, vertex should have no edges
        assert!(!dbm.vertex_has_edges(v1));
    }

    #[test]
    fn test_disconnected_vertices() {
        let mut dbm = SplitDBM::new();
        let v1 = dbm.new_vertex();
        let v2 = dbm.new_vertex();
        dbm.set_bound(v1, Side::Right, &w(10));
        // v2 has no edges

        let disc = dbm.get_disconnected_vertices();
        assert!(disc.contains(&v2));
        assert!(!disc.contains(&v1));
    }

    #[test]
    fn test_join_identity() {
        // Join of a DBM with itself should give the same DBM
        let mut dbm = SplitDBM::new();
        let v = dbm.new_vertex();
        dbm.set_bound(v, Side::Right, &w(10));
        dbm.set_bound(v, Side::Left, &w(-5));

        // Identity permutation: perm[0]=0, perm[1]=1
        let perm = vec![0u16, 1u16];
        let initial_pot = vec![w(0), w(0)];
        let aligned = AlignedPair {
            left: &dbm,
            right: &dbm,
            left_perm: perm.clone(),
            right_perm: perm,
            initial_potentials: initial_pot,
        };

        let result = SplitDBM::join(&aligned);
        // Upper bound should remain 10
        assert_eq!(
            result.get_bound(1, Side::Right),
            ExtendedNumber::Finite(w(10))
        );
        // Lower bound should remain -5
        assert_eq!(
            result.get_bound(1, Side::Left),
            ExtendedNumber::Finite(w(-5))
        );
    }

    #[test]
    fn test_widen_basic() {
        let mut dbm1 = SplitDBM::new();
        let v1 = dbm1.new_vertex();
        dbm1.set_bound(v1, Side::Right, &w(10));
        dbm1.set_bound(v1, Side::Left, &w(0));

        let mut dbm2 = SplitDBM::new();
        let v2 = dbm2.new_vertex();
        dbm2.set_bound(v2, Side::Right, &w(5));
        dbm2.set_bound(v2, Side::Left, &w(0));

        let perm = vec![0u16, 1u16];
        let initial_pot = vec![w(0), w(0)];
        let aligned = AlignedPair {
            left: &dbm1,
            right: &dbm2,
            left_perm: perm.clone(),
            right_perm: perm,
            initial_potentials: initial_pot,
        };

        let result = SplitDBM::widen(&aligned);
        // Widen keeps left edges where right <= left
        // Upper bound: right=5, left=10 → 5 <= 10, keep left=10
        assert_eq!(
            result.get_bound(1, Side::Right),
            ExtendedNumber::Finite(w(10))
        );
    }

    #[test]
    fn test_meet_basic() {
        let mut dbm1 = SplitDBM::new();
        let v1 = dbm1.new_vertex();
        dbm1.set_bound(v1, Side::Right, &w(10));

        let mut dbm2 = SplitDBM::new();
        let v2 = dbm2.new_vertex();
        dbm2.set_bound(v2, Side::Right, &w(5));

        let perm = vec![0u16, 1u16];
        let initial_pot = vec![w(0), w(0)];
        let mut aligned = AlignedPair {
            left: &dbm1,
            right: &dbm2,
            left_perm: perm.clone(),
            right_perm: perm,
            initial_potentials: initial_pot,
        };

        let result = SplitDBM::meet(&mut aligned).expect("should be feasible");
        // Meet takes min: min(10, 5) = 5
        assert_eq!(
            result.get_bound(1, Side::Right),
            ExtendedNumber::Finite(w(5))
        );
    }

    #[test]
    fn test_subsumption() {
        // left: v <= 5; right: v <= 10
        // left is subsumed by right (left is tighter)
        let mut left = SplitDBM::new();
        let vl = left.new_vertex();
        left.set_bound(vl, Side::Right, &w(5));

        let mut right = SplitDBM::new();
        let vr = right.new_vertex();
        right.set_bound(vr, Side::Right, &w(10));

        let perm = vec![0u16, 1u16];
        assert!(SplitDBM::is_subsumed_by(&left, &right, &perm));
        assert!(!SplitDBM::is_subsumed_by(&right, &left, &perm));
    }

    #[test]
    fn test_assign_vertex() {
        let mut dbm = SplitDBM::new();
        let v1 = dbm.new_vertex();
        dbm.set_bound(v1, Side::Right, &w(10));

        // Assign v2 = v1 + 3 → diff constraint v2 - v1 <= 3, v1 - v2 <= -3
        let pot = dbm.potential_at(v1) + w(3);
        let v2 = dbm.assign_vertex(
            &pot,
            &[(v1, w(3))],  // v2 → v1 with weight 3 means v1 - v2 >= -3
            &[(v1, w(-3))], // v1 → v2 with weight -3 means v2 - v1 <= -3
            None,
            None,
        );

        assert!(dbm.graph().elem(v2, v1));
        assert!(dbm.graph().elem(v1, v2));
    }

    #[test]
    fn test_strengthen_bound() {
        let mut dbm = SplitDBM::new();
        let v = dbm.new_vertex();
        dbm.set_bound(v, Side::Right, &w(10));

        // Strengthen to 5
        assert!(dbm.strengthen_bound(v, Side::Right, &w(5)));
        assert_eq!(dbm.get_bound(v, Side::Right), ExtendedNumber::Finite(w(5)));
    }

    #[test]
    fn test_closure_through_vertex_zero() {
        // Prove that add_difference_constraint does NOT tighten edges
        // via paths through vertex 0 (the zone-closure gap).
        //
        // Setup:
        //   v1 is a singleton {100}: edges v1→0 = -100, 0→v1 = 100
        //   v2 is a singleton {5}:   edges v2→0 = -5,   0→v2 = 5
        //
        // We then add the loose constraint v2 - v1 <= -1 (edge v1→v2 = -1).
        //
        // The path v1→0→v2 has weight -100 + 5 = -95, which is much tighter
        // than the direct edge weight of -1. A full closure would set
        // edge(v1, v2) = min(-1, -95) = -95.
        //
        // However, close_over_edge skips vertex 0 in its predecessor/successor
        // enumeration, so the edge stays at -1.

        let mut dbm = SplitDBM::new();
        let v1 = dbm.new_vertex();
        let v2 = dbm.new_vertex();

        // v1 = 100 (singleton): lower bound = 100, upper bound = 100
        // set_bound(Left, -100) stores edge v1→0 = -(-100) = 100... wait,
        // set_bound stores -bound_value for Left. We want v1→0 = -100.
        // set_bound(v, Left, &val) sets edge v→0 = -val. So val = 100
        // means edge v1→0 = -100. That means lower bound = -(-100) = 100.
        dbm.set_bound(v1, Side::Left, &w(100));
        dbm.set_bound(v1, Side::Right, &w(100));

        // v2 = 5 (singleton): lower bound = 5, upper bound = 5
        dbm.set_bound(v2, Side::Left, &w(5));
        dbm.set_bound(v2, Side::Right, &w(5));

        // Verify the raw edges are what we expect
        assert_eq!(dbm.graph().edge_val(v1, 0), w(-100)); // v1→0
        assert_eq!(dbm.graph().edge_val(0, v1), w(100)); // 0→v1
        assert_eq!(dbm.graph().edge_val(v2, 0), w(-5)); // v2→0
        assert_eq!(dbm.graph().edge_val(0, v2), w(5)); // 0→v2

        // Add loose difference constraint: v2 - v1 <= -1 (edge v1→v2 = -1)
        assert!(dbm.add_difference_constraint(v1, v2, &w(-1)));

        // close_over_edge alone does NOT tighten through vertex 0.
        // close_after_bound_updates (called by add_linear_leq) does.
        dbm.close_after_bound_updates();

        // The path v1→0→v2 has weight -100 + 5 = -95.
        // Full closure would tighten edge(v1, v2) from -1 to -95.
        let edge_v1_v2 = dbm.graph().edge_val(v1, v2);

        // BUG: edge stays at -1 because no SplitDBM closure operation
        // computes paths between non-zero vertices through vertex 0.
        // The tight value (-95 via v1→0→v2 = -100+5) is never derived
        // at this level. In C++, tightening happens at a higher level
        // (likely assign_vertex or a ZoneDomain-level operation).
        assert_eq!(
            edge_v1_v2,
            w(-1),
            "edge v1→v2 stays at -1 (SplitDBM closure gap — \
             see INVESTIGATION.md)"
        );
    }

    /// Meet must not spuriously report bottom on a satisfiable cross-SCC system.
    ///
    /// Vertices: 0 (special zero vertex), 1 = x, 2 = y, 3 = z.
    /// - Left graph:  `x == y`      → edges 1→2 : 0 (y - x <= 0) and 2→1 : 0 (x - y <= 0)
    /// - Right graph: `x - z <= -10` → edge 3→1 : -10
    ///
    /// The conjunction `{x == y, x <= z - 10}` is satisfiable, so the meet must
    /// not be bottom. Processing SCCs out of topological order in
    /// `select_potentials` lets a cross-SCC edge relaxation be misread as a
    /// negative cycle, spuriously bottoming the meet.
    #[test]
    fn test_meet_does_not_spuriously_bottom_on_cross_scc_system() {
        let mut lg = Graph::new();
        lg.grow_to(4);
        lg.add_edge(1, w(0), 2);
        lg.add_edge(2, w(0), 1);

        let mut rg = Graph::new();
        rg.grow_to(4);
        rg.add_edge(3, w(-10), 1);

        let pot = vec![w(0); 4];

        let left = SplitDBM::from_parts(lg, pot.clone(), VertSet::new());
        let right = SplitDBM::from_parts(rg, pot.clone(), VertSet::new());

        let mut aligned = AlignedPair {
            left: &left,
            right: &right,
            left_perm: vec![0, 1, 2, 3],
            right_perm: vec![0, 1, 2, 3],
            initial_potentials: pot,
        };

        let result = SplitDBM::meet(&mut aligned).expect("meet must not be bottom");

        // The meet must retain both operands' relations and derive the
        // transitive bound.
        let g = result.graph();
        assert!(g.elem(1, 2));
        assert_eq!(g.edge_val(1, 2), w(0)); // y - x <= 0
        assert!(g.elem(2, 1));
        assert_eq!(g.edge_val(2, 1), w(0)); // x - y <= 0
        assert!(g.elem(3, 1));
        assert_eq!(g.edge_val(3, 1), w(-10)); // x - z <= -10
        assert!(g.elem(3, 2));
        assert_eq!(g.edge_val(3, 2), w(-10)); // y - z <= -10 (derived from x == y)

        // The stored potentials must be a globally valid model: for every edge
        // s→d, potential[d] <= potential[s] + w(s,d). Downstream reduced-cost
        // closure (chromatic Dijkstra) is only correct when this holds. An
        // invalid potential model here is a latent soundness hole even when
        // this meet's result is right.
        for s in g.verts() {
            for e in g.e_succs(s) {
                assert!(
                    result.potential_at(e.vert) <= result.potential_at(s) + e.val,
                    "potential model violated on edge {s}→{}",
                    e.vert
                );
            }
        }
    }

    /// The closure must follow paths whose edges alternate between the operands.
    #[test]
    fn meet_closes_over_alternating_paths() {
        // Left only: 1->2, 3->4 and 3->5. Right only: 2->3. Both: 4->5. Each operand is closed.
        let build = |edges: &[(VertId, i64, VertId)]| {
            let mut dbm = SplitDBM::new();
            for _ in 0..5 {
                dbm.new_vertex();
            }
            for &(src, weight, dest) in edges {
                dbm.g.add_edge(src, w(weight), dest);
            }
            dbm
        };
        let left = build(&[(1, 1, 2), (3, 1, 4), (4, 1, 5), (3, 2, 5)]);
        let right = build(&[(2, 1, 3), (4, 1, 5)]);
        let identity: Vec<VertId> = (0..6).collect();
        let mut aligned = AlignedPair {
            left: &left,
            right: &right,
            left_perm: identity.clone(),
            right_perm: identity,
            initial_potentials: vec![w(0); 6],
        };
        let result = SplitDBM::meet(&mut aligned).expect("should be feasible");

        // The chain 1 -> 2 -> 3 -> 4 -> 5 of unit weights: s -> d has weight d - s for s < d.
        for s in 1..=5 {
            for d in 1..=5 {
                let expected = (s < d).then(|| w(i64::from(d) - i64::from(s)));
                assert_eq!(result.graph().lookup(s, d), expected.as_ref(), "{s} -> {d}");
            }
        }
    }

    /// Closure adds weights up, and a program can feed each sum into the next one.
    #[test]
    fn closure_keeps_derived_weights_in_range() {
        let step = Number::from(1i128 << 64);
        for negative in [false, true] {
            let mut dbm = SplitDBM::new();
            let chain: Vec<VertId> = (0..4).map(|_| dbm.new_vertex()).collect();
            let weight = if negative { -step } else { step };
            for pair in chain.windows(2) {
                assert!(dbm.add_difference_constraint(pair[0], pair[1], &weight));
            }
            // A sum of 2^65 or more is not stored, and a sum below -2^65 is stored as -2^65.
            let expected = negative.then(|| Number::from(-(1i128 << 65)));
            for (s, d) in [(0, 2), (1, 3), (0, 3)] {
                assert_eq!(dbm.graph().lookup(chain[s], chain[d]), expected.as_ref());
            }
        }
    }
}
