// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Split Difference Bound Matrix — sparse weighted-graph representation of
//! difference constraints for abstract interpretation.

pub mod graph;
pub mod graph_ops;
pub mod graph_views;
pub mod heap;
pub mod split_dbm;

use crate::arith::number::Number;

/// DBM edge weight — unbounded mathematical integer.
pub type Weight = Number;

/// Closure and join derive edges by adding up the weights of other edges, and the analyzed
/// program can feed each sum into the next one (a join turns a bound into a relation of the same
/// width, and closing the next comparison adds that relation to the same bound), so without a
/// limit the weights double until the checked arithmetic overflows. The variables stand for
/// 64-bit values, and two 64-bit values, signed or unsigned, are less than 2^65 apart.
const DERIVED_WEIGHT_LIMIT: i128 = 1 << 65;

/// The weight to store for an edge derived as a sum of other weights, or nothing if the edge is
/// not worth storing.
///
/// A weight of 2^65 or more holds for all 64-bit values. A weight below -2^65 holds for none, and
/// neither does -2^65. Dropping an edge and raising its weight only weaken the constraints (and
/// keep the potentials a valid model), so this is sound for any values.
pub fn derived_weight(sum: Weight) -> Option<Weight> {
    let limit = Weight::from(DERIVED_WEIGHT_LIMIT);
    if sum >= limit {
        return None;
    }
    Some(std::cmp::max(sum, -limit))
}

/// Vertex identifier in the graph.
pub type VertId = u16;

/// Set of vertex identifiers.
pub type VertSet = std::collections::HashSet<VertId>;
