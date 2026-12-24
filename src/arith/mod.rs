// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! The numbers that the analysis computes with, which appear as the bounds of an
//! [`Interval`](crate::crab::interval::Interval).

pub(crate) mod extended_number;
pub(crate) mod linear_constraint;
pub(crate) mod linear_expression;
pub(crate) mod number;
pub(crate) mod variable;

pub use extended_number::ExtendedNumber;
pub use number::Number;
