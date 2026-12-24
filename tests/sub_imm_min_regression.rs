// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! `dst -= 0x80000000` (an immediate that, sign-extended, equals i32::MIN)
//! is an ordinary, unmarshal-accepted encoding. Its negation, 2^31, does not
//! fit in an i32, so the transformer negates the immediate in 64 bits and
//! the program verifies with the exact result.

mod common;

use common::analyze_asm;
use prevail::crab::interval::Interval;
use prevail::verify::Analysis;

fn assert_exits_with(analysis: &Analysis, expected: i64) {
    let error = analysis.result.find_first_error();
    assert!(analysis.passed(), "not verified: {error:?}");
    assert_eq!(analysis.result.exit_value, Interval::from_i64(expected));
}

/// `sub` (ALU64) with an immediate that sign-extends to i32::MIN.
#[test]
fn sub64_immediate_i32_min_verifies() {
    let analysis = analyze_asm("mov %r0, 0\nsub %r0, 0x80000000\nexit\n");
    assert_exits_with(&analysis, 0x8000_0000);
}

/// `sub32` (ALU) with the same immediate.
#[test]
fn sub32_immediate_i32_min_verifies() {
    let analysis = analyze_asm("mov32 %r0, 0\nsub32 %r0, 0x80000000\nexit\n");
    assert_exits_with(&analysis, 0x8000_0000);
}

/// A `sub` immediate one away from the i32::MIN edge.
#[test]
fn sub64_immediate_near_i32_min_verifies() {
    let analysis = analyze_asm("mov %r0, 0\nsub %r0, 0x7fffffff\nexit\n");
    assert_exits_with(&analysis, -0x7fff_ffff);
}
