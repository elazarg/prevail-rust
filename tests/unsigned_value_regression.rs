// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! A register has a signed and an unsigned value, and the unsigned one is never negative:
//! 64 set bits are -1 signed and 2^64 - 1 unsigned. Recording -1 for both makes `r > 5` look
//! false, and the code behind that branch, which the kernel does run, is not checked.

mod asm_analysis;

use asm_analysis::analyze_asm;

/// Sets r2 with `code`, then writes above the stack if r2 > 5 (unsigned).
fn is_bad_store_reached(code: &str) -> bool {
    let asm = format!("{code}mov %r0, 0\njgt %r2, 5, +1\nexit\nstdw [%r10+8], 0\nexit\n");
    analyze_asm(&asm).failed
}

#[test]
fn stored_negative_immediate_is_large_when_unsigned() {
    assert!(is_bad_store_reached(
        "stdw [%r10-8], -1\nldxdw %r2, [%r10-8]\n"
    ));
}

#[test]
fn byte_swap_that_sets_the_sign_bit_is_large_when_unsigned() {
    for swap in ["be64", "swap64"] {
        assert!(
            is_bad_store_reached(&format!("mov %r2, 0x80\n{swap} %r2\n")),
            "{swap}"
        );
    }
}

/// The operand of a swap may itself exceed the signed range, and is still known exactly.
#[test]
fn byte_swap_of_a_large_unsigned_value_is_exact() {
    for swap in ["be64", "swap64"] {
        // 0x8000000000000000 becomes 0x80, then 0x80 >> 5 is 4.
        let code = format!("lddw %r2, 0x8000000000000000\n{swap} %r2\nrsh %r2, 5\n");
        assert!(!is_bad_store_reached(&code), "{swap}");
    }
}

/// Without a value above 5 the store is dead code, so the tests above do test the values.
#[test]
fn small_value_does_not_reach_the_store() {
    assert!(!is_bad_store_reached("mov %r2, 5\n"));
}
