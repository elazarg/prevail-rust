// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Integration tests for failure slicing.
//!
//! Ports `src/test/test_failure_slice.cpp`.

mod common;

use common::{analyze_loaded, load_program};
use prevail::ir::syntax::{Instruction, Reg};
use prevail::result::{FailureSlice, SliceParams};
use prevail::spec::config::{EbpfVerifierOptions, VerbosityOptions};
use prevail::verify::Analysis;

/// The options that slices need: the dependencies of each instruction are collected.
fn slicing_options() -> EbpfVerifierOptions {
    EbpfVerifierOptions {
        verbosity_opts: VerbosityOptions {
            collect_instruction_deps: true,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn analyze_with_deps(sample: &str, section: &str) -> Analysis<'static> {
    analyze_loaded(load_program(sample, section), slicing_options())
}

/// Analyze a sample written for a context of its own, which no Linux program type has: as on a
/// platform that runs context accesses as written, where a context without a layout is memory and
/// loads from it yield numbers. On Linux itself such a program is rejected at its first load from
/// the context.
fn analyze_with_own_context(sample: &str, section: &str) -> Analysis<'static> {
    let mut program = load_program(sample, section);
    program.info.runs_ctx_access_as_written = true;
    program.info.program_type.ctx_layout = None;
    analyze_loaded(program, slicing_options())
}

fn slices(analysis: &mut Analysis) -> Vec<FailureSlice> {
    analysis.failure_slices(SliceParams::default())
}

/// Print each instruction on its own, as `--failure-slice` does by default.
const UNSIMPLIFIED: VerbosityOptions = VerbosityOptions {
    simplify: false,
    print_invariants: false,
    print_failures: false,
    print_line_info: false,
    dump_btf_types_json: false,
    collect_instruction_deps: false,
    compact_slice: false,
};

// ============================================================================
// Integration tests
// ============================================================================

#[test]
fn failure_slice_badmapptr() {
    let sample = "build/badmapptr.o";
    let slices = slices(&mut analyze_with_deps(sample, "test"));

    assert_eq!(slices.len(), 1);
    assert_eq!(slices[0].relevance.len(), 2);
    assert!(slices[0].relevance.contains_key(&slices[0].failing_label));

    // The failure is about r1 type
    let failing_rel = &slices[0].relevance[&slices[0].failing_label];
    assert_eq!(failing_rel.registers.len(), 1);
    assert!(failing_rel.registers.contains(&Reg { v: 1 }));
}

#[test]
fn failure_slice_exposeptr() {
    let sample = "build/exposeptr.o";
    let slices = slices(&mut analyze_with_deps(sample, ".text"));

    assert_eq!(slices.len(), 1);
    assert!(!slices[0].relevance.is_empty());

    let failing_rel = &slices[0].relevance[&slices[0].failing_label];
    assert!(!failing_rel.registers.is_empty());
}

#[test]
fn failure_slice_nullmapref() {
    let sample = "build/nullmapref.o";
    let slices = slices(&mut analyze_with_deps(sample, "test"));

    assert!(!slices.is_empty());
    assert!(!slices[0].relevance.is_empty());
}

#[test]
fn passing_program_no_slices() {
    let sample = "build/stackok.o";
    let mut analysis = analyze_with_deps(sample, ".text");

    assert!(analysis.passed());
    assert!(slices(&mut analysis).is_empty());
}

#[test]
fn print_failure_slices_structured_output() {
    let sample = "build/badmapptr.o";
    let mut analysis = analyze_with_deps(sample, "test");
    let slices = slices(&mut analysis);

    let mut output = Vec::new();
    prevail::printing::print_failure_slices(
        &mut output,
        &analysis.program,
        analysis.info(),
        &UNSIMPLIFIED,
        &analysis.result,
        &analysis.registry,
        &slices,
    )
    .unwrap();

    let output_str = String::from_utf8(output).unwrap();

    assert!(output_str.contains("[ERROR]"), "Missing [ERROR] section");
    assert!(
        output_str.contains("[LOCATION]"),
        "Missing [LOCATION] section"
    );
    assert!(
        output_str.contains("[RELEVANT REGISTERS]"),
        "Missing [RELEVANT REGISTERS] section"
    );
    assert!(
        output_str.contains("[SLICE SIZE]"),
        "Missing [SLICE SIZE] section"
    );
    assert!(
        output_str.contains("[CAUSAL TRACE]"),
        "Missing [CAUSAL TRACE] section"
    );
}

#[test]
fn assume_guard_registers_in_slice() {
    let sample = "build/dependent_read.o";
    let mut analysis = analyze_with_deps(sample, "xdp");
    let slices = slices(&mut analysis);

    assert!(!slices.is_empty());
    let slice = &slices[0];
    assert!(!slice.relevance.is_empty());

    // Check that at least one Assume label is in the slice
    let mut found_assume_in_slice = false;
    for (label, relevance) in &slice.relevance {
        if matches!(
            analysis.program.instruction_at(label),
            Instruction::Assume(_)
        ) {
            found_assume_in_slice = true;
            assert!(!relevance.registers.is_empty());
            break;
        }
    }
    assert!(found_assume_in_slice);
}

#[test]
fn empty_seed_includes_failing_label() {
    let sample = "build/bounded_loop.o";
    let mut analysis = analyze_with_deps(sample, "test");
    let slices = slices(&mut analysis);
    if slices.is_empty() {
        // bounded_loop may pass verification depending on build
        eprintln!("SKIP: program passed verification (no failure slices)");
        return;
    }

    for slice in &slices {
        let labels = slice.impacted_labels();
        assert!(labels.contains(&slice.failing_label));
    }
}

/// loop.o contains two unrelated out-of-bounds stack accesses, one per loop. Its context is a struct
/// of its own.
#[test]
fn loop_reports_all_independent_failures() {
    let sample = "build/loop.o";
    let slices = slices(&mut analyze_with_own_context(sample, "test_md"));

    assert_eq!(slices.len(), 2);
    assert_ne!(slices[0].failing_label, slices[1].failing_label);
}

/// print_failure_slices renders a distinct section per slice, not just the first.
#[test]
fn print_failure_slices_renders_section_per_failure() {
    let sample = "build/loop.o";
    let mut analysis = analyze_with_own_context(sample, "test_md");
    let slices = slices(&mut analysis);
    assert_eq!(slices.len(), 2);

    let mut output = Vec::new();
    prevail::printing::print_failure_slices(
        &mut output,
        &analysis.program,
        analysis.info(),
        &UNSIMPLIFIED,
        &analysis.result,
        &analysis.registry,
        &slices,
    )
    .unwrap();
    let output_str = String::from_utf8(output).unwrap();

    assert!(output_str.contains("Failure Slice 1 of 2"));
    assert!(output_str.contains("Failure Slice 2 of 2"));
}
