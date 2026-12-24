// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! What the integration tests share: where the upstream test data is, and how to analyze a sample
//! or a program given as assembly.
//!
//! An [`Analysis`] borrows what it was run with. The helpers here leak it, so that a test can hold
//! on to the analysis alone.

// Each test binary that includes this module uses a different subset, so what
// is dead varies by target and `#[expect]` cannot hold for all.
#![allow(dead_code)]

use prevail::elf_loader::read_elf_file;
use prevail::ir::assembler::bpf_assemble;
use prevail::linux::linux_platform::{LinuxPlatform, UNKNOWN_PROGRAM_TYPE_NAME};
use prevail::printing;
use prevail::spec::config::{EbpfVerifierOptions, VerbosityOptions};
use prevail::spec::ebpf_base::EbpfCtxDescriptor;
use prevail::spec::type_descriptors::{EbpfProgramType, ProgramInfo, RawProgram};
use prevail::verify::{Analysis, verify};

pub const UPSTREAM_TEST_DATA_DIR: &str = "tests/upstream/test-data";
pub const UPSTREAM_BPF_CONFORMANCE_TESTS_DIR: &str =
    "tests/upstream/external/bpf_conformance/tests";

pub fn upstream_test_data_path(file_name: &str) -> String {
    format!("{UPSTREAM_TEST_DATA_DIR}/{file_name}")
}

/// The path of a sample, given as `project/object.o`.
pub fn sample_path(sample: &str) -> String {
    format!("tests/upstream/ebpf-samples/{sample}")
}

pub static LINUX: LinuxPlatform = LinuxPlatform::new();

// ----------------------------------------------------------------------------
// Samples
// ----------------------------------------------------------------------------

/// Load the only program of a section.
pub fn load_program(sample: &str, section: &str) -> RawProgram {
    let options = EbpfVerifierOptions::default();
    let mut programs = read_elf_file(&sample_path(sample), section, "", &options, &LINUX)
        .unwrap_or_else(|e| panic!("failed to load {sample} {section}: {e}"));
    assert_eq!(programs.len(), 1, "programs in {sample} {section}");
    programs.remove(0)
}

/// Analyze the only program of a section.
pub fn analyze_sample(
    sample: &str,
    section: &str,
    options: EbpfVerifierOptions,
) -> Analysis<'static> {
    analyze_loaded(load_program(sample, section), options)
}

/// Analyze a program that must get as far as the analysis.
pub fn analyze_loaded(program: RawProgram, options: EbpfVerifierOptions) -> Analysis<'static> {
    let RawProgram { prog, info, .. } = program;
    let (info, options) = (Box::leak(Box::new(info)), Box::leak(Box::new(options)));
    verify(&prog, info, &LINUX, options).unwrap_or_else(|e| panic!("not analyzed: {e}"))
}

// ----------------------------------------------------------------------------
// Programs given as assembly
// ----------------------------------------------------------------------------

/// A 64-byte context with no packet pointers.
pub static TEST_CTX: EbpfCtxDescriptor = EbpfCtxDescriptor {
    size: 64,
    data: -1,
    end: -1,
    meta: -1,
};

/// A program with a context of its own, which is memory. It names no Linux program type: to the
/// Linux helper tables its type is unknown, so it may call what some program type may. It is granted
/// everything that a program type can be granted.
pub fn info_with_ctx(ctx_descriptor: &'static EbpfCtxDescriptor) -> ProgramInfo {
    ProgramInfo {
        program_type: EbpfProgramType {
            name: UNKNOWN_PROGRAM_TYPE_NAME.to_string(),
            ctx_descriptor: Some(ctx_descriptor),
            ctx_writable: true,
            legacy_packet_access: true,
            packet_writable: true,
            ..Default::default()
        },
        runs_ctx_access_as_written: true,
        ..Default::default()
    }
}

/// Assemble and analyze a program that must get as far as the analysis, under default options.
pub fn analyze_asm(asm: &str) -> Analysis<'static> {
    analyze_asm_with(asm, EbpfVerifierOptions::default())
}

pub fn analyze_asm_with(asm: &str, options: EbpfVerifierOptions) -> Analysis<'static> {
    let insts = bpf_assemble(asm).expect("assembly failed");
    let info = Box::leak(Box::new(info_with_ctx(&TEST_CTX)));
    verify(&insts, info, &LINUX, Box::leak(Box::new(options)))
        .unwrap_or_else(|e| panic!("not analyzed: {e}"))
}

// ----------------------------------------------------------------------------
// Output
// ----------------------------------------------------------------------------

/// The invariants of a program as `-v` prints them.
pub fn printed_invariants(analysis: &Analysis, verbosity: &VerbosityOptions) -> String {
    let mut out = Vec::new();
    printing::print_invariants(
        &mut out,
        &analysis.program,
        analysis.info(),
        verbosity,
        &analysis.result,
        &analysis.registry,
    )
    .expect("print_invariants failed");
    String::from_utf8(out).expect("non-UTF-8 output")
}
