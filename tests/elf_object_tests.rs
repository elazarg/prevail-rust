// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! What must hold of particular sample objects, beyond the verdict that `elf_verify_tests.rs`
//! checks: why they are refused, what `strict` changes, and what the loader made of their relocations.

mod common;

use common::{LINUX, analyze_sample, load_program, sample_path};
use prevail::elf_loader::{UnmarshalError, read_elf_file};
use prevail::platform::EbpfPlatform;
use prevail::spec::config::{EbpfRuntimeConfig, EbpfVerifierOptions};
use prevail::spec::type_descriptors::RawProgram;
use prevail::spec::vm_isa::{INST_CALL_BTF_HELPER, INST_OP_CALL};
use prevail::verify::{VerifyError, verify};

fn load(sample: &str, section: &str, function: &str) -> Result<Vec<RawProgram>, UnmarshalError> {
    let options = EbpfVerifierOptions::default();
    read_elf_file(&sample_path(sample), section, function, &options, &LINUX)
}

fn refusal(sample: &str, section: &str) -> VerifyError {
    let program = load_program(sample, section);
    let options = EbpfVerifierOptions::default();
    match verify(&program.prog, &program.info, &LINUX, &options) {
        Ok(_) => panic!("{sample} {section} was analyzed"),
        Err(refusal) => refusal,
    }
}

// ----------------------------------------------------------------------------
// Refusals
// ----------------------------------------------------------------------------

#[test]
fn an_object_that_does_not_exist_fails_to_load() {
    assert!(load("cilium/not-found.o", "2/1", "").is_err());
}

#[test]
fn a_section_that_does_not_exist_fails_to_load() {
    assert!(load("cilium/bpf_lxc.o", "not-found", "").is_err());
}

#[test]
fn a_symbol_table_with_a_bad_entry_size_fails_to_load() {
    assert!(load("invalid/badsymsize.o", "xdp_redirect_map", "").is_err());
}

/// The call is decoded. It is refused when the control-flow graph is built.
#[test]
fn an_unknown_helper_is_refused_after_decoding() {
    let refusal = refusal("build/wronghelper.o", "xdp");
    assert!(matches!(refusal, VerifyError::ControlFlow(_)), "{refusal}");
    assert!(
        refusal
            .to_string()
            .contains("rejected: helper function is unavailable on this platform"),
        "{refusal}"
    );
}

#[test]
fn half_an_lddw_is_refused_when_decoding() {
    let refusal = refusal("invalid/invalid-lddw.o", ".text");
    assert!(matches!(refusal, VerifyError::Unmarshal(_)), "{refusal}");
}

// ----------------------------------------------------------------------------
// Options
// ----------------------------------------------------------------------------

/// An index outside an array map makes the lookup return null, so it is an error only under
/// `strict`.
#[test]
fn strict_refuses_an_array_index_out_of_range() {
    let strict = EbpfVerifierOptions {
        runtime: EbpfRuntimeConfig {
            strict: true,
            ..Default::default()
        },
        ..Default::default()
    };
    for sample in ["build/mapoverflow.o", "build/mapunderflow.o"] {
        let lax = EbpfVerifierOptions::default();
        assert!(analyze_sample(sample, ".text", lax).passed(), "{sample}");
        assert!(
            !analyze_sample(sample, ".text", strict).passed(),
            "{sample}"
        );
    }
}

// ----------------------------------------------------------------------------
// Relocations
// ----------------------------------------------------------------------------

/// CO-RE relocations are parsed from the `.BTF.ext` core_relo subsection and applied to the programs
/// whose instructions they name.
#[test]
fn core_relocations_are_applied() {
    for (sample, section) in [
        ("cilium-examples/tcprtt_bpf_bpfel.o", "fentry/tcp_close"),
        ("cilium-examples/tcprtt_sockops_bpf_bpfel.o", "sockops"),
    ] {
        let program = load_program(sample, section);
        assert!(program.core_relocation_count > 0, "{sample} {section}");
    }
}

#[test]
fn a_call_of_a_ksym_function_becomes_a_call_by_btf_id() {
    let programs = load("cilium-ebpf/kfunc-kmod-el.elf", "tc", "call_kfunc").expect("load");
    assert_eq!(programs.len(), 1);
    let expected = LINUX
        .resolve_ksym_btf_id("bpf_testmod_test_mod_kfunc")
        .expect("the platform knows this symbol");
    let call = programs[0]
        .prog
        .iter()
        .find(|inst| inst.opcode == INST_OP_CALL)
        .expect("the program contains a call");
    assert_eq!(call.src_raw(), INST_CALL_BTF_HELPER);
    assert_eq!(call.offset, expected.module);
    assert_eq!(call.imm, expected.btf_id);
}

/// `.ksyms` may also hold variables, which are no functions to call.
#[test]
fn ksym_variables_do_not_prevent_loading() {
    let programs = load("cilium-ebpf/ksym-el.elf", "socket", "ksym_test").expect("load");
    assert_eq!(programs.len(), 1);
}
