// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Verifies every sample program. The programs, and what is expected of each, are read from
//! upstream's `test-data/elf_inventory.json`, so there is nothing to keep in step here: an upstream
//! bump brings new samples and changed expectations with it.
//!
//! Ports `src/test/test_verify_samples.cpp`. Each program is a test of its own, named
//! `project/object section function`, that can be selected as usual:
//!
//! ```text
//! cargo test --test elf_verify_tests -- cilium-core/bpf_host.o
//! ```

mod common;

use std::collections::BTreeMap;
use std::process::ExitCode;

use common::{LINUX, sample_path, upstream_test_data_path};
use libtest_mimic::{Arguments, Failed, Trial};
use prevail::elf_loader::read_elf_file;
use prevail::spec::config::EbpfVerifierOptions;
use prevail::verify::verify;
use serde::Deserialize;

#[derive(Deserialize)]
struct Inventory {
    projects: BTreeMap<String, Project>,
}

#[derive(Deserialize)]
struct Project {
    objects: BTreeMap<String, Object>,
}

#[derive(Deserialize)]
struct Object {
    sections: BTreeMap<String, Vec<Function>>,
    #[serde(default)]
    test_overrides: Overrides,
}

#[derive(Deserialize)]
struct Function {
    function: String,
}

/// What is expected of the programs of an object that are not expected to pass.
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Overrides {
    /// By section, for a section that holds one program.
    sections: BTreeMap<String, Expectation>,
    /// By section and function, for a section that holds several.
    programs: BTreeMap<String, BTreeMap<String, Expectation>>,
}

#[derive(Deserialize, Clone, Default)]
struct Expectation {
    status: Status,
    /// For a known imprecision, what the verifier would have to do better.
    #[serde(default)]
    kind: String,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    /// The program must verify.
    #[default]
    Pass,
    /// The program is unsafe, and must be rejected.
    Reject,
    /// The section must fail to load.
    RejectLoad,
    /// The program is safe, but the verifier is not precise enough to accept it. It must still be
    /// rejected: once it is accepted, the inventory is out of date.
    ExpectedFailure,
}

/// One program of a section. A section that must fail to load is a case of its own, in which the
/// function is empty.
struct Case {
    sample: String,
    section: String,
    function: String,
    /// The number of programs that the section holds.
    count: usize,
    expected: Expectation,
}

fn cases(inventory: Inventory) -> Vec<Case> {
    let mut cases = Vec::new();
    for (project, Project { objects }) in inventory.projects {
        for (object, contents) in objects {
            let overrides = contents.test_overrides;
            for (section, functions) in contents.sections {
                let count = functions.len();
                let expected_of = |function: &str| {
                    if count == 1 {
                        overrides.sections.get(&section)
                    } else {
                        overrides
                            .programs
                            .get(&section)
                            .and_then(|f| f.get(function))
                    }
                    .cloned()
                    .unwrap_or_default()
                };
                let mut add = |function: &str, expected: Expectation| {
                    cases.push(Case {
                        sample: format!("{project}/{object}"),
                        section: section.clone(),
                        function: function.to_string(),
                        count,
                        expected,
                    });
                };
                let load_rejection = functions
                    .iter()
                    .map(|f| expected_of(&f.function))
                    .find(|expected| expected.status == Status::RejectLoad);
                if let Some(expected) = load_rejection {
                    add("", expected);
                    continue;
                }
                for Function { function } in &functions {
                    add(function, expected_of(function));
                }
            }
        }
    }
    cases
}

fn run(case: &Case) -> Result<(), Failed> {
    let options = EbpfVerifierOptions::default();
    let loaded = read_elf_file(
        &sample_path(&case.sample),
        &case.section,
        "",
        &options,
        &LINUX,
    );
    if case.expected.status == Status::RejectLoad {
        return match loaded {
            Ok(_) => Err("loaded, but must fail to load".into()),
            Err(_) => Ok(()),
        };
    }
    let programs = loaded.map_err(|e| format!("failed to load: {e}"))?;
    if programs.len() != case.count {
        return Err(format!("{} programs instead of {}", programs.len(), case.count).into());
    }
    let program = programs
        .iter()
        .find(|p| p.function_name == case.function)
        .ok_or("the section does not hold the program")?;

    let rejection = match verify(&program.prog, &program.info, &LINUX, &options) {
        Ok(analysis) if analysis.passed() => None,
        Ok(analysis) => Some(analysis.result.find_first_error().map_or_else(
            || "no error reported".to_string(),
            |error| error.to_string(),
        )),
        Err(refusal) => Some(refusal.to_string()),
    };
    match (case.expected.status, rejection) {
        (Status::Pass, None) => Ok(()),
        (Status::Pass, Some(error)) => Err(format!("rejected, but must pass: {error}").into()),
        (Status::ExpectedFailure, None) => Err(format!(
            "accepted, but listed as a known imprecision ({}): {}",
            case.expected.kind, case.expected.reason
        )
        .into()),
        (_, None) => Err("accepted, but must be rejected".into()),
        (_, Some(_)) => Ok(()),
    }
}

fn main() -> ExitCode {
    let path = upstream_test_data_path("elf_inventory.json");
    let json = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    // JSON is a subset of YAML.
    let inventory: Inventory =
        serde_yaml::from_str(&json).unwrap_or_else(|e| panic!("cannot parse {path}: {e}"));
    let trials = cases(inventory)
        .into_iter()
        .map(|case| {
            let name = format!("{} {} {}", case.sample, case.section, case.function);
            Trial::test(name.trim_end(), move || run(&case))
        })
        .collect();
    libtest_mimic::run(&Arguments::from_args(), trials).exit_code()
}
