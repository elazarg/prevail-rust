// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Verifies one program: decodes its instructions, builds its control-flow graph and analyzes it.
//!
//! ```no_run
//! use prevail::elf_loader::read_elf_file;
//! use prevail::linux::linux_platform::LinuxPlatform;
//! use prevail::spec::config::EbpfVerifierOptions;
//! use prevail::verify::verify;
//!
//! let platform = LinuxPlatform::new();
//! let options = EbpfVerifierOptions::default();
//! for raw in read_elf_file("object.o", "", "", &options, &platform)? {
//!     let is_safe = verify(&raw.prog, &raw.info, &platform, &options)
//!         .is_ok_and(|analysis| analysis.passed());
//!     println!("{}: {is_safe}", raw.function_name);
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::collections::BTreeMap;
use std::fmt;

use crate::cfg::label::Label;
use crate::crab::ebpf_domain::DomainContext;
use crate::crab::interval::Interval;
use crate::crab::string_constraints::StringInvariant;
use crate::crab::var_registry::VariableRegistry;
use crate::fwd_analyzer;
use crate::ir::program::{InvalidControlFlow, Program};
use crate::ir::unmarshal::{UnmarshalError, unmarshal};
use crate::platform::EbpfPlatform;
use crate::result::{
    AnalysisResult, FailureSlice, InvariantPoint, ObservationCheckMode, ObservationCheckResult,
    SliceParams, VerificationError,
};
use crate::spec::config::{EbpfVerifierOptions, RuntimeInputError};
use crate::spec::type_descriptors::ProgramInfo;
use crate::spec::vm_isa::EbpfInst;

/// Why a program was refused before the analysis could say anything about its safety. Such a program
/// has not been verified, like one whose analysis failed.
#[derive(Debug)]
pub enum VerifyError {
    /// An instruction could not be decoded.
    Unmarshal(UnmarshalError),
    /// The control flow is invalid, or the platform does not support an instruction.
    ControlFlow(InvalidControlFlow),
    /// The program exceeds a limit that the options set for the analysis.
    Limit(RuntimeInputError),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::Unmarshal(e) => e.fmt(f),
            VerifyError::ControlFlow(e) => e.fmt(f),
            VerifyError::Limit(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Verifies the program `insts`, which `info` describes. The program is safe only if this succeeds
/// and [`Analysis::passed`] holds.
pub fn verify<'a>(
    insts: &[EbpfInst],
    info: &'a ProgramInfo,
    platform: &'a dyn EbpfPlatform,
    options: &'a EbpfVerifierOptions,
) -> Result<Analysis<'a>, VerifyError> {
    let instructions = unmarshal(insts, &mut Vec::new(), info, platform, options)
        .map_err(VerifyError::Unmarshal)?;
    let program = Program::from_sequence(&instructions, info, platform, options)
        .map_err(VerifyError::ControlFlow)?;
    Analysis::run(program, info, platform, options).map_err(VerifyError::Limit)
}

/// A program with what the analysis found out about it.
pub struct Analysis<'a> {
    program: Program,
    pub(crate) result: AnalysisResult,
    /// Names the variables in the invariants of `result`.
    pub(crate) registry: VariableRegistry,
    info: &'a ProgramInfo,
    platform: &'a dyn EbpfPlatform,
    options: &'a EbpfVerifierOptions,
}

impl<'a> Analysis<'a> {
    /// Analyzes a program from the state in which the platform starts it.
    pub fn run(
        program: Program,
        info: &'a ProgramInfo,
        platform: &'a dyn EbpfPlatform,
        options: &'a EbpfVerifierOptions,
    ) -> Result<Self, RuntimeInputError> {
        Self::start(program, None, info, platform, options)
    }

    /// Analyzes a program from the state `entry`.
    pub fn run_from(
        program: Program,
        entry: &StringInvariant,
        info: &'a ProgramInfo,
        platform: &'a dyn EbpfPlatform,
        options: &'a EbpfVerifierOptions,
    ) -> Result<Self, RuntimeInputError> {
        Self::start(program, Some(entry), info, platform, options)
    }

    fn start(
        program: Program,
        entry: Option<&StringInvariant>,
        info: &'a ProgramInfo,
        platform: &'a dyn EbpfPlatform,
        options: &'a EbpfVerifierOptions,
    ) -> Result<Self, RuntimeInputError> {
        let mut registry = VariableRegistry::new();
        let ctx = DomainContext {
            program_info: info,
            program: &program,
            options,
            platform,
        };
        let result = match entry {
            None => fwd_analyzer::analyze(&program, &ctx, &mut registry),
            Some(entry) => fwd_analyzer::analyze_with_entry(&program, entry, &ctx, &mut registry),
        }?;
        Ok(Analysis {
            program,
            result,
            registry,
            info,
            platform,
            options,
        })
    }

    /// Whether the program was proven safe.
    pub fn passed(&self) -> bool {
        !self.result.failed
    }

    /// The first instruction that could not be proven safe.
    pub fn first_error(&self) -> Option<VerificationError> {
        self.result.find_first_error()
    }

    /// The values that the program may return.
    pub fn exit_value(&self) -> &Interval {
        &self.result.exit_value
    }

    /// A bound on the iterations of one run, added up over all loops: `i32::MAX` if none is known, 0
    /// if the program has no loop. It is computed only with
    /// [`EbpfRuntimeConfig::check_for_termination`](crate::spec::config::EbpfRuntimeConfig).
    pub fn max_loop_count(&self) -> i32 {
        self.result.max_loop_count
    }

    /// The deepest nesting of calls between functions of the program: 0 if there are none.
    pub fn max_call_depth(&self) -> i32 {
        self.result.max_call_depth
    }

    /// The program that was analyzed.
    pub fn program(&self) -> &Program {
        &self.program
    }

    /// The metadata that the program was analyzed with.
    pub fn info(&self) -> &'a ProgramInfo {
        self.info
    }

    /// What is known on every path before or after the instruction at `label`, or `None` if the
    /// program has no such label.
    pub fn invariant_at(&self, label: &Label, point: InvariantPoint) -> Option<StringInvariant> {
        let pair = self.result.invariants.get(label)?;
        let state = match point {
            InvariantPoint::Pre => &pair.pre,
            InvariantPoint::Post => &pair.post,
        };
        Some(state.to_set(&self.registry))
    }

    /// The conditions that never hold where they are tested, each with a message. The code behind
    /// them is not analyzed.
    pub fn unreachable(&self) -> BTreeMap<Label, Vec<String>> {
        self.result.find_unreachable(self.program.instructions())
    }

    /// Whether `constraints` hold at a point of the program, in the sense that `mode` states.
    pub fn check_observation(
        &mut self,
        label: &Label,
        point: InvariantPoint,
        constraints: &StringInvariant,
        mode: ObservationCheckMode,
    ) -> ObservationCheckResult {
        let ctx = DomainContext {
            program_info: self.info,
            program: &self.program,
            options: self.options,
            platform: self.platform,
        };
        self.result.check_observation_at_label(
            label,
            point,
            constraints,
            mode,
            &ctx,
            &mut self.registry,
        )
    }

    /// For each failure, the instructions that led to it.
    pub fn failure_slices(&mut self, params: SliceParams) -> Vec<FailureSlice> {
        let ctx = DomainContext {
            program_info: self.info,
            program: &self.program,
            options: self.options,
            platform: self.platform,
        };
        self.result
            .compute_failure_slices(&self.program, &ctx, &mut self.registry, params)
    }
}
