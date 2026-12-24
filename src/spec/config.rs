// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Verifier configuration types, mirroring `src/config.hpp`.

/// An input that the verifier refuses to analyze under the current options,
/// rather than a program it found unsafe. Mirrors upstream `RuntimeInputError`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeInputError {
    message: String,
}

impl RuntimeInputError {
    pub fn new(message: String) -> Self {
        RuntimeInputError { message }
    }
}

impl std::fmt::Display for RuntimeInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for RuntimeInputError {}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VerbosityOptions {
    /// Print the CFG with chains merged into basic blocks.
    pub simplify: bool,
    pub print_invariants: bool,
    pub print_failures: bool,
    /// Print the source line of each instruction, where the ELF carries it.
    pub print_line_info: bool,
    pub dump_btf_types_json: bool,
    pub collect_instruction_deps: bool,
    /// When printing failure slices, omit per-label invariants and join-point
    /// detail, leaving the control-flow summary and the instruction trace.
    pub compact_slice: bool,
}

impl Default for VerbosityOptions {
    /// Upstream's defaults: everything off except `simplify`.
    fn default() -> Self {
        VerbosityOptions {
            simplify: true,
            print_invariants: false,
            print_failures: false,
            print_line_info: false,
            dump_btf_types_json: false,
            collect_instruction_deps: false,
            compact_slice: false,
        }
    }
}

/// Runtime/semantic configuration: knobs read by the analyzer, checker,
/// and abstract domain whose values affect which programs are accepted.
/// Mirrors upstream `RuntimeConfig`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EbpfRuntimeConfig {
    pub strict: bool,
    pub allow_division_by_zero: bool,
    pub setup_constraints: bool,
    pub big_endian: bool,
    /// When true, instrument loop heads with bounded-loop-count counters and
    /// require the analysis to prove they remain within the loop bound.
    pub check_for_termination: bool,
    /// Per-subprogram stack frame size in bytes.
    pub subprogram_stack_size: i32,
    /// Maximum number of nested function calls.
    pub max_call_stack_frames: i32,
    /// Maximum number of local call instances inlined into one program. Each
    /// call site clones its callee, so a chain of functions that each call the
    /// next several times grows geometrically in the call depth; this bounds the
    /// breadth that `max_call_stack_frames` leaves unconstrained.
    pub max_inlined_calls: i32,
    /// The largest offset from the packet's start at which a packet pointer that
    /// is not known to lie inside the packet may be compared or subtracted, so
    /// that its address cannot wrap around (Linux's `MAX_PACKET_OFF`). It is not
    /// assumed to bound the packet itself: helpers that reallocate the packet,
    /// and ordinary traffic, can make it longer.
    pub max_packet_size: i32,
    /// Deepest nesting of loops that a program may have. The fixpoint iterator,
    /// the printer of the loop structure (`Wto`) and its drop each recurse once
    /// per level, so the depth is bounded where the loop structure is built,
    /// before any of them runs. Deeper nests are rejected. The ceiling keeps the
    /// recursion far from the native stack's limit.
    pub max_loop_nesting_depth: i32,
    /// With `check_for_termination`, the most iterations a loop may make. Each
    /// arrival at the loop's head first checks that the count of earlier arrivals
    /// is at most this, then counts itself, so the head may be reached once more
    /// than this, to leave the loop. A loop that the analysis cannot prove to
    /// stay within it is rejected.
    pub max_loop_iterations: i32,
    /// The most map file descriptors that a register holding a map may range over
    /// for the analysis to resolve the maps it may name, checking each of them. A
    /// wider range is treated as an unknown map: its type and sizes are not known,
    /// and a helper that needs them rejects the call.
    pub max_map_fd_range: i32,
}

impl EbpfRuntimeConfig {
    pub const DEFAULT_SUBPROGRAM_STACK_SIZE: i32 = 512;
    pub const DEFAULT_MAX_CALL_STACK_FRAMES: i32 = 8;
    pub const DEFAULT_MAX_INLINED_CALLS: i32 = 256;
    pub const DEFAULT_MAX_PACKET_SIZE: i32 = 0xffff;
    pub const DEFAULT_MAX_LOOP_NESTING_DEPTH: i32 = 32;
    pub const DEFAULT_MAX_LOOP_ITERATIONS: i32 = 100_000;
    pub const DEFAULT_MAX_MAP_FD_RANGE: i32 = 32;

    /// A tail call replaces only the frame that makes it. The frames of that
    /// function's callers stay on the stack, under the frames of the target
    /// program, until the target returns to them; a chain of tail calls holds them
    /// once per call. So that a chain's stack stays bounded, a tail call is allowed
    /// only where the callers' frames hold less than this many bytes (Linux:
    /// `check_max_stack_depth_subprog()`).
    pub const TAIL_CALL_CALLER_STACK_LIMIT: i32 = 256;

    /// The longest chain of tail calls that Linux runs: the tail call after this
    /// many fails at run time (`MAX_TAIL_CALL_CNT`, include/linux/bpf.h). A program
    /// is rejected if it can reach a longer chain.
    pub const TAIL_CALL_CHAIN_LIMIT: i32 = 33;

    pub const MAX_SUBPROGRAM_STACK_SIZE: i32 = 1024 * 1024;
    pub const MAX_CALL_STACK_FRAMES_LIMIT: i32 = 128;
    pub const MAX_INLINED_CALLS_LIMIT: i32 = 1 << 20;
    pub const MAX_PACKET_SIZE_LIMIT: i32 = 1 << 30;
    pub const MAX_LOOP_NESTING_DEPTH_LIMIT: i32 = 64;
    pub const MAX_LOOP_ITERATIONS_LIMIT: i32 = 1 << 30;
    pub const MAX_MAP_FD_RANGE_LIMIT: i32 = 1 << 16;

    #[inline]
    pub fn total_stack_size(&self) -> i32 {
        self.max_call_stack_frames * self.subprogram_stack_size
    }

    /// The stack held by the callers of a function at `call_stack_depth` (1 for
    /// the entry function, which has no caller). Each frame is
    /// `subprogram_stack_size` bytes, whatever part of it the function uses.
    #[inline]
    pub fn caller_stack_size(&self, call_stack_depth: i32) -> i32 {
        (call_stack_depth - 1) * self.subprogram_stack_size
    }

    /// Maximum pointer value: 32-bit range minus packet-size headroom.
    #[inline]
    pub fn ptr_max(&self) -> i64 {
        i32::MAX as i64 - self.max_packet_size as i64
    }

    /// Validate that the option values are within supported ranges.
    ///
    /// Mirrors C++ `RuntimeConfig::validate()`.
    pub fn validate(&self) -> Result<(), String> {
        let limits = [
            (
                "subprogram_stack_size",
                self.subprogram_stack_size,
                Self::MAX_SUBPROGRAM_STACK_SIZE,
            ),
            (
                "max_call_stack_frames",
                self.max_call_stack_frames,
                Self::MAX_CALL_STACK_FRAMES_LIMIT,
            ),
            (
                "max_inlined_calls",
                self.max_inlined_calls,
                Self::MAX_INLINED_CALLS_LIMIT,
            ),
            (
                "max_packet_size",
                self.max_packet_size,
                Self::MAX_PACKET_SIZE_LIMIT,
            ),
            (
                "max_loop_nesting_depth",
                self.max_loop_nesting_depth,
                Self::MAX_LOOP_NESTING_DEPTH_LIMIT,
            ),
            (
                "max_loop_iterations",
                self.max_loop_iterations,
                Self::MAX_LOOP_ITERATIONS_LIMIT,
            ),
            (
                "max_map_fd_range",
                self.max_map_fd_range,
                Self::MAX_MAP_FD_RANGE_LIMIT,
            ),
        ];
        for (name, value, limit) in limits {
            if value <= 0 || value > limit {
                return Err(format!("{name} must be in [1, {limit}], got {value}"));
            }
        }
        Ok(())
    }
}

impl Default for EbpfRuntimeConfig {
    fn default() -> Self {
        EbpfRuntimeConfig {
            strict: false,
            allow_division_by_zero: true,
            setup_constraints: true,
            big_endian: false,
            check_for_termination: false,
            subprogram_stack_size: Self::DEFAULT_SUBPROGRAM_STACK_SIZE,
            max_call_stack_frames: Self::DEFAULT_MAX_CALL_STACK_FRAMES,
            max_inlined_calls: Self::DEFAULT_MAX_INLINED_CALLS,
            max_packet_size: Self::DEFAULT_MAX_PACKET_SIZE,
            max_loop_nesting_depth: Self::DEFAULT_MAX_LOOP_NESTING_DEPTH,
            max_loop_iterations: Self::DEFAULT_MAX_LOOP_ITERATIONS,
            max_map_fd_range: Self::DEFAULT_MAX_MAP_FD_RANGE,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EbpfVerifierOptions {
    pub runtime: EbpfRuntimeConfig,
    pub verbosity_opts: VerbosityOptions,
    /// When true, ensures the program has a valid exit block.
    pub must_have_exit: bool,
    /// False to use actual map fd's, true to use mock fd's.
    pub mock_map_fds: bool,
}

impl Default for EbpfVerifierOptions {
    fn default() -> Self {
        EbpfVerifierOptions {
            runtime: EbpfRuntimeConfig::default(),
            verbosity_opts: VerbosityOptions::default(),
            must_have_exit: true,
            mock_map_fds: true,
        }
    }
}

impl EbpfVerifierOptions {
    /// Validate the embedded `EbpfRuntimeConfig`.
    pub fn validate(&self) -> Result<(), String> {
        self.runtime.validate()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EbpfVerifierStats {
    pub total_errors: i32,
    pub max_loop_count: i32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_accept_only_their_range() {
        type Field = fn(&mut EbpfRuntimeConfig) -> &mut i32;
        let limits: [(Field, i32, i32); 7] = [
            (
                |c| &mut c.subprogram_stack_size,
                512,
                EbpfRuntimeConfig::MAX_SUBPROGRAM_STACK_SIZE,
            ),
            (
                |c| &mut c.max_call_stack_frames,
                8,
                EbpfRuntimeConfig::MAX_CALL_STACK_FRAMES_LIMIT,
            ),
            (
                |c| &mut c.max_inlined_calls,
                256,
                EbpfRuntimeConfig::MAX_INLINED_CALLS_LIMIT,
            ),
            (
                |c| &mut c.max_packet_size,
                0xffff,
                EbpfRuntimeConfig::MAX_PACKET_SIZE_LIMIT,
            ),
            (
                |c| &mut c.max_loop_nesting_depth,
                32,
                EbpfRuntimeConfig::MAX_LOOP_NESTING_DEPTH_LIMIT,
            ),
            (
                |c| &mut c.max_loop_iterations,
                100_000,
                EbpfRuntimeConfig::MAX_LOOP_ITERATIONS_LIMIT,
            ),
            (
                |c| &mut c.max_map_fd_range,
                32,
                EbpfRuntimeConfig::MAX_MAP_FD_RANGE_LIMIT,
            ),
        ];
        for (field, default, limit) in limits {
            let mut config = EbpfRuntimeConfig::default();
            assert_eq!(*field(&mut config), default);
            for (value, is_valid) in [
                (0, false),
                (-1, false),
                (1, true),
                (limit, true),
                (limit + 1, false),
            ] {
                *field(&mut config) = value;
                assert_eq!(config.validate().is_ok(), is_valid, "{value} of {limit}");
            }
        }
    }
}
