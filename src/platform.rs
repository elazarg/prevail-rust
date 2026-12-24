// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Platform abstraction layer for eBPF verification.
//! Mirrors C++ `src/platform.hpp` (`ebpf_platform_t`).

use crate::elf_loader::UnmarshalError;
use crate::ir::syntax::Call;
use crate::linux::spec_prototypes::HelperPrototype;
use crate::spec::config::EbpfVerifierOptions;
use crate::spec::type_descriptors::{
    EbpfMapDescriptor, EbpfMapType, EbpfProgramType, EbpfStructDescriptor, ProgramInfo,
};

/// Resolved ksym BTF identifier for a kfunc symbol.
///
/// Mirrors C++ `KsymBtfId` from `platform.hpp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KsymBtfId {
    pub btf_id: i32,
    pub module: i16,
}

/// Trait abstracting platform-specific eBPF behavior.
///
/// What the safety of a program rests on is stated by the platform, here and in the types
/// that these functions return. An attribute that can be put as something a program may do
/// is put that way and defaults to false, so that what a platform does not grant is refused.
///
/// Some attributes cannot be put that way, since they describe a hazard or a limit that only
/// some programs, maps or helpers have. Left out, they mean that there is none, and nothing
/// reports the omission. A platform must set them wherever they apply:
/// - `EbpfProgramType`: `is_sleepable`, `return_range`;
/// - `EbpfMapType`: `is_array`, `one_per_program`;
/// - `EbpfMapDescriptor`: `program_access`;
/// - `HelperPrototype`: `reallocate_packet`, `zero_args_mask`, `allowed_map_types`,
///   `modifies_map`. The verifier does not read `might_sleep` and `unsupported`: they are
///   there for the platform's own `is_helper_usable` to act on.
///
/// A platform holds nothing about the program being verified: what depends on the program is
/// asked with its `EbpfProgramType` or `ProgramInfo`. One platform can therefore serve any number
/// of programs, in any order.
///
/// The C++ code uses a struct of function pointers (`ebpf_platform_t`).
/// In Rust we model this as a trait so that different platforms (Linux,
/// Windows, mock/test) can provide their own implementations.
pub trait EbpfPlatform {
    /// Determine the program type from the ELF section and file path.
    fn get_program_type(&self, section: &str, path: &str) -> EbpfProgramType;

    /// Return the helper function prototype for helper number `n`.
    ///
    /// Panics if `n` is out of range; callers that may encounter invalid ids
    /// should use [`Self::try_get_helper_prototype`] instead.
    fn get_helper_prototype(&self, n: i32) -> &HelperPrototype;

    /// Return the helper function prototype for helper number `n`, or `None`
    /// if `n` is out of range for this platform.
    fn try_get_helper_prototype(&self, _n: i32) -> Option<&HelperPrototype> {
        None
    }

    /// Whether a program of type `program_type` may call helper number `n` on this platform.
    fn is_helper_usable(&self, n: i32, program_type: &EbpfProgramType) -> bool;

    /// Resolve a builtin libc call name (e.g. `memset`) into a synthetic call id.
    ///
    /// Platforms that do not model builtin call relocation should return `None`.
    fn resolve_builtin_call(&self, _name: &str) -> Option<i32> {
        None
    }

    /// Resolve a `.ksyms` kfunc symbol name to its BTF id and module offset.
    ///
    /// Platforms that do not support `.ksyms` kfunc relocation should return `None`.
    fn resolve_ksym_btf_id(&self, _name: &str) -> Option<KsymBtfId> {
        None
    }

    /// Return the modeled call contract for a builtin call id.
    ///
    /// Platforms that do not model builtin call relocation should return `None`.
    fn get_builtin_call(&self, _id: i32) -> Option<Call> {
        None
    }

    /// Resolve a kfunc identified by (`btf_id`, `module`) into a call contract.
    ///
    /// `module` is the kernel module identifier (0 == vmlinux), matching
    /// `CallBtf::module`. BTF ids are not unique across modules, so two modules
    /// may legitimately use the same id for different kfuncs.
    ///
    /// Platforms that do not model kfuncs should return an error explaining why.
    fn resolve_kfunc_call(
        &self,
        _btf_id: i32,
        _module: i16,
        _info: &ProgramInfo,
    ) -> Result<Call, String> {
        Err("kfunc resolution is unavailable on this platform".to_string())
    }

    /// Size of the platform's own record in the "maps" section of an ELF file. The ELF
    /// reader does not use it: the record size of a section follows from the section's
    /// symbols.
    fn map_record_size(&self) -> usize;

    /// Parse legacy map records from the raw "maps" section data.
    fn parse_maps_section(
        &self,
        descriptors: &mut Vec<EbpfMapDescriptor>,
        data: &[u8],
        record_size: usize,
        count: usize,
        options: &EbpfVerifierOptions,
    ) -> Result<(), UnmarshalError>;

    /// Resolve inner map references after all maps have been parsed.
    fn resolve_inner_map_references(
        &self,
        descriptors: &mut Vec<EbpfMapDescriptor>,
    ) -> Result<(), UnmarshalError>;

    /// The map that `map_fd` designates in the program that `info` describes. Unless a platform
    /// knows of other maps, it is one that the program's object defines.
    fn get_map_descriptor<'a>(
        &'a self,
        map_fd: i32,
        info: &'a ProgramInfo,
    ) -> Option<&'a EbpfMapDescriptor> {
        info.map_descriptors
            .iter()
            .find(|map| map.original_fd == map_fd)
    }

    /// Convert a platform-specific map type number to an `EbpfMapType`.
    fn get_map_type(&self, platform_specific_type: u32) -> EbpfMapType;

    /// Layout of the safe common socket field subset, used to check direct
    /// T_SOCKET loads. Platforms that do not model socket access return `None`.
    fn sock_common_layout(&self) -> Option<&'static EbpfStructDescriptor> {
        None
    }

    /// Whether the runtime runs a load or store through the context as it is written, on
    /// memory that is laid out as the context descriptor says. A program type without a layout
    /// may then load from anywhere within its context, and store there if it is `ctx_writable`.
    /// One with a layout is held to it all the same.
    ///
    /// A runtime that does not, such as Linux, replaces each load and store by an access to
    /// whatever backs the field at the instruction's offset. It does so once per instruction,
    /// and sees only the offset in the instruction. So unless this is set, the checker requires
    /// that
    /// - the access is one that a field of `EbpfProgramType::ctx_layout` admits; without a
    ///   layout, none is;
    /// - the base register holds the context at offset zero, since the runtime does not see its
    ///   offset;
    /// - a base that is the context in one reachable state is the context in all of them, and
    ///   likewise for a socket, whose accesses are replaced the same way;
    /// - an atomic instruction does not target the context, since only plain loads and stores
    ///   are replaced.
    fn runs_ctx_access_as_written(&self) -> bool {
        false
    }

    /// Bitmask of supported BPF conformance groups.
    fn supported_conformance_groups(&self) -> u32;
}
