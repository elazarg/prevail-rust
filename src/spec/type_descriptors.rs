// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Shared type descriptors, mirroring `src/spec/type_descriptors.hpp`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::ebpf_base::EbpfCtxDescriptor;
use super::vm_isa::EbpfInst;

/// What a program, as opposed to user space, may do with the memory of a map's
/// values. The values are those of the `shared_access` variable of a register that
/// points into such memory: reading needs `shared_access <= 0` and writing needs
/// `shared_access >= 0`, so a register that may point into maps of different access
/// may do only what all of them allow.
/// Mirrors C++ `EbpfMapAccess`.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EbpfMapAccess {
    ReadOnly = -1,
    #[default]
    ReadWrite = 0,
    WriteOnly = 1,
}

/// `EbpfMapDescriptor::inner_map_fd` of a map whose definition names no inner map.
pub const NO_INNER_MAP_FD: i32 = -1;

/// Describes the key properties of an eBPF map.
/// Mirrors C++ `EbpfMapDescriptor`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EbpfMapDescriptor {
    pub original_fd: i32,
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub inner_map_fd: i32,
    /// Map name from ELF (empty if not available).
    pub name: String,
    /// True if this descriptor is referenced as an inner map template.
    pub is_inner_map_template: bool,
    /// E.g., `BPF_F_RDONLY_PROG`, or the map behind .rodata.
    pub program_access: EbpfMapAccess,
}

/// Distinct mock fds for maps of the given platform-specific types, starting at
/// `first_fd`.
///
/// Maps are numbered by type, with declaration order breaking ties. A register that
/// may hold one of several maps holds an interval of fds, and map checks consider
/// every fd in that interval, so numbering maps of one type adjacently keeps an
/// interval spanning compatible maps free of unrelated ones.
pub fn mock_map_fds_by_type(types: &[u32], first_fd: i32) -> Vec<i32> {
    let mut order: Vec<usize> = (0..types.len()).collect();
    order.sort_by_key(|&i| types[i]); // Stable.
    let mut fds = vec![0; types.len()];
    for (fd, i) in (first_fd..).zip(order) {
        fds[i] = fd;
    }
    fds
}

/// The type of values stored in a map.
/// Mirrors C++ `EbpfMapValueType`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum EbpfMapValueType {
    #[default]
    Any,
    Map,
    Program,
}

/// Describes a map type (platform-specific).
/// Mirrors C++ `EbpfMapType`.
#[derive(Clone, Debug, Default)]
pub struct EbpfMapType {
    /// The `EbpfMapDescriptor::map_type` value.
    pub platform_specific_type: u32,
    /// For ease of display, not used by the verifier.
    pub name: String,
    /// True if the key is an integer in range `[0, max_entries-1]`.
    pub is_array: bool,
    /// The type of items stored in the map.
    pub value_type: EbpfMapValueType,
    /// True if a sleepable program may use maps of this type.
    pub usable_in_sleepable: bool,
    /// True if a program may reference at most one map of this type: the runtime
    /// binds the program to one such map, and a helper given any map of the type
    /// reaches the bound one.
    pub one_per_program: bool,
}

/// Whether a struct field may be written, or is read-only.
/// Mirrors C++ `EbpfStructFieldPermission`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EbpfStructFieldPermission {
    #[default]
    ReadOnly,
    ReadWrite,
}

/// A field of a structure that the runtime exposes field by field, and the accesses
/// it admits.
///
/// - A load: with `allow_narrow_access`, any load of a power-of-two width up to
///   `max_access_width` that lies within the field. Without it, only a load of exactly
///   `max_access_width` at the start of the field.
/// - A store, where the permission is `ReadWrite`: the same, by `allow_narrow_store`.
///
/// Every access must also be aligned to its own width. Fields may overlap: an access is
/// valid if any one field admits it. A structure may have bytes that no field covers:
/// they admit no access.
///
/// Default permission is `ReadOnly` so a descriptor that omits an explicit
/// permission fails closed (rejects writes); writable fields must opt in with
/// `ReadWrite`.
/// Mirrors C++ `EbpfStructFieldDescriptor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EbpfStructFieldDescriptor {
    pub offset: i32,
    pub span: i32,
    pub permission: EbpfStructFieldPermission,
    pub max_access_width: i32,
    pub allow_narrow_access: bool,
    /// Whether a store may be narrow as a load may. A runtime that narrows a load by
    /// loading the whole field and masking has no such form for a store, so narrow loads
    /// do not imply narrow stores: it is opt-in.
    pub allow_narrow_store: bool,
    /// Further loads that are admitted at the start of the field only: the set of their
    /// widths, each a power of two, as their sum.
    pub extra_read_widths_at_start: i32,
    /// No load of the field may sign-extend its result. For a field whose load the runtime
    /// runs as a load of something wider than the field (a pointer): the extension would be
    /// applied to that, not to the field.
    pub no_sign_extension: bool,
    /// The field is an array of this many elements, `span` bytes each, of which `offset` is
    /// the first. Each element admits the accesses described above.
    pub count: i32,
}

impl EbpfStructFieldDescriptor {
    /// A field that admits only an access of its whole width.
    pub const fn exact(offset: i32, width: i32) -> Self {
        EbpfStructFieldDescriptor {
            offset,
            span: width,
            permission: EbpfStructFieldPermission::ReadOnly,
            max_access_width: width,
            allow_narrow_access: false,
            allow_narrow_store: false,
            extra_read_widths_at_start: 0,
            no_sign_extension: false,
            count: 1,
        }
    }

    /// A field whose load the runtime runs as the load of a pointer, which may be wider than
    /// the field: it admits only a load of its whole width that does not sign-extend, and no
    /// store.
    pub const fn pointer(offset: i32, width: i32) -> Self {
        let mut field = Self::exact(offset, width);
        field.no_sign_extension = true;
        field
    }

    /// A field that admits any aligned load of a power-of-two width within it, and (once
    /// `writable`) a store of its whole width only.
    pub const fn narrow(offset: i32, width: i32) -> Self {
        let mut field = Self::exact(offset, width);
        field.allow_narrow_access = true;
        field
    }

    /// A field that admits a load of its whole width or of a narrower power-of-two width at
    /// its start, and no load elsewhere within it. A store must be of its whole width.
    pub const fn narrow_at_start(offset: i32, width: i32) -> Self {
        let mut field = Self::exact(offset, width);
        field.extra_read_widths_at_start = width - 1;
        field
    }

    /// `span` bytes that are accessed as the memory they are: any aligned load or store of a
    /// power-of-two width up to `max_width` that lies within them.
    pub const fn memory(offset: i32, span: i32, max_width: i32) -> Self {
        let mut field = Self::exact(offset, span);
        field.max_access_width = max_width;
        field.allow_narrow_access = true;
        field.allow_narrow_store = true;
        field
    }

    /// The same field, open to stores.
    pub const fn writable(mut self) -> Self {
        self.permission = EbpfStructFieldPermission::ReadWrite;
        self
    }

    /// `count` consecutive copies of this field, which describes the first.
    pub const fn array(mut self, count: i32) -> Self {
        self.count = count;
        self
    }
}

/// Describes a directly-accessible struct's layout as a set of fields.
/// Mirrors C++ `EbpfStructDescriptor`.
#[derive(Clone, Copy, Debug)]
pub struct EbpfStructDescriptor {
    pub size: i32,
    pub fields: &'static [EbpfStructFieldDescriptor],
}

/// The bytes of a structure from `begin` up to, not including, `end`.
#[derive(Clone, Copy, Debug)]
pub struct EbpfFieldRange {
    pub begin: i32,
    pub end: i32,
}

/// One structure as a particular user sees it: `fields` without those that lie within a
/// range of `hidden`, and with those that start at an offset of `writable` made writable.
///
/// A table of fields states once how each field is accessed where it is accessible at all.
/// Who may access which field, and who may store to it, differs between the users of one
/// structure (the program types that share a context struct), and is stated here, by
/// naming the fields.
///
/// A range of `hidden` that cuts through a field, or names none, and an offset of
/// `writable` at which no visible field starts, are mistakes in the table: they make the
/// call panic, so a table built at compile time does not compile.
pub(crate) const fn select_fields<const N: usize>(
    mut fields: [EbpfStructFieldDescriptor; N],
    hidden: &[EbpfFieldRange],
    writable: &[i32],
) -> [EbpfStructFieldDescriptor; N] {
    let mut h = 0;
    while h < hidden.len() {
        let range = hidden[h];
        let mut found = false;
        let mut i = 0;
        while i < N {
            let field_end = fields[i].offset + fields[i].span * fields[i].count;
            if fields[i].span > 0 && field_end > range.begin && fields[i].offset < range.end {
                assert!(
                    fields[i].offset >= range.begin && field_end <= range.end,
                    "hidden range cuts through a field"
                );
                // A field without a span is absent: it admits no access.
                fields[i].span = 0;
                found = true;
            }
            i += 1;
        }
        assert!(found, "hidden range names no field");
        h += 1;
    }
    let mut w = 0;
    while w < writable.len() {
        let mut found = false;
        let mut i = 0;
        while i < N {
            if fields[i].span > 0 && fields[i].offset == writable[w] {
                fields[i].permission = EbpfStructFieldPermission::ReadWrite;
                found = true;
            }
            i += 1;
        }
        assert!(found, "no visible field starts at a writable offset");
        w += 1;
    }
    fields
}

/// The fields of `first` followed by those of `second`. `L` must be `N + M`.
pub(crate) const fn join_fields<const N: usize, const M: usize, const L: usize>(
    first: [EbpfStructFieldDescriptor; N],
    second: [EbpfStructFieldDescriptor; M],
) -> [EbpfStructFieldDescriptor; L] {
    assert!(L == N + M, "join_fields: wrong result length");
    let mut result = [EbpfStructFieldDescriptor::exact(0, 0); L];
    let mut i = 0;
    while i < N {
        result[i] = first[i];
        i += 1;
    }
    let mut j = 0;
    while j < M {
        result[N + j] = second[j];
        j += 1;
    }
    result
}

/// Inclusive range of values that a program may return.
/// Mirrors C++ `EbpfReturnRange`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EbpfReturnRange {
    pub min: i32,
    pub max: i32,
}

/// Describes an eBPF program type.
/// Mirrors C++ `EbpfProgramType`.
///
/// `ctx_descriptor` references a static descriptor from platform modules
/// (e.g. `&SK_BUFF_DESCR`). The verifier can compare descriptors by pointer
/// identity via `std::ptr::eq` on the references.
#[derive(Clone, Debug, Default)]
pub struct EbpfProgramType {
    /// Identifies the program type to the platform, which may go by it to tell what a
    /// program may call (Linux does, for helpers and kfuncs). The verifier itself does
    /// not read it.
    pub name: String,
    pub ctx_descriptor: Option<&'static EbpfCtxDescriptor>,
    /// E.g., integer program type.
    pub platform_specific_data: u64,
    pub section_prefixes: Vec<String>,
    pub is_privileged: bool,
    pub is_sleepable: bool,
    /// The program may store through the context pointer. Not so where the context is live
    /// kernel state (e.g. the pt_regs of a probed function) rather than a scratch structure.
    pub ctx_writable: bool,
    /// LD_ABS/LD_IND may be used: they read through R6 as the platform's packet buffer object
    /// (an sk_buff on Linux), so the context must be one.
    pub legacy_packet_access: bool,
    /// Direct packet access may write the packet. It may always read it.
    pub packet_writable: bool,
    /// The fields of the context and the accesses each one admits, for a runtime that does not
    /// run a context access as written but rewrites it by the field it names (see
    /// `EbpfPlatform::runs_ctx_access_as_written`). A load or store through the context must
    /// then be an access that one field admits.
    ///
    /// `None` when the context is plain memory: any access within `ctx_descriptor.size` is
    /// allowed. That is for a platform that runs context accesses as written. On one that
    /// rewrites them, a program type without a layout says nothing about what an access to its
    /// context does, and none is admitted.
    pub ctx_layout: Option<&'static EbpfStructDescriptor>,
    /// The values the runtime gives a meaning to when a program of this type returns: r0 must be
    /// provably in this range at the program's exit. The runtime acts on the value as returned
    /// (a netfilter verdict, for instance, carries an errno in its upper bits), so a value
    /// outside the range is not a harmless "unknown verdict". Unset means any number may be
    /// returned.
    pub return_range: Option<EbpfReturnRange>,
}

/// BTF line information for a single instruction.
/// Mirrors C++ `btf_line_info_t`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtfLineInfo {
    pub file_name: String,
    pub source_line: String,
    pub line_number: u32,
    pub column_number: u32,
}

/// All metadata about a parsed eBPF program.
/// Mirrors C++ `ProgramInfo`.
///
/// In the C++ code this holds a raw pointer to `ebpf_platform_t`.
/// In Rust we omit the platform reference here; the caller carries it separately.
#[derive(Clone, Debug)]
pub struct ProgramInfo {
    /// One table per ELF object, shared by all of its programs rather than copied into
    /// each.
    pub map_descriptors: Arc<Vec<EbpfMapDescriptor>>,
    pub program_type: EbpfProgramType,
    pub line_info: BTreeMap<usize, BtfLineInfo>,
    pub supported_conformance_groups: u32,
    /// Whether the platform runs a context access as the program states it
    /// (`EbpfPlatform::runs_ctx_access_as_written`), carried here like
    /// `supported_conformance_groups` because the program info does not hold the platform.
    pub runs_ctx_access_as_written: bool,
    /// Per-program instruction indices rewritten from builtin relocations.
    pub builtin_call_offsets: BTreeSet<usize>,
    /// Instruction indices of the lddw instructions that load the address of an extern symbol
    /// the loader cannot resolve: whatever immediate they hold, the loader that resolves the
    /// symbol writes its address there, so their destination holds an unknown number.
    pub extern_address_offsets: BTreeSet<usize>,
    /// Instruction indices of the lddw instructions that load the address of a function, by a
    /// relocation against code. The loader does not resolve which function: their destination
    /// holds a function pointer that is not null and whose target is unknown.
    pub func_address_offsets: BTreeSet<usize>,
}

impl ProgramInfo {
    /// Whether the context accesses of the program are replaced by the runtime (see
    /// `EbpfPlatform::runs_ctx_access_as_written`), as they must be taken to be where no platform
    /// says otherwise.
    pub fn rewrites_ctx_access(&self) -> bool {
        !self.runs_ctx_access_as_written
    }
}

impl Default for ProgramInfo {
    fn default() -> Self {
        Self {
            map_descriptors: Arc::default(),
            program_type: EbpfProgramType::default(),
            line_info: BTreeMap::new(),
            // Unknown context defaults to permissive mask.
            supported_conformance_groups: u32::MAX,
            runs_ctx_access_as_written: false,
            builtin_call_offsets: BTreeSet::new(),
            extern_address_offsets: BTreeSet::new(),
            func_address_offsets: BTreeSet::new(),
        }
    }
}

/// A parsed but not yet verified eBPF program.
/// Mirrors C++ `RawProgram`.
#[derive(Clone, Debug)]
pub struct RawProgram {
    pub filename: String,
    pub section_name: String,
    /// Byte offset in section of first instruction in this program.
    pub insn_off: u32,
    pub function_name: String,
    pub prog: Vec<EbpfInst>,
    pub info: ProgramInfo,
    /// Number of CO-RE relocation records applied to this program.
    pub core_relocation_count: usize,
}
