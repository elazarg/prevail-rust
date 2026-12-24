// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Linux eBPF platform implementation.
//!
//! Ports `src/linux/linux_platform.cpp`.  Provides the Linux-specific
//! program-type table, map-type table, map parsing, and the assembled
//! `EbpfPlatform` implementation.

use std::sync::Arc;

use std::rc::Rc;

use crate::elf_loader::{UnmarshalError, map_flags_to_program_access};
use crate::ir::syntax::{ArgPair, ArgPairKind, ArgSingle, ArgSingleKind, Call, CallKind, Reg};
use crate::linux::kfunc;
use crate::linux::spec_prototypes::{self, HelperPrototype};
use crate::linux::spec_type_descriptors::{
    self as descr, CGROUP_DEV_DESCR, CGROUP_SOCK_DESCR, CGROUP_SYSCTL_DESCR, FLOW_DISSECTOR_DESCR,
    ITER_DESCR, KPROBE_DESCR, LIRC_MODE2_DESCR, LWT_INOUT_DESCR, LWT_XMIT_DESCR, NETFILTER_DESCR,
    PERF_EVENT_DESCR, RAW_TRACEPOINT_DESCR, SCHED_DESCR, SK_LOOKUP_DESCR, SK_MSG_MD,
    SK_REUSEPORT_DESCR, SK_SKB_DESCR, SOCK_ADDR_DESCR, SOCK_OPS_DESCR, SOCKET_FILTER_DESCR,
    SOCKOPT_DESCR, STRUCT_OPS_DESCR, SYSCALL_DESCR, TRACEPOINT_DESCR, TRACING_DESCR, UNSPEC_DESCR,
    XDP_DESCR,
};
use crate::platform::{EbpfPlatform, KsymBtfId};
use crate::spec::config::EbpfVerifierOptions;
use crate::spec::ebpf_base::EbpfCtxDescriptor;
use crate::spec::type_descriptors::{
    EbpfMapDescriptor, EbpfMapType, EbpfMapValueType, EbpfProgramType, EbpfReturnRange,
    EbpfStructDescriptor, NO_INNER_MAP_FD, ProgramInfo, mock_map_fds_by_type,
};

// ── BPF program-type constants (from linux/bpf.h) ──────────────────

/// Mirrors `enum bpf_prog_type` from the Linux UAPI header.
mod bpf_prog_type {
    pub const UNSPEC: u64 = 0;
    pub const SOCKET_FILTER: u64 = 1;
    pub const KPROBE: u64 = 2;
    pub const SCHED_CLS: u64 = 3;
    pub const SCHED_ACT: u64 = 4;
    pub const TRACEPOINT: u64 = 5;
    pub const XDP: u64 = 6;
    pub const PERF_EVENT: u64 = 7;
    pub const CGROUP_SKB: u64 = 8;
    pub const CGROUP_SOCK: u64 = 9;
    pub const LWT_IN: u64 = 10;
    pub const LWT_OUT: u64 = 11;
    pub const LWT_XMIT: u64 = 12;
    pub const SOCK_OPS: u64 = 13;
    pub const SK_SKB: u64 = 14;
    pub const CGROUP_DEVICE: u64 = 15;
    pub const SK_MSG: u64 = 16;
    pub const RAW_TRACEPOINT: u64 = 17;
    pub const CGROUP_SOCK_ADDR: u64 = 18;
    pub const LWT_SEG6LOCAL: u64 = 19;
    pub const LIRC_MODE2: u64 = 20;
    pub const SK_REUSEPORT: u64 = 21;
    pub const FLOW_DISSECTOR: u64 = 22;
    pub const CGROUP_SYSCTL: u64 = 23;
    pub const RAW_TRACEPOINT_WRITABLE: u64 = 24;
    pub const CGROUP_SOCKOPT: u64 = 25;
    pub const TRACING: u64 = 26;
    pub const STRUCT_OPS: u64 = 27;
    pub const EXT: u64 = 28;
    pub const LSM: u64 = 29;
    pub const SK_LOOKUP: u64 = 30;
    pub const SYSCALL: u64 = 31;
    pub const NETFILTER: u64 = 32;
}

// ── BPF map-type constants (from linux/bpf.h) ──────────────────────

/// Mirrors `enum bpf_map_type` from the Linux UAPI header.
mod bpf_map_type {
    pub const UNSPEC: u32 = 0;
    pub const HASH: u32 = 1;
    pub const ARRAY: u32 = 2;
    pub const PROG_ARRAY: u32 = 3;
    pub const PERF_EVENT_ARRAY: u32 = 4;
    pub const PERCPU_HASH: u32 = 5;
    pub const PERCPU_ARRAY: u32 = 6;
    pub const STACK_TRACE: u32 = 7;
    pub const CGROUP_ARRAY: u32 = 8;
    pub const LRU_HASH: u32 = 9;
    pub const LRU_PERCPU_HASH: u32 = 10;
    pub const LPM_TRIE: u32 = 11;
    pub const ARRAY_OF_MAPS: u32 = 12;
    pub const HASH_OF_MAPS: u32 = 13;
    pub const DEVMAP: u32 = 14;
    pub const SOCKMAP: u32 = 15;
    pub const CPUMAP: u32 = 16;
    pub const XSKMAP: u32 = 17;
    pub const SOCKHASH: u32 = 18;
    pub const CGROUP_STORAGE: u32 = 19;
    pub const REUSEPORT_SOCKARRAY: u32 = 20;
    pub const PERCPU_CGROUP_STORAGE: u32 = 21;
    pub const QUEUE: u32 = 22;
    pub const STACK: u32 = 23;
    pub const SK_STORAGE: u32 = 24;
    pub const DEVMAP_HASH: u32 = 25;
    pub const STRUCT_OPS: u32 = 26;
    pub const RINGBUF: u32 = 27;
    pub const INODE_STORAGE: u32 = 28;
    pub const TASK_STORAGE: u32 = 29;
    pub const BLOOM_FILTER: u32 = 30;
    pub const USER_RINGBUF: u32 = 31;
    pub const CGRP_STORAGE: u32 = 32;
    pub const ARENA: u32 = 33;
}

// ── Conformance-group bitmask (mirrors bpf_conformance_groups_t) ───

pub mod conformance_groups {
    pub const BASE32: u32 = 0x01;
    pub const BASE64: u32 = 0x02;
    pub const ATOMIC32: u32 = 0x04;
    pub const ATOMIC64: u32 = 0x08;
    pub const DIVMUL32: u32 = 0x10;
    pub const DIVMUL64: u32 = 0x20;
    pub const PACKET: u32 = 0x40;
    pub const CALLX: u32 = 0x80;

    pub const DEFAULT_GROUPS: u32 = BASE32 | BASE64 | ATOMIC32 | ATOMIC64 | DIVMUL32 | DIVMUL64;

    pub const GROUPS: &[(&str, u32)] = &[
        ("atomic32", ATOMIC32),
        ("atomic64", ATOMIC64),
        ("base32", BASE32),
        ("base64", BASE64),
        ("callx", CALLX),
        ("divmul32", DIVMUL32),
        ("divmul64", DIVMUL64),
        ("packet", PACKET),
    ];

    pub fn group_by_name(name: &str) -> Option<u32> {
        GROUPS.iter().find(|&&(n, _)| n == name).map(|&(_, v)| v)
    }
}

// ── BpfLoadMapDef ──────────────────────────────────────────────────

/// Map definitions as they appear in an ELF file, so field width matters.
/// Mirrors C++ `BpfLoadMapDef`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BpfLoadMapDef {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub inner_map_idx: u32,
    pub numa_node: u32,
}

/// iproute2's `struct bpf_elf_map`. Only its first five fields are those of
/// `BpfLoadMapDef`: the word that is `inner_map_idx` there is the map's own id
/// here, and a map of maps names its inner map by that map's id.
/// Mirrors C++ `BpfElfMapDef`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct BpfElfMapDef {
    map_type: u32,
    size_key: u32,
    size_value: u32,
    max_elem: u32,
    flags: u32,
    id: u32,
    pinning: u32,
    inner_id: u32,
    inner_idx: u32,
}

// ── Helpers to build an EbpfProgramType ─────────────────────────────

fn ptype(
    name: &str,
    descr: &'static EbpfCtxDescriptor,
    native_type: u64,
    prefixes: &[&str],
) -> EbpfProgramType {
    EbpfProgramType {
        name: name.to_owned(),
        ctx_descriptor: Some(descr),
        platform_specific_data: native_type,
        section_prefixes: prefixes.iter().map(|s| (*s).to_owned()).collect(),
        // `is_sleepable` is set later by `get_program_type_linux` from the matched
        // section prefix.
        ..EbpfProgramType::default()
    }
}

/// The wrappers below each add one grant or limit to a program type.
trait ProgramTypeExt: Sized {
    fn privileged(self) -> Self;
    fn with_writable_ctx(self) -> Self;
    /// Allows LD_ABS/LD_IND, for a program type whose context is an sk_buff
    /// (may_access_skb() in kernel/bpf/verifier.c).
    fn with_legacy_packet_access(self) -> Self;
    /// Lets a program type write the packet as well as read it: the types that
    /// may_access_direct_pkt_data() in kernel/bpf/verifier.c gives write access, and those
    /// that stand for a tc program. Linux also counts cgroup_sockopt among them, for its
    /// option buffer, which is not modeled as a packet here.
    fn with_writable_packet(self) -> Self;
    /// Gives a program type the layout of its context: the fields it has and the accesses each
    /// admits. Every program type here has one. Linux rewrites the accesses to most contexts,
    /// and admits only some accesses to the others, so a program type without a layout may
    /// access none of its context (see the T_CTX case of ValidAccess in the checker).
    fn with_ctx_layout(self, layout: &'static EbpfStructDescriptor) -> Self;
    /// Limits the values a program type may return. The ranges are those of
    /// return_retval_range() in kernel/bpf/verifier.c. Where Linux makes the range depend on
    /// the attach point, the program type has one row per range, told apart by the section
    /// prefix that names the attach point.
    fn returning(self, min: i32, max: i32) -> Self;
}

impl ProgramTypeExt for EbpfProgramType {
    fn privileged(mut self) -> Self {
        self.is_privileged = true;
        self
    }
    fn with_writable_ctx(mut self) -> Self {
        self.ctx_writable = true;
        self
    }
    fn with_legacy_packet_access(mut self) -> Self {
        self.legacy_packet_access = true;
        self
    }
    fn with_writable_packet(mut self) -> Self {
        self.packet_writable = true;
        self
    }
    fn with_ctx_layout(mut self, layout: &'static EbpfStructDescriptor) -> Self {
        self.ctx_layout = Some(layout);
        self
    }
    fn returning(mut self, min: i32, max: i32) -> Self {
        self.return_range = Some(EbpfReturnRange { min, max });
        self
    }
}

// ── Named program types ────────────────────────────────────────────

fn linux_socket_filter_program_type() -> EbpfProgramType {
    ptype(
        "socket_filter",
        SOCKET_FILTER_DESCR,
        bpf_prog_type::SOCKET_FILTER,
        &["socket"],
    )
    .with_writable_ctx()
    .with_legacy_packet_access()
    .with_ctx_layout(&descr::SK_FILTER_CTX_LAYOUT)
}

/// The name of the program type of a section whose name names none.
pub const UNKNOWN_PROGRAM_TYPE_NAME: &str = "unknown";

/// The program type of a section whose name names none. What such a program will be loaded as is
/// not known: loaders that do not go by section names (iproute2, cilium) leave the names free. It
/// is checked as a program on an `__sk_buff` without the data_meta pointer, which only tc programs
/// have. It may store to the context what some program type with that context may (see
/// `SK_BUFF_UNKNOWN_CTX_LAYOUT`), and may call the helpers that `is_helper_usable` lets a program of
/// unknown type call.
pub fn linux_unknown_program_type() -> EbpfProgramType {
    ptype(
        UNKNOWN_PROGRAM_TYPE_NAME,
        SOCKET_FILTER_DESCR,
        bpf_prog_type::UNSPEC,
        &[],
    )
    .with_writable_ctx()
    .with_legacy_packet_access()
    .with_writable_packet()
    .with_ctx_layout(&descr::SK_BUFF_UNKNOWN_CTX_LAYOUT)
}

fn linux_xdp_program_type() -> EbpfProgramType {
    ptype("xdp", XDP_DESCR, bpf_prog_type::XDP, &["xdp"])
        .with_writable_packet()
        .with_ctx_layout(&descr::XDP_CTX_LAYOUT)
}

/// cilium's name for a sched_cls program.
fn cilium_lxc_program_type() -> EbpfProgramType {
    ptype("lxc", SCHED_DESCR, bpf_prog_type::SOCKET_FILTER, &[])
        .with_writable_ctx()
        .with_legacy_packet_access()
        .with_writable_packet()
        .with_ctx_layout(&descr::TC_CTX_LAYOUT)
}

/// The address fields that a cgroup_sock_addr program sees depend on its hook (see
/// `BPF_SOCK_ADDR_FIELDS`), and so does what it may return. The section name tells the hook, so
/// each combination is a row of its own.
fn sock_addr_program_type(
    prefixes: &[&str],
    layout: &'static EbpfStructDescriptor,
    min: i32,
    max: i32,
) -> EbpfProgramType {
    ptype(
        "cgroup_sock_addr",
        &SOCK_ADDR_DESCR,
        bpf_prog_type::CGROUP_SOCK_ADDR,
        prefixes,
    )
    .with_writable_ctx()
    .with_ctx_layout(layout)
    .returning(min, max)
}

// ── linux_program_types table ──────────────────────────────────────

fn linux_program_types() -> Vec<EbpfProgramType> {
    use bpf_prog_type as t;
    vec![
        ptype("unspec", &UNSPEC_DESCR, t::UNSPEC, &[]).with_ctx_layout(&descr::NO_CTX_LAYOUT),
        linux_socket_filter_program_type(),
        // A program that a devmap runs on a frame it transmits also sees the device the frame
        // leaves through. The last name is that of libbpf before 1.0. These come before the row of
        // the other xdp programs, whose prefix they share.
        ptype(
            "xdp",
            XDP_DESCR,
            t::XDP,
            &["xdp/devmap", "xdp.frags/devmap", "xdp_devmap"],
        )
        .with_writable_packet()
        .with_ctx_layout(&descr::XDP_DEVMAP_CTX_LAYOUT),
        linux_xdp_program_type(),
        ptype(
            "cgroup_device",
            &CGROUP_DEV_DESCR,
            t::CGROUP_DEVICE,
            &["cgroup/dev"],
        )
        .with_ctx_layout(&descr::BPF_CGROUP_DEV_CTX_LAYOUT)
        .returning(0, 1),
        // Without an attach point in the section name the range is that of ingress, as in Linux
        // for a program loaded without an expected attach type.
        ptype(
            "cgroup_skb",
            SOCKET_FILTER_DESCR,
            t::CGROUP_SKB,
            &["cgroup/skb", "cgroup_skb/ingress"],
        )
        .with_writable_ctx()
        .with_ctx_layout(&descr::CG_SKB_CTX_LAYOUT)
        .returning(0, 1),
        // On egress, bit 1 of the result asks for congestion notification.
        ptype(
            "cgroup_skb",
            SOCKET_FILTER_DESCR,
            t::CGROUP_SKB,
            &["cgroup_skb/egress"],
        )
        .with_writable_ctx()
        .with_ctx_layout(&descr::CG_SKB_CTX_LAYOUT)
        .returning(0, 3),
        // cgroup/sock, cgroup/sock_create and cgroup/sock_release.
        ptype(
            "cgroup_sock",
            &CGROUP_SOCK_DESCR,
            t::CGROUP_SOCK,
            &["cgroup/sock"],
        )
        .with_writable_ctx()
        .with_ctx_layout(&descr::BPF_SOCK_CREATE_LAYOUT)
        .returning(0, 1),
        // A post_bind hook runs on the socket that was bound, a struct bpf_sock like the other
        // cgroup_sock hooks and unlike cgroup/bind, which runs on the address before the bind. It
        // may store to no field of the socket, and sees the source address of its own family
        // (__sock_filter_check_attach_type() in net/core/filter.c). The row that names no family
        // comes last.
        ptype(
            "cgroup_sock",
            &CGROUP_SOCK_DESCR,
            t::CGROUP_SOCK,
            &["cgroup/post_bind4"],
        )
        .with_ctx_layout(&descr::BPF_SOCK_POST_BIND4_LAYOUT)
        .returning(0, 1),
        ptype(
            "cgroup_sock",
            &CGROUP_SOCK_DESCR,
            t::CGROUP_SOCK,
            &["cgroup/post_bind6"],
        )
        .with_ctx_layout(&descr::BPF_SOCK_POST_BIND6_LAYOUT)
        .returning(0, 1),
        ptype(
            "cgroup_sock",
            &CGROUP_SOCK_DESCR,
            t::CGROUP_SOCK,
            &["cgroup/post_bind"],
        )
        .with_ctx_layout(&descr::BPF_SOCK_POST_BIND_LAYOUT)
        .returning(0, 1),
        // The sections that libbpf loads as kprobe programs (its SEC_DEFs of type KPROBE): kprobe,
        // kretprobe, uprobe, uretprobe, ksyscall, kretsyscall and usdt, each on its own or followed
        // by "/" and a target, and the forms with ".multi", ".session" or ".s" after the name,
        // which begin with the same names. All of them run on a pt_regs. The ".s" forms may sleep;
        // they are checked as programs that may not, which only refuses more.
        ptype(
            "kprobe",
            &KPROBE_DESCR,
            t::KPROBE,
            &[
                "kprobe",
                "kretprobe",
                "uprobe",
                "uretprobe",
                "ksyscall",
                "kretsyscall",
                "usdt",
            ],
        )
        .privileged()
        .with_ctx_layout(&descr::PT_REGS_CTX_LAYOUT),
        ptype("lwt_in", LWT_INOUT_DESCR, t::LWT_IN, &["lwt_in"])
            .with_writable_ctx()
            .with_ctx_layout(&descr::LWT_CTX_LAYOUT),
        ptype("lwt_out", LWT_INOUT_DESCR, t::LWT_OUT, &["lwt_out"])
            .with_writable_ctx()
            .with_ctx_layout(&descr::LWT_CTX_LAYOUT),
        ptype("lwt_xmit", LWT_XMIT_DESCR, t::LWT_XMIT, &["lwt_xmit"])
            .with_writable_ctx()
            .with_writable_packet()
            .with_ctx_layout(&descr::LWT_CTX_LAYOUT),
        ptype(
            "perf_event",
            &PERF_EVENT_DESCR,
            t::PERF_EVENT,
            &["perf_section", "perf_event"],
        )
        .with_ctx_layout(&descr::BPF_PERF_EVENT_DATA_LAYOUT),
        ptype("sched_act", SCHED_DESCR, t::SCHED_ACT, &["action"])
            .with_writable_ctx()
            .with_legacy_packet_access()
            .with_writable_packet()
            .with_ctx_layout(&descr::TC_CTX_LAYOUT),
        // libbpf also names tc programs "tc", "tc/..." and "tcx/...".
        ptype(
            "sched_cls",
            SCHED_DESCR,
            t::SCHED_CLS,
            &["classifier", "tc"],
        )
        .with_writable_ctx()
        .with_legacy_packet_access()
        .with_writable_packet()
        .with_ctx_layout(&descr::TC_CTX_LAYOUT),
        ptype("sk_skb", SK_SKB_DESCR, t::SK_SKB, &["sk_skb"])
            .with_writable_ctx()
            .with_writable_packet()
            .with_ctx_layout(&descr::SK_SKB_CTX_LAYOUT),
        ptype("sock_ops", &SOCK_OPS_DESCR, t::SOCK_OPS, &["sockops"])
            .with_writable_ctx()
            .with_ctx_layout(&descr::BPF_SOCK_OPS_LAYOUT)
            .returning(0, 1),
        ptype(
            "tracepoint",
            &TRACEPOINT_DESCR,
            t::TRACEPOINT,
            &["tracepoint/"],
        )
        .with_ctx_layout(&descr::TRACEPOINT_CTX_LAYOUT),
        // The two hooks differ in the fields they may store to, and only getsockopt has a result
        // to see.
        ptype(
            "cgroup_sockopt",
            &SOCKOPT_DESCR,
            t::CGROUP_SOCKOPT,
            &["cgroup/getsockopt"],
        )
        .with_writable_ctx()
        .with_ctx_layout(&descr::BPF_GETSOCKOPT_LAYOUT)
        .returning(0, 1),
        ptype(
            "cgroup_sockopt",
            &SOCKOPT_DESCR,
            t::CGROUP_SOCKOPT,
            &["cgroup/setsockopt"],
        )
        .with_writable_ctx()
        .with_ctx_layout(&descr::BPF_SETSOCKOPT_LAYOUT)
        .returning(0, 1),
        ptype("sk_msg", &SK_MSG_MD, t::SK_MSG, &["sk_msg"])
            .with_writable_packet()
            .with_ctx_layout(&descr::SK_MSG_MD_LAYOUT),
        // Raw tracepoints receive the tracepoint arguments as a u64 array
        // (bpf_tracing_ctx_access), not a perf trace record.
        ptype(
            "raw_tracepoint",
            &RAW_TRACEPOINT_DESCR,
            t::RAW_TRACEPOINT,
            &["raw_tracepoint/", "raw_tp/"],
        )
        .privileged()
        .with_ctx_layout(&descr::RAW_TRACEPOINT_CTX_LAYOUT),
        // The writable buffer of a writable raw tracepoint is reached through a pointer loaded
        // from the context, not by storing into the context itself.
        ptype(
            "raw_tracepoint_writable",
            &RAW_TRACEPOINT_DESCR,
            t::RAW_TRACEPOINT_WRITABLE,
            &["raw_tracepoint.w/", "raw_tp.w/"],
        )
        .privileged()
        .with_ctx_layout(&descr::RAW_TRACEPOINT_WRITABLE_CTX_LAYOUT),
        // A hook of one address family comes before the row of the same hooks that names no family,
        // which is where an AF_UNIX hook ends up.
        sock_addr_program_type(
            &["cgroup/connect4"],
            &descr::BPF_SOCK_ADDR_INET4_LAYOUT,
            0,
            1,
        ),
        sock_addr_program_type(
            &["cgroup/connect6"],
            &descr::BPF_SOCK_ADDR_INET6_LAYOUT,
            0,
            1,
        ),
        sock_addr_program_type(
            &["cgroup/sendmsg4"],
            &descr::BPF_SOCK_ADDR_SENDMSG4_LAYOUT,
            0,
            1,
        ),
        sock_addr_program_type(
            &["cgroup/sendmsg6"],
            &descr::BPF_SOCK_ADDR_SENDMSG6_LAYOUT,
            0,
            1,
        ),
        sock_addr_program_type(
            &["cgroup/connect", "cgroup/sendmsg"],
            &descr::BPF_SOCK_ADDR_OTHER_LAYOUT,
            0,
            1,
        ),
        // Bit 1 of a bind program's result asks to skip the check of the port against the
        // privileged range.
        sock_addr_program_type(&["cgroup/bind4"], &descr::BPF_SOCK_ADDR_INET4_LAYOUT, 0, 3),
        sock_addr_program_type(&["cgroup/bind6"], &descr::BPF_SOCK_ADDR_INET6_LAYOUT, 0, 3),
        sock_addr_program_type(&["cgroup/bind"], &descr::BPF_SOCK_ADDR_OTHER_LAYOUT, 0, 3),
        // These hooks run after the operation has happened and cannot refuse it.
        sock_addr_program_type(
            &[
                "cgroup/recvmsg4",
                "cgroup/getpeername4",
                "cgroup/getsockname4",
            ],
            &descr::BPF_SOCK_ADDR_INET4_LAYOUT,
            1,
            1,
        ),
        sock_addr_program_type(
            &[
                "cgroup/recvmsg6",
                "cgroup/getpeername6",
                "cgroup/getsockname6",
            ],
            &descr::BPF_SOCK_ADDR_INET6_LAYOUT,
            1,
            1,
        ),
        sock_addr_program_type(
            &["cgroup/recvmsg", "cgroup/getpeername", "cgroup/getsockname"],
            &descr::BPF_SOCK_ADDR_OTHER_LAYOUT,
            1,
            1,
        ),
        ptype(
            "lwt_seg6local",
            LWT_XMIT_DESCR,
            t::LWT_SEG6LOCAL,
            &["lwt_seg6local"],
        )
        .with_writable_ctx()
        .with_ctx_layout(&descr::LWT_CTX_LAYOUT),
        ptype(
            "lirc_mode2",
            &LIRC_MODE2_DESCR,
            t::LIRC_MODE2,
            &["lirc_mode2"],
        )
        .with_ctx_layout(&descr::LIRC_MODE2_CTX_LAYOUT),
        ptype(
            "sk_reuseport",
            &SK_REUSEPORT_DESCR,
            t::SK_REUSEPORT,
            &["sk_reuseport/"],
        )
        .with_ctx_layout(&descr::SK_REUSEPORT_MD_LAYOUT),
        ptype(
            "flow_dissector",
            &FLOW_DISSECTOR_DESCR,
            t::FLOW_DISSECTOR,
            &["flow_dissector"],
        )
        .with_ctx_layout(&descr::FLOW_DISSECTOR_CTX_LAYOUT),
        ptype(
            "cgroup_sysctl",
            &CGROUP_SYSCTL_DESCR,
            t::CGROUP_SYSCTL,
            &["cgroup/sysctl"],
        )
        .with_writable_ctx()
        .with_ctx_layout(&descr::BPF_SYSCTL_LAYOUT)
        .returning(0, 1),
        ptype("ext", &UNSPEC_DESCR, t::EXT, &["freplace/"]).with_ctx_layout(&descr::NO_CTX_LAYOUT),
        // The argument array is where the trampoline saved the traced function's registers. Every
        // context that is the arguments of a function with a BTF prototype is accessed the same way
        // (BTF_ARGS_CTX_LAYOUT).
        ptype(
            "tracing",
            &TRACING_DESCR,
            t::TRACING,
            &["fentry/", "fentry.s/", "fexit/", "fexit.s/"],
        )
        .with_ctx_layout(&descr::BTF_ARGS_CTX_LAYOUT)
        .returning(0, 0),
        // A fmod_ret program's result replaces that of the traced function.
        ptype(
            "tracing",
            &TRACING_DESCR,
            t::TRACING,
            &["fmod_ret/", "fmod_ret.s/"],
        )
        .with_ctx_layout(&descr::BTF_ARGS_CTX_LAYOUT),
        // The other attach types of the program type do not run from a trampoline, and their
        // contexts are not the frame of one (see TRACING_DESCR). A tp_btf program is a raw
        // tracepoint program with typed arguments; its result is ignored.
        ptype(
            "tracing",
            &RAW_TRACEPOINT_DESCR,
            t::TRACING,
            &["tp_btf/", "tp_btf.s/"],
        )
        .with_ctx_layout(&descr::BTF_ARGS_CTX_LAYOUT),
        ptype("tracing", &ITER_DESCR, t::TRACING, &["iter/", "iter.s/"])
            .with_ctx_layout(&descr::BTF_ARGS_CTX_LAYOUT)
            .returning(0, 1),
        // What a struct_ops or lsm program may return depends on the prototype of the member or
        // hook it implements (nothing, any number, an errno, a pointer), which is not known here:
        // any number is accepted. See docs/parity/program-types.md of the C++ project.
        ptype(
            "struct_ops",
            &STRUCT_OPS_DESCR,
            t::STRUCT_OPS,
            &["struct_ops/", "struct_ops.s/"],
        )
        .with_ctx_layout(&descr::BTF_ARGS_CTX_LAYOUT),
        // An lsm program runs from a trampoline, like fentry.
        ptype("lsm", &TRACING_DESCR, t::LSM, &["lsm/", "lsm.s/"])
            .with_ctx_layout(&descr::BTF_ARGS_CTX_LAYOUT),
        ptype("sk_lookup", &SK_LOOKUP_DESCR, t::SK_LOOKUP, &["sk_lookup/"])
            .with_ctx_layout(&descr::BPF_SK_LOOKUP_LAYOUT)
            .returning(0, 1),
        ptype("syscall", &SYSCALL_DESCR, t::SYSCALL, &["syscall/"])
            .with_writable_ctx()
            .with_ctx_layout(&descr::SYSCALL_CTX_LAYOUT),
        // NF_DROP or NF_ACCEPT. nf_hook_slow() acts on the verdict as returned: the upper bits of
        // an NF_DROP are a negated errno, and if that comes out as 1 the hook's caller continues
        // with the packet that was just freed.
        ptype("netfilter", &NETFILTER_DESCR, t::NETFILTER, &["netfilter/"])
            .with_ctx_layout(&descr::BPF_NF_CTX_LAYOUT)
            .returning(0, 1),
    ]
}

const LINUX_BUILTIN_CALL_MEMSET: i32 = -11;
const LINUX_BUILTIN_CALL_MEMCPY: i32 = -12;
const LINUX_BUILTIN_CALL_MEMMOVE: i32 = -13;
const LINUX_BUILTIN_CALL_MEMCMP: i32 = -14;
const LINUX_BUILTIN_CALL_EXTERN_UNSPEC: i32 = -100;

fn builtin_call(
    name: &'static str,
    id: i32,
    singles: Vec<ArgSingle>,
    pairs: Vec<ArgPair>,
    return_arg: Option<Reg>,
) -> Call {
    Call {
        func: id,
        kind: CallKind::Builtin,
        module: 0,
        name: Rc::from(name),
        is_supported: true,
        unsupported_reason: Rc::from(""),
        contract: crate::ir::syntax::CallContract {
            singles,
            pairs,
            return_arg,
            ..Default::default()
        },
        stack_frame_prefix: Rc::from(""),
    }
}

// ── get_program_type_linux ─────────────────────────────────────────

/// Deduce the program type from the ELF section name and file path.
fn get_program_type_linux(section: &str, path: &str) -> EbpfProgramType {
    // Linux only deduces from section, but cilium and cilium_test have this
    // information in the filename:
    // * cilium/bpf_xdp.o:from-netdev is XDP
    // * bpf_cilium_test/bpf_lb-DLB_L3.o:from-netdev is SK_SKB
    if path.contains("cilium") {
        if path.contains("xdp") {
            return linux_xdp_program_type();
        }
        if path.contains("lxc") {
            return cilium_lxc_program_type();
        }
    }

    let types = linux_program_types();
    for t in &types {
        for prefix in &t.section_prefixes {
            if section.starts_with(prefix.as_str()) {
                let mut result = t.clone();
                // A program is sleepable if its matching prefix uses the .s/ marker
                // (e.g. fentry.s/, lsm.s/) or it is a syscall program (always sleepable).
                result.is_sleepable = prefix.contains(".s/") || result.name == "syscall";
                return result;
            }
        }
    }

    linux_unknown_program_type()
}

// ── linux_map_types table ──────────────────────────────────────────

fn linux_map_types() -> Vec<EbpfMapType> {
    use EbpfMapValueType::{Any, Map, Program};
    use bpf_map_type::*;
    // Whether the key is an integer in range `[0, max_entries-1]`.
    const ARRAY_KEY: bool = true;
    const OTHER_KEY: bool = false;
    // The last column marks the map types that check_map_prog_compatibility() in the Linux
    // verifier lets a sleepable program use: those whose elements are freed only after a
    // tasks-trace RCU grace period, which a sleeping program holds off.
    const SLEEPABLE: bool = true;
    const NOT_SLEEPABLE: bool = false;

    let entry = |platform_specific_type: u32,
                 name: &str,
                 value_type: EbpfMapValueType,
                 is_array: bool,
                 usable_in_sleepable: bool| EbpfMapType {
        platform_specific_type,
        name: name.to_owned(),
        is_array,
        value_type,
        usable_in_sleepable,
        one_per_program: false,
    };
    let one_per_program = |map_type: EbpfMapType| EbpfMapType {
        one_per_program: true,
        ..map_type
    };
    vec![
        entry(UNSPEC, "UNSPEC", Any, OTHER_KEY, NOT_SLEEPABLE),
        entry(HASH, "HASH", Any, OTHER_KEY, SLEEPABLE),
        entry(ARRAY, "ARRAY", Any, ARRAY_KEY, SLEEPABLE),
        entry(PROG_ARRAY, "PROG_ARRAY", Program, ARRAY_KEY, NOT_SLEEPABLE),
        entry(
            PERF_EVENT_ARRAY,
            "PERF_EVENT_ARRAY",
            Any,
            ARRAY_KEY,
            NOT_SLEEPABLE,
        ),
        entry(PERCPU_HASH, "PERCPU_HASH", Any, OTHER_KEY, SLEEPABLE),
        entry(PERCPU_ARRAY, "PERCPU_ARRAY", Any, ARRAY_KEY, SLEEPABLE),
        entry(STACK_TRACE, "STACK_TRACE", Any, OTHER_KEY, NOT_SLEEPABLE),
        entry(CGROUP_ARRAY, "CGROUP_ARRAY", Any, ARRAY_KEY, NOT_SLEEPABLE),
        entry(LRU_HASH, "LRU_HASH", Any, OTHER_KEY, SLEEPABLE),
        entry(
            LRU_PERCPU_HASH,
            "LRU_PERCPU_HASH",
            Any,
            OTHER_KEY,
            SLEEPABLE,
        ),
        entry(LPM_TRIE, "LPM_TRIE", Any, OTHER_KEY, NOT_SLEEPABLE),
        entry(ARRAY_OF_MAPS, "ARRAY_OF_MAPS", Map, ARRAY_KEY, SLEEPABLE),
        entry(HASH_OF_MAPS, "HASH_OF_MAPS", Map, OTHER_KEY, SLEEPABLE),
        entry(DEVMAP, "DEVMAP", Any, ARRAY_KEY, NOT_SLEEPABLE),
        entry(SOCKMAP, "SOCKMAP", Any, ARRAY_KEY, NOT_SLEEPABLE),
        entry(CPUMAP, "CPUMAP", Any, ARRAY_KEY, NOT_SLEEPABLE),
        entry(XSKMAP, "XSKMAP", Any, ARRAY_KEY, NOT_SLEEPABLE),
        entry(SOCKHASH, "SOCKHASH", Any, OTHER_KEY, NOT_SLEEPABLE),
        one_per_program(entry(
            CGROUP_STORAGE,
            "CGROUP_STORAGE",
            Any,
            OTHER_KEY,
            NOT_SLEEPABLE,
        )),
        entry(
            REUSEPORT_SOCKARRAY,
            "REUSEPORT_SOCKARRAY",
            Any,
            ARRAY_KEY,
            NOT_SLEEPABLE,
        ),
        one_per_program(entry(
            PERCPU_CGROUP_STORAGE,
            "PERCPU_CGROUP_STORAGE",
            Any,
            OTHER_KEY,
            NOT_SLEEPABLE,
        )),
        entry(QUEUE, "QUEUE", Any, OTHER_KEY, SLEEPABLE),
        entry(STACK, "STACK", Any, OTHER_KEY, SLEEPABLE),
        entry(SK_STORAGE, "SK_STORAGE", Any, OTHER_KEY, SLEEPABLE),
        entry(DEVMAP_HASH, "DEVMAP_HASH", Any, OTHER_KEY, NOT_SLEEPABLE),
        entry(STRUCT_OPS, "STRUCT_OPS", Any, OTHER_KEY, NOT_SLEEPABLE),
        entry(RINGBUF, "RINGBUF", Any, OTHER_KEY, SLEEPABLE),
        entry(INODE_STORAGE, "INODE_STORAGE", Any, OTHER_KEY, SLEEPABLE),
        entry(TASK_STORAGE, "TASK_STORAGE", Any, OTHER_KEY, SLEEPABLE),
        entry(BLOOM_FILTER, "BLOOM_FILTER", Any, OTHER_KEY, NOT_SLEEPABLE),
        entry(USER_RINGBUF, "USER_RINGBUF", Any, OTHER_KEY, SLEEPABLE),
        entry(CGRP_STORAGE, "CGRP_STORAGE", Any, OTHER_KEY, SLEEPABLE),
        entry(ARENA, "ARENA", Any, OTHER_KEY, SLEEPABLE),
    ]
}

// ── get_map_type_linux ─────────────────────────────────────────────

/// Convert a platform-specific map type number to an `EbpfMapType`.
fn get_map_type_linux(platform_specific_type: u32) -> EbpfMapType {
    let types = linux_map_types();
    let index = platform_specific_type as usize;
    if index == 0 || index >= types.len() {
        return types[0].clone();
    }
    let mut t = types[index].clone();
    // On non-Linux the table entries have platform_specific_type == index
    // already (since we built them that way), but set it explicitly to match
    // the C++ behaviour on non-Linux builds where BPF_MAP_TYPE_* is 0.
    t.platform_specific_type = platform_specific_type;
    t
}

// ── Legacy maps sections ───────────────────────────────────────────

/// How the records of a legacy maps section name the inner map of a map of maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InnerMapNaming {
    /// The record has no field for it.
    None,
    /// `BpfLoadMapDef::inner_map_idx`: the position of the inner map in the table of maps.
    ByIndex,
    /// `BpfElfMapDef::inner_id`: the id of the inner map.
    ById,
}

/// A legacy record carries no tag saying which loader's struct it is. Loaders go by its size, and
/// so does this:
/// - up to 20 bytes: libbpf's `struct bpf_map_def`, which ends with map_flags. No field names an
///   inner map.
/// - 24 or 28 bytes: `BpfLoadMapDef`, the struct of the kernel samples' loader, with or without
///   numa_node.
/// - 32 or 36 bytes: iproute2's `struct bpf_elf_map`, with or without inner_idx. iproute2 reads a
///   record shorter than its struct as one padded with zeros, so a 32-byte record still has
///   inner_id.
/// - longer: no known layout, so no field is known to name an inner map.
///
/// iproute2 also accepts records of 28 bytes and less. They end before inner_id, so it creates no
/// map of maps from them, and reading them the other loaders' way gives such a map no meaning that
/// iproute2 gives it another.
fn inner_map_naming(map_def_size: usize) -> InnerMapNaming {
    const INNER_MAP_IDX_END: usize = std::mem::offset_of!(BpfLoadMapDef, inner_map_idx) + 4;
    if map_def_size < INNER_MAP_IDX_END {
        InnerMapNaming::None
    } else if map_def_size <= std::mem::size_of::<BpfLoadMapDef>() {
        InnerMapNaming::ByIndex
    } else if map_def_size <= std::mem::size_of::<BpfElfMapDef>() {
        InnerMapNaming::ById
    } else {
        InnerMapNaming::None
    }
}

/// The fields of a legacy record as words in native byte order. The words that a short record lacks
/// are 0, and what a long one has beyond them is left out.
fn legacy_record_words<const N: usize>(record: &[u8]) -> [u32; N] {
    let mut words = [0u32; N];
    let mut padded = vec![0u8; N * 4];
    let copy_len = record.len().min(padded.len());
    padded[..copy_len].copy_from_slice(&record[..copy_len]);
    for (word, chunk) in words.iter_mut().zip(padded.as_chunks::<4>().0) {
        *word = u32::from_ne_bytes(*chunk);
    }
    words
}

/// For each record of a legacy maps section, the position in the table of maps of the inner map it
/// names, or `NO_INNER_MAP_FD`. The first record of the section will be at position `base_index`.
///
/// A lookup in a map of maps is analyzed as yielding the map named here, so this must be the map the
/// loader gives the kernel as the inner map: the kernel then lets only maps of that type, key size
/// and value size into the outer map. A record that names none must get none. Reading a missing
/// field as 0 would name the first map.
///
/// Only a map of maps names an inner map. In other records loaders ignore the field, and so does
/// this function.
fn legacy_inner_map_indices(
    records: &[&[u8]],
    map_def_size: usize,
    base_index: usize,
) -> Result<Vec<i32>, UnmarshalError> {
    let mut result = vec![NO_INNER_MAP_FD; records.len()];
    let naming = inner_map_naming(map_def_size);
    if naming == InnerMapNaming::None {
        return Ok(result);
    }
    // Both structs fit in a BpfElfMapDef and share the fields up to flags. The bytes a shorter
    // record lacks are 0.
    let defs: Vec<BpfElfMapDef> = records
        .iter()
        .map(|record| {
            let words: [u32; 9] = legacy_record_words(record);
            BpfElfMapDef {
                map_type: words[0],
                size_key: words[1],
                size_value: words[2],
                max_elem: words[3],
                flags: words[4],
                id: words[5],
                pinning: words[6],
                inner_id: words[7],
                inner_idx: words[8],
            }
        })
        .collect();
    for (i, def) in defs.iter().enumerate() {
        if get_map_type_linux(def.map_type).value_type != EbpfMapValueType::Map {
            continue;
        }
        if naming == InnerMapNaming::ByIndex {
            // The word after flags. resolve_inner_map_references_linux checks that it is a
            // position in the table.
            let inner_map_idx = def.id;
            result[i] = i32::try_from(inner_map_idx).map_err(|_| {
                UnmarshalError(format!(
                    "bad inner map index {inner_map_idx} for map {}",
                    base_index + i
                ))
            })?;
            continue;
        }
        // iproute2 (bpf_find_map_id in lib/bpf_legacy.c) takes the first map of the object with
        // this id, and refuses to load a map of maps whose inner_id is 0 or is the id of no map.
        let inner_id = def.inner_id;
        if inner_id == 0 {
            continue;
        }
        let inner = defs
            .iter()
            .position(|other| other.id == inner_id)
            .ok_or_else(|| {
                UnmarshalError(format!(
                    "unknown inner map id {inner_id} for map {}",
                    base_index + i
                ))
            })?;
        result[i] = (base_index + inner) as i32;
    }
    Ok(result)
}

/// Stub for `find_map_descriptor` (defined in `elf_loader.cpp`).
/// Searches the map descriptor list for a map with the given fd.
fn find_map_descriptor(map_descriptors: &[EbpfMapDescriptor], map_fd: i32) -> Option<usize> {
    map_descriptors.iter().position(|m| m.original_fd == map_fd)
}

// ── parse_maps_section_linux ───────────────────────────────────────

/// Parse legacy map records from the raw "maps" section data.
fn parse_maps_section_linux(
    map_descriptors: &mut Vec<EbpfMapDescriptor>,
    data: &[u8],
    record_size: usize,
    count: usize,
    options: &EbpfVerifierOptions,
) -> Result<(), UnmarshalError> {
    let records: Vec<&[u8]> = data.chunks_exact(record_size).take(count).collect();
    if records.len() != count {
        return Err(UnmarshalError(
            "Malformed legacy maps section: truncated record".into(),
        ));
    }
    let mapdefs: Vec<BpfLoadMapDef> = records.iter().map(|r| parse_map_def_record(r)).collect();
    let inner_map_indices = legacy_inner_map_indices(&records, record_size, map_descriptors.len())?;

    // The fd is the only identity a map has in the analysis (get_map_descriptor_linux returns the
    // first descriptor carrying it), so every definition gets its own mock fd even when its shape
    // matches an earlier one: maps of the same shape can still differ in type, inner map and
    // address.
    // +1 so 0 is the null FD.
    let types: Vec<u32> = mapdefs.iter().map(|s| s.map_type).collect();
    let mock_fds = mock_map_fds_by_type(&types, map_descriptors.len() as i32 + 1);

    for (i, s) in mapdefs.iter().enumerate() {
        let original_fd = if options.mock_map_fds {
            mock_fds[i]
        } else {
            create_map_linux(s.map_type, s.key_size, s.value_size, s.max_entries)
        };
        map_descriptors.push(EbpfMapDescriptor {
            original_fd,
            map_type: s.map_type,
            key_size: s.key_size,
            value_size: s.value_size,
            max_entries: s.max_entries,
            // A position; see resolve_inner_map_references_linux.
            inner_map_fd: inner_map_indices[i],
            name: String::new(),
            is_inner_map_template: false,
            program_access: map_flags_to_program_access(s.map_flags)?,
        });
    }
    Ok(())
}

fn parse_map_def_record(record: &[u8]) -> BpfLoadMapDef {
    let words: [u32; 7] = legacy_record_words(record);
    BpfLoadMapDef {
        map_type: words[0],
        key_size: words[1],
        value_size: words[2],
        max_entries: words[3],
        map_flags: words[4],
        inner_map_idx: words[5],
        numa_node: words[6],
    }
}

// ── resolve_inner_map_references_linux ─────────────────────────────

/// Replace the position that `parse_maps_section_linux` left in each `inner_map_fd` by
/// the fd of the map there.
fn resolve_inner_map_references_linux(
    map_descriptors: &mut [EbpfMapDescriptor],
) -> Result<(), UnmarshalError> {
    let len = map_descriptors.len();
    for i in 0..len {
        let inner = map_descriptors[i].inner_map_fd;
        if inner == NO_INNER_MAP_FD {
            continue;
        }
        if inner < 0 || (inner as usize) >= len {
            return Err(UnmarshalError(format!(
                "bad inner map index {inner} for map {i}"
            )));
        }
        map_descriptors[i].inner_map_fd = map_descriptors[inner as usize].original_fd;
    }
    Ok(())
}

// ── create_map_linux ───────────────────────────────────────────────

/// Try to allocate a Linux map via the real `bpf()` syscall.
///
/// Only invoked when `options.mock_map_fds` is false. The caller handles the
/// mock path via `mock_map_fds_by_type`.
fn create_map_linux(map_type_id: u32, key_size: u32, value_size: u32, _max_entries: u32) -> i32 {
    #[cfg(target_os = "linux")]
    {
        const BPF_MAP_TYPE_HASH: u32 = 1;
        const BPF_F_NO_PREALLOC: u32 = 1;

        let map_flags = if map_type_id == BPF_MAP_TYPE_HASH {
            BPF_F_NO_PREALLOC
        } else {
            0
        };

        match super::sys_bpf::bpf_map_create(map_type_id, key_size, value_size, 20, map_flags) {
            Ok(fd) => fd,
            Err(err) => {
                eprintln!("Failed to create map, {err}");
                eprintln!(
                    "Map:\n map_type = {map_type_id}\n key_size = {key_size}\n value_size = {value_size}\n max_entries = 20\n map_flags = {map_flags}"
                );
                std::process::exit(2);
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (map_type_id, key_size, value_size);
        panic!("cannot create a Linux map on a non-Linux platform");
    }
}

// ── get_map_descriptor_linux ───────────────────────────────────────

/// Look up a map descriptor by its file descriptor.
///
/// Returns a reference to the descriptor, or an error if not found.
fn get_map_descriptor_linux(
    map_descriptors: &[EbpfMapDescriptor],
    map_fd: i32,
) -> Result<&EbpfMapDescriptor, UnmarshalError> {
    // First check if we already have the map descriptor cached.
    if let Some(idx) = find_map_descriptor(map_descriptors, map_fd) {
        return Ok(&map_descriptors[idx]);
    }

    // This fd was not created from the maps section of an ELF file,
    // but it may be an fd created by an app before calling the verifier.
    // In this case, we would like to query the map descriptor info
    // (key size, value size) from the execution context, but this is
    // not yet supported on Linux.
    Err(UnmarshalError(format!("map_fd {map_fd} not found")))
}

// ── LinuxPlatform: EbpfPlatform implementation ─────────────────────

/// The Linux eBPF platform.
///
/// Mirrors C++ `g_ebpf_platform_linux`.  Holds the map descriptor state that
/// the C++ code kept in the global `thread_local_program_info`.
pub struct LinuxPlatform {
    /// Map descriptors accumulated during ELF loading.
    pub map_descriptors: Arc<Vec<EbpfMapDescriptor>>,
    /// Conformance groups bitmask.
    pub conformance_groups: u32,
    /// Context descriptor for the current program type.
    /// Set from `ProgramInfo.program_type.ctx_descriptor` before analysis.
    pub ctx_descriptor: Option<&'static EbpfCtxDescriptor>,
    /// Program type name for helper availability gating when context alone is ambiguous.
    pub program_type_name: Option<String>,
    /// Whether the current program runs in sleepable context (gates `might_sleep` helpers).
    pub is_sleepable: bool,
}

impl LinuxPlatform {
    pub fn new() -> Self {
        Self {
            map_descriptors: Arc::default(),
            conformance_groups: conformance_groups::DEFAULT_GROUPS | conformance_groups::PACKET,
            ctx_descriptor: None,
            program_type_name: None,
            is_sleepable: false,
        }
    }

    pub fn set_program_type(&mut self, program_type: &EbpfProgramType) {
        self.ctx_descriptor = program_type.ctx_descriptor;
        self.program_type_name = Some(program_type.name.clone());
        self.is_sleepable = program_type.is_sleepable;
    }
}

impl Default for LinuxPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl EbpfPlatform for LinuxPlatform {
    fn get_program_type(&self, section: &str, path: &str) -> EbpfProgramType {
        get_program_type_linux(section, path)
    }

    fn get_helper_prototype(&self, n: i32) -> &HelperPrototype {
        spec_prototypes::get_helper_prototype(n)
    }

    fn try_get_helper_prototype(&self, n: i32) -> Option<&HelperPrototype> {
        spec_prototypes::try_get_helper_prototype(n)
    }

    fn is_helper_usable(&self, n: i32) -> bool {
        spec_prototypes::is_helper_usable(
            n,
            self.ctx_descriptor,
            self.program_type_name.as_deref(),
            self.is_sleepable,
        )
    }

    fn resolve_ksym_btf_id(&self, name: &str) -> Option<KsymBtfId> {
        // Synthetic BTF IDs for test/sample kfunc symbols.  IDs 20001-20012, 21000 are
        // intentionally NOT in kfunc_prototypes — they exist only to exercise the ELF
        // relocation rewrite path and will fail prototype lookup during verification.
        // IDs 1009-1010 (cpumask) have prototype entries; 1010 is KF_RELEASE and is rejected by
        // make_kfunc_call_result.
        // In production, the platform callout resolves to real kernel/module BTF IDs.
        match name {
            "bpf_skb_ct_lookup" => Some(KsymBtfId {
                btf_id: 20001,
                module: 0,
            }),
            "bpf_ct_release" => Some(KsymBtfId {
                btf_id: 20002,
                module: 0,
            }),
            "bpf_fentry_test1" => Some(KsymBtfId {
                btf_id: 20003,
                module: 0,
            }),
            "bpf_cpumask_create" => Some(KsymBtfId {
                btf_id: 1009,
                module: 0,
            }),
            "bpf_cpumask_release" => Some(KsymBtfId {
                btf_id: 1010,
                module: 0,
            }),
            "bpf_kfunc_call_test_mem_len_pass1" => Some(KsymBtfId {
                btf_id: 20007,
                module: 0,
            }),
            "tcp_cong_avoid_ai" => Some(KsymBtfId {
                btf_id: 20008,
                module: 0,
            }),
            "tcp_reno_cong_avoid" => Some(KsymBtfId {
                btf_id: 20009,
                module: 0,
            }),
            "tcp_reno_undo_cwnd" => Some(KsymBtfId {
                btf_id: 20010,
                module: 0,
            }),
            "tcp_slow_start" => Some(KsymBtfId {
                btf_id: 20011,
                module: 0,
            }),
            "bpf_map_sum_elem_count" => Some(KsymBtfId {
                btf_id: 20012,
                module: 0,
            }),
            "bpf_testmod_test_mod_kfunc" => Some(KsymBtfId {
                btf_id: 21000,
                module: 1,
            }),
            _ => None,
        }
    }

    fn resolve_builtin_call(&self, name: &str) -> Option<i32> {
        match name {
            "memset" => Some(LINUX_BUILTIN_CALL_MEMSET),
            "memcpy" => Some(LINUX_BUILTIN_CALL_MEMCPY),
            "memmove" => Some(LINUX_BUILTIN_CALL_MEMMOVE),
            "memcmp" => Some(LINUX_BUILTIN_CALL_MEMCMP),
            _ => {
                if let Some(helper_id) = spec_prototypes::resolve_helper_id(name) {
                    return Some(helper_id);
                }
                if !name.is_empty() {
                    return Some(LINUX_BUILTIN_CALL_EXTERN_UNSPEC);
                }
                None
            }
        }
    }

    fn get_builtin_call(&self, id: i32) -> Option<Call> {
        let reg1 = Reg { v: 1 };
        let reg2 = Reg { v: 2 };
        let reg3 = Reg { v: 3 };
        match id {
            LINUX_BUILTIN_CALL_MEMSET => Some(builtin_call(
                "memset",
                id,
                vec![ArgSingle {
                    kind: ArgSingleKind::Anything,
                    or_null: false,
                    reg: reg2,
                }],
                vec![ArgPair {
                    kind: ArgPairKind::PtrToWritableMem,
                    or_null: false,
                    mem: reg1,
                    size: reg3,
                    can_be_zero: false,
                }],
                Some(reg1),
            )),
            LINUX_BUILTIN_CALL_MEMCPY | LINUX_BUILTIN_CALL_MEMMOVE => Some(builtin_call(
                if id == LINUX_BUILTIN_CALL_MEMCPY {
                    "memcpy"
                } else {
                    "memmove"
                },
                id,
                vec![],
                vec![
                    ArgPair {
                        kind: ArgPairKind::PtrToWritableMem,
                        or_null: false,
                        mem: reg1,
                        size: reg3,
                        can_be_zero: false,
                    },
                    ArgPair {
                        kind: ArgPairKind::PtrToReadableMem,
                        or_null: false,
                        mem: reg2,
                        size: reg3,
                        can_be_zero: false,
                    },
                ],
                Some(reg1),
            )),
            LINUX_BUILTIN_CALL_MEMCMP => Some(builtin_call(
                "memcmp",
                id,
                vec![],
                vec![
                    ArgPair {
                        kind: ArgPairKind::PtrToReadableMem,
                        or_null: false,
                        mem: reg1,
                        size: reg3,
                        can_be_zero: false,
                    },
                    ArgPair {
                        kind: ArgPairKind::PtrToReadableMem,
                        or_null: false,
                        mem: reg2,
                        size: reg3,
                        can_be_zero: false,
                    },
                ],
                None,
            )),
            LINUX_BUILTIN_CALL_EXTERN_UNSPEC => Some(Call {
                func: id,
                kind: CallKind::Builtin,
                module: 0,
                name: Rc::from("extern_unspecified"),
                is_supported: true,
                unsupported_reason: Rc::from(""),
                contract: crate::ir::syntax::CallContract {
                    reallocate_packet: true,
                    singles: vec![
                        ArgSingle {
                            kind: ArgSingleKind::Anything,
                            or_null: false,
                            reg: reg1,
                        },
                        ArgSingle {
                            kind: ArgSingleKind::Anything,
                            or_null: false,
                            reg: reg2,
                        },
                        ArgSingle {
                            kind: ArgSingleKind::Anything,
                            or_null: false,
                            reg: reg3,
                        },
                        ArgSingle {
                            kind: ArgSingleKind::Anything,
                            or_null: false,
                            reg: Reg { v: 4 },
                        },
                        ArgSingle {
                            kind: ArgSingleKind::Anything,
                            or_null: false,
                            reg: Reg { v: 5 },
                        },
                    ],
                    ..Default::default()
                },
                stack_frame_prefix: Rc::from(""),
            }),
            _ => None,
        }
    }

    fn resolve_kfunc_call(
        &self,
        btf_id: i32,
        module: i16,
        info: &ProgramInfo,
    ) -> Result<Call, String> {
        kfunc::make_kfunc_call_result(btf_id, module, Some(info))
    }

    fn map_record_size(&self) -> usize {
        std::mem::size_of::<BpfLoadMapDef>()
    }

    fn parse_maps_section(
        &mut self,
        descriptors: &mut Vec<EbpfMapDescriptor>,
        data: &[u8],
        record_size: usize,
        count: usize,
        options: &EbpfVerifierOptions,
    ) -> Result<(), UnmarshalError> {
        parse_maps_section_linux(descriptors, data, record_size, count, options)
    }

    fn resolve_inner_map_references(
        &self,
        descriptors: &mut Vec<EbpfMapDescriptor>,
    ) -> Result<(), UnmarshalError> {
        resolve_inner_map_references_linux(descriptors)
    }

    fn get_map_descriptor(&self, map_fd: i32) -> Option<&EbpfMapDescriptor> {
        get_map_descriptor_linux(&self.map_descriptors, map_fd).ok()
    }

    fn get_map_type(&self, platform_specific_type: u32) -> EbpfMapType {
        get_map_type_linux(platform_specific_type)
    }

    fn sock_common_layout(&self) -> Option<&'static EbpfStructDescriptor> {
        Some(&descr::BPF_SOCK_COMMON_LAYOUT)
    }

    fn supported_conformance_groups(&self) -> u32 {
        self.conformance_groups
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cgroup_sock_addr_prefixes_map_to_sock_addr_program_type() {
        for section in [
            "cgroup/bind4",
            "cgroup/sendmsg6",
            "cgroup/connect6",
            "cgroup/recvmsg4",
            "cgroup/getpeername6",
            "cgroup/getsockname4",
        ] {
            let program_type = get_program_type_linux(section, "");
            assert_eq!(program_type.name, "cgroup_sock_addr");
            assert_eq!(program_type.ctx_descriptor, Some(&SOCK_ADDR_DESCR));
        }
    }

    #[test]
    fn test_socket_cookie_helper_is_not_fully_context_agnostic() {
        let mut platform = LinuxPlatform::new();

        let cgroup_sock_addr = get_program_type_linux("cgroup/connect4", "");
        platform.set_program_type(&cgroup_sock_addr);
        assert!(platform.is_helper_usable(46)); // get_socket_cookie

        let xdp = get_program_type_linux("xdp", "");
        platform.set_program_type(&xdp);
        assert!(!platform.is_helper_usable(46));

        platform.set_program_type(&cgroup_sock_addr);
        assert!(!platform.is_helper_usable(47)); // get_socket_uid remains skb-only
    }

    #[test]
    fn test_new_linux_map_type_entries_are_present() {
        let arena = get_map_type_linux(bpf_map_type::ARENA);
        assert_eq!(arena.name, "ARENA");
        assert_eq!(arena.platform_specific_type, bpf_map_type::ARENA);

        let cgrp_storage = get_map_type_linux(bpf_map_type::CGRP_STORAGE);
        assert_eq!(cgrp_storage.name, "CGRP_STORAGE");
        assert_eq!(
            cgrp_storage.platform_specific_type,
            bpf_map_type::CGRP_STORAGE
        );

        let user_ringbuf = get_map_type_linux(bpf_map_type::USER_RINGBUF);
        assert_eq!(user_ringbuf.name, "USER_RINGBUF");
        assert_eq!(
            user_ringbuf.platform_specific_type,
            bpf_map_type::USER_RINGBUF
        );
    }

    #[test]
    fn test_raw_tracepoint_program_types_are_privileged() {
        let raw_tp = get_program_type_linux("raw_tracepoint/sys_enter", "");
        assert_eq!(raw_tp.name, "raw_tracepoint");
        assert!(raw_tp.is_privileged);

        let raw_tp_w = get_program_type_linux("raw_tracepoint.w/sched_switch", "");
        assert_eq!(raw_tp_w.name, "raw_tracepoint_writable");
        assert!(raw_tp_w.is_privileged);
    }

    #[test]
    fn test_builtin_relocation_resolver_maps_known_libc_builtins() {
        let platform = LinuxPlatform::new();
        let memset_id = platform.resolve_builtin_call("memset");
        let memcpy_id = platform.resolve_builtin_call("memcpy");
        let memmove_id = platform.resolve_builtin_call("memmove");
        let memcmp_id = platform.resolve_builtin_call("memcmp");

        assert!(memset_id.is_some());
        assert!(memcpy_id.is_some());
        assert!(memmove_id.is_some());
        assert!(memcmp_id.is_some());

        let memset_call = platform.get_builtin_call(memset_id.unwrap()).unwrap();
        let memcpy_call = platform.get_builtin_call(memcpy_id.unwrap()).unwrap();
        let memmove_call = platform.get_builtin_call(memmove_id.unwrap()).unwrap();
        let memcmp_call = platform.get_builtin_call(memcmp_id.unwrap()).unwrap();

        assert_eq!(&*memset_call.name, "memset");
        assert_eq!(&*memcpy_call.name, "memcpy");
        assert_eq!(&*memmove_call.name, "memmove");
        assert_eq!(&*memcmp_call.name, "memcmp");

        // Unknown non-empty names resolve to EXTERN_UNSPEC.
        let extern_id = platform.resolve_builtin_call("__does_not_exist");
        assert_eq!(extern_id, Some(LINUX_BUILTIN_CALL_EXTERN_UNSPEC));
        let extern_call = platform.get_builtin_call(extern_id.unwrap()).unwrap();
        assert_eq!(&*extern_call.name, "extern_unspecified");
        assert!(extern_call.contract.reallocate_packet);

        // Empty name returns None.
        assert!(platform.resolve_builtin_call("").is_none());
        assert!(platform.get_builtin_call(-999_999).is_none());

        // Known helper names (e.g. "bpf_map_lookup_elem") resolve to their helper ID.
        let helper_id = platform.resolve_builtin_call("bpf_map_lookup_elem");
        assert!(helper_id.is_some());
        assert!(helper_id.unwrap() >= 0);
    }

    #[test]
    fn test_ksym_relocation_resolver_maps_known_kfunc_symbols() {
        let platform = LinuxPlatform::new();

        let known = platform.resolve_ksym_btf_id("bpf_testmod_test_mod_kfunc");
        assert!(known.is_some());
        let known = known.unwrap();
        assert_eq!(known.module, 1);
        assert!(known.btf_id > 0);

        let unknown = platform.resolve_ksym_btf_id("__does_not_exist");
        assert!(unknown.is_none());
    }
}
