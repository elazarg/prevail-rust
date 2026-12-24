// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Linux BPF helper function prototype table.
//!
//! Ports `src/linux/gpl/spec_prototypes.cpp`.  Defines the 212 helper
//! function prototypes (indexed 0..211) and the lookup/usability functions.

use crate::linux::linux_platform::UNKNOWN_PROGRAM_TYPE_NAME;
use crate::linux::spec_type_descriptors::{
    CGROUP_SYSCTL_DESCR, KPROBE_DESCR, LIRC_MODE2_DESCR, PERF_EVENT_DESCR, SK_BUFF,
    SK_BUFF_NO_META, SK_MSG_MD, SK_REUSEPORT_DESCR, SOCK_ADDR_DESCR, SOCK_OPS_DESCR, TRACING_DESCR,
    XDP_MD,
};
use crate::spec::ebpf_base::{EbpfArgumentType, EbpfCtxDescriptor, EbpfReturnType};

// ── Short aliases for readability ──────────────────────────────────
//
// Both EbpfReturnType and EbpfArgumentType have an `Unsupported` variant,
// so we import each enum's variants except `Unsupported` and define
// unambiguous aliases.

use EbpfArgumentType::{
    Anything, ConstAllocSizeOrZero, ConstSize, ConstSizeOrZero, DontCare, PtrToAllocMem,
    PtrToBtfId, PtrToBtfIdSockCommon, PtrToCtx, PtrToCtxOrNull, PtrToFunc, PtrToInt, PtrToLong,
    PtrToMap, PtrToMapKey, PtrToMapOfPrograms, PtrToMapValue, PtrToPercpuBtfId, PtrToReadWriteMem,
    PtrToReadWriteMemOrNull, PtrToReadableMem, PtrToReadableMemOrNull, PtrToSockCommon,
    PtrToSpinLock, PtrToStackOrNull, PtrToTimer, PtrToUninitMapValue, PtrToWritableMem,
    PtrToWritableMemOrNull,
};
use EbpfReturnType::{
    Integer, PtrToAllocMemOrNull, PtrToBtfIdOrNull, PtrToMapValueOrNull, PtrToMemOrBtfId,
    PtrToMemOrBtfIdOrNull, PtrToSockCommonOrNull, PtrToSocketOrNull, PtrToTcpSocketOrNull,
    VoidOrNoReturnIfSucceed,
};

/// Return type: unsupported helper.
const RET_UNSUPPORTED: EbpfReturnType = EbpfReturnType::Unsupported;

/// Argument type: unsupported argument.
const ARG_UNSUPPORTED: EbpfArgumentType = EbpfArgumentType::Unsupported;

// ── Rust-native helper prototype ───────────────────────────────────

/// Rust-native helper function prototype (no raw pointers).
pub struct HelperPrototype {
    pub name: &'static str,
    pub return_type: EbpfReturnType,
    pub argument_type: [EbpfArgumentType; 5],
    pub reallocate_packet: bool,
    pub ctx_descriptor: Option<&'static EbpfCtxDescriptor>,
    pub unsupported: bool,
    /// Whether this helper may sleep — forbidden in non-sleepable programs.
    pub might_sleep: bool,
    /// Bitmask of argument positions (bit i covers R(i+1), for i in 0..=4) that must be provably zero.
    pub zero_args_mask: u8,
    /// Bitmask of platform-specific map types accepted by this helper. Zero means any.
    pub allowed_map_types: u64,
    /// Whether this helper adds, replaces or removes elements of the map passed to it, which a
    /// map that is read-only for the program forbids.
    pub modifies_map: bool,
}

/// Returns a single-bit mask for the given map type (or 0 if out of range). Mirrors
/// upstream `map_type_bit`. Use bitwise-OR to combine when a helper accepts multiple types.
pub const fn map_type_bit(map_type: u32) -> u64 {
    if map_type < 64 { 1u64 << map_type } else { 0 }
}

// ── Helper macros ──────────────────────────────────────────────────

/// Shorthand for a prototype with only `name` and `return_type` (no args, no side-effects).
impl HelperPrototype {
    /// Set the set of platform-specific map types accepted by this helper.
    /// Bit N corresponds to map type N. Zero means any map type is accepted.
    pub const fn with_allowed_map_types(mut self, mask: u64) -> Self {
        self.allowed_map_types = mask;
        self
    }

    /// Mark a helper that adds, replaces or removes elements of the map passed to it.
    pub const fn modifying_map(mut self) -> Self {
        self.modifies_map = true;
        self
    }
}

macro_rules! proto {
    ($name:expr, $ret:expr) => {
        HelperPrototype {
            name: $name,
            return_type: $ret,
            argument_type: [DontCare, DontCare, DontCare, DontCare, DontCare],
            reallocate_packet: false,
            ctx_descriptor: None,
            unsupported: false,
            might_sleep: false,
            zero_args_mask: 0,
            allowed_map_types: 0,
            modifies_map: false,
        }
    };
    ($name:expr, $ret:expr, [$($arg:expr),*]) => {
        proto!($name, $ret, [$($arg),*], false, None, false, false, 0)
    };
    ($name:expr, $ret:expr, [$($arg:expr),*], realloc) => {
        proto!($name, $ret, [$($arg),*], true, None, false, false, 0)
    };
    ($name:expr, $ret:expr, [$($arg:expr),*], ctx = $ctx:expr) => {
        proto!($name, $ret, [$($arg),*], false, Some($ctx), false, false, 0)
    };
    ($name:expr, $ret:expr, [$($arg:expr),*], realloc, ctx = $ctx:expr) => {
        proto!($name, $ret, [$($arg),*], true, Some($ctx), false, false, 0)
    };
    ($name:expr, $ret:expr, [$($arg:expr),*], unsupported) => {
        proto!($name, $ret, [$($arg),*], false, None, true, false, 0)
    };
    ($name:expr, $ret:expr, [$($arg:expr),*], might_sleep) => {
        proto!($name, $ret, [$($arg),*], false, None, false, true, 0)
    };
    ($name:expr, $ret:expr, [$($arg:expr),*], zero_args = $mask:expr) => {
        proto!($name, $ret, [$($arg),*], false, None, false, false, $mask)
    };
    ($name:expr, $ret:expr, [$($arg:expr),*], zero_args = $mask:expr, ctx = $ctx:expr) => {
        proto!($name, $ret, [$($arg),*], false, Some($ctx), false, false, $mask)
    };
    ($name:expr, $ret:expr, [$($arg:expr),*], $realloc:expr, $ctx:expr, $unsup:expr, $might_sleep:expr, $zero_mask:expr) => {{
        // Pad the argument list to exactly 5 entries with DontCare.
        const ARGS: &[EbpfArgumentType] = &[$($arg),*];
        HelperPrototype {
            name: $name,
            return_type: $ret,
            argument_type: [
                if ARGS.len() > 0 { ARGS[0] } else { DontCare },
                if ARGS.len() > 1 { ARGS[1] } else { DontCare },
                if ARGS.len() > 2 { ARGS[2] } else { DontCare },
                if ARGS.len() > 3 { ARGS[3] } else { DontCare },
                if ARGS.len() > 4 { ARGS[4] } else { DontCare },
            ],
            reallocate_packet: $realloc,
            ctx_descriptor: $ctx,
            unsupported: $unsup,
            might_sleep: $might_sleep,
            zero_args_mask: $zero_mask,
            allowed_map_types: 0,
            modifies_map: false,
        }
    }};
}

// Map-type bitmask constants for HelperPrototype::allowed_map_types.
// Values match the BPF_MAP_TYPE_* enum in the kernel UAPI.
const MT_HASH: u64 = map_type_bit(1);
const MT_ARRAY: u64 = map_type_bit(2);
const MT_PERF_EVENT_ARRAY: u64 = map_type_bit(4);
const MT_PERCPU_HASH: u64 = map_type_bit(5);
const MT_PERCPU_ARRAY: u64 = map_type_bit(6);
const MT_STACK_TRACE: u64 = map_type_bit(7);
const MT_CGROUP_ARRAY: u64 = map_type_bit(8);
const MT_LRU_HASH: u64 = map_type_bit(9);
const MT_LRU_PERCPU_HASH: u64 = map_type_bit(10);
const MT_LPM_TRIE: u64 = map_type_bit(11);
const MT_ARRAY_OF_MAPS: u64 = map_type_bit(12);
const MT_HASH_OF_MAPS: u64 = map_type_bit(13);
const MT_DEVMAP: u64 = map_type_bit(14);
const MT_SOCKMAP: u64 = map_type_bit(15);
const MT_CPUMAP: u64 = map_type_bit(16);
const MT_XSKMAP: u64 = map_type_bit(17);
const MT_SOCKHASH: u64 = map_type_bit(18);
const MT_CGROUP_STORAGE: u64 = map_type_bit(19);
const MT_REUSEPORT_SOCKARRAY: u64 = map_type_bit(20);
const MT_PERCPU_CGROUP_STORAGE: u64 = map_type_bit(21);
const MT_QUEUE: u64 = map_type_bit(22);
const MT_STACK: u64 = map_type_bit(23);
const MT_SK_STORAGE: u64 = map_type_bit(24);
const MT_DEVMAP_HASH: u64 = map_type_bit(25);
const MT_RINGBUF: u64 = map_type_bit(27);
const MT_INODE_STORAGE: u64 = map_type_bit(28);
const MT_TASK_STORAGE: u64 = map_type_bit(29);
const MT_BLOOM_FILTER: u64 = map_type_bit(30);
const MT_USER_RINGBUF: u64 = map_type_bit(31);
const MT_CGRP_STORAGE: u64 = map_type_bit(32);
/// Map types whose elements are plain value_size-byte buffers, which is what the generic map
/// helpers (lookup/update/delete) model. Every other map type either returns something else
/// from a lookup (a socket, an inner map, an ERR_PTR) or has dedicated helpers.
const MT_GENERIC: u64 = MT_HASH
    | MT_ARRAY
    | MT_PERCPU_HASH
    | MT_PERCPU_ARRAY
    | MT_LRU_HASH
    | MT_LRU_PERCPU_HASH
    | MT_LPM_TRIE;

// ── Prototype table ────────────────────────────────────────────────
//
// 212 entries, indexed 0..211, matching the C++ `prototypes[]` array.
// Each entry corresponds to a BPF helper function ID.

pub static PROTOTYPES: [HelperPrototype; 212] = [
    // 0: unspec
    proto!("unspec", RET_UNSUPPORTED),
    // 1: map_lookup_elem
    proto!(
        "map_lookup_elem",
        PtrToMapValueOrNull,
        [PtrToMap, PtrToMapKey, DontCare, DontCare, DontCare]
    )
    // The kernel also allows SOCKMAP, SOCKHASH and XSKMAP (the lookup returns a socket) and
    // DEVMAP and DEVMAP_HASH (a read-only value); neither is the writable value_size-byte
    // buffer that the transformer models as the result of a lookup on a non-map-of-maps map.
    .with_allowed_map_types(MT_GENERIC | MT_ARRAY_OF_MAPS | MT_HASH_OF_MAPS),
    // 2: map_update_elem
    proto!(
        "map_update_elem",
        Integer,
        [PtrToMap, PtrToMapKey, PtrToMapValue, Anything, DontCare]
    )
    // The kernel also allows SOCKMAP and SOCKHASH, where the value argument must be a socket.
    .with_allowed_map_types(MT_GENERIC)
    .modifying_map(),
    // 3: map_delete_elem
    proto!(
        "map_delete_elem",
        Integer,
        [PtrToMap, PtrToMapKey, DontCare, DontCare, DontCare]
    )
    // The kernel also allows SOCKMAP and SOCKHASH for some program types.
    .with_allowed_map_types(MT_GENERIC)
    .modifying_map(),
    // 4: probe_read
    proto!(
        "probe_read",
        Integer,
        [PtrToWritableMem, ConstSizeOrZero, Anything]
    ),
    // 5: ktime_get_ns
    proto!("ktime_get_ns", Integer),
    // 6: trace_printk
    proto!("trace_printk", Integer, [PtrToReadableMem, ConstSize]),
    // 7: get_prandom_u32
    proto!("get_prandom_u32", Integer),
    // 8: get_smp_processor_id
    proto!("get_smp_processor_id", Integer),
    // 9: skb_store_bytes
    proto!(
        "skb_store_bytes",
        Integer,
        [PtrToCtx, Anything, PtrToReadableMem, ConstSize, Anything],
        realloc,
        ctx = &SK_BUFF
    ),
    // 10: l3_csum_replace
    proto!(
        "l3_csum_replace",
        Integer,
        [PtrToCtx, Anything, Anything, Anything, Anything],
        realloc,
        ctx = &SK_BUFF
    ),
    // 11: l4_csum_replace
    proto!(
        "l4_csum_replace",
        Integer,
        [PtrToCtx, Anything, Anything, Anything, Anything],
        realloc,
        ctx = &SK_BUFF
    ),
    // 12: tail_call
    // Not a function at run time (RET_VOID in the kernel): a failed tail call falls through without
    // setting r0. The target of a successful tail call from a subprogram runs before control returns
    // to the subprogram's caller and may reallocate the packet; like Linux, treat the call as doing so.
    proto!(
        "tail_call",
        VoidOrNoReturnIfSucceed,
        [PtrToCtx, PtrToMapOfPrograms, Anything],
        realloc
    ),
    // 13: clone_redirect
    proto!(
        "clone_redirect",
        Integer,
        [PtrToCtx, Anything, Anything],
        realloc,
        ctx = &SK_BUFF
    ),
    // 14: get_current_pid_tgid
    proto!("get_current_pid_tgid", Integer),
    // 15: get_current_uid_gid
    proto!("get_current_uid_gid", Integer),
    // 16: get_current_comm
    proto!("get_current_comm", Integer, [PtrToWritableMem, ConstSize]),
    // 17: get_cgroup_classid
    proto!("get_cgroup_classid", Integer, [PtrToCtx], ctx = &SK_BUFF),
    // 18: skb_vlan_push
    proto!(
        "skb_vlan_push",
        Integer,
        [PtrToCtx, Anything, Anything],
        realloc,
        ctx = &SK_BUFF
    ),
    // 19: skb_vlan_pop
    proto!("skb_vlan_pop", Integer, [PtrToCtx], realloc, ctx = &SK_BUFF),
    // 20: skb_get_tunnel_key
    proto!(
        "skb_get_tunnel_key",
        Integer,
        [PtrToCtx, PtrToWritableMem, ConstSize, Anything],
        ctx = &SK_BUFF
    ),
    // 21: skb_set_tunnel_key
    proto!(
        "skb_set_tunnel_key",
        Integer,
        [PtrToCtx, PtrToReadableMem, ConstSize, Anything],
        ctx = &SK_BUFF
    ),
    // 22: perf_event_read
    proto!("perf_event_read", Integer, [PtrToMap, Anything])
        .with_allowed_map_types(MT_PERF_EVENT_ARRAY),
    // 23: redirect
    proto!("redirect", Integer, [Anything, Anything]),
    // 24: get_route_realm
    proto!("get_route_realm", Integer, [PtrToCtx], ctx = &SK_BUFF),
    // 25: perf_event_output
    proto!(
        "perf_event_output",
        Integer,
        [
            PtrToCtx,
            PtrToMap,
            Anything,
            PtrToReadableMem,
            ConstSizeOrZero
        ]
    )
    .with_allowed_map_types(MT_PERF_EVENT_ARRAY),
    // 26: skb_load_bytes
    proto!(
        "skb_load_bytes",
        Integer,
        [PtrToCtx, Anything, PtrToWritableMem, ConstSize],
        ctx = &SK_BUFF
    ),
    // 27: get_stackid
    proto!("get_stackid", Integer, [PtrToCtx, PtrToMap, Anything])
        .with_allowed_map_types(MT_STACK_TRACE),
    // 28: csum_diff
    proto!(
        "csum_diff",
        Integer,
        [
            PtrToReadableMemOrNull,
            ConstSizeOrZero,
            PtrToReadableMemOrNull,
            ConstSizeOrZero,
            Anything
        ]
    ),
    // 29: skb_get_tunnel_opt
    proto!(
        "skb_get_tunnel_opt",
        Integer,
        [PtrToCtx, PtrToWritableMem, ConstSize],
        ctx = &SK_BUFF
    ),
    // 30: skb_set_tunnel_opt
    proto!(
        "skb_set_tunnel_opt",
        Integer,
        [PtrToCtx, PtrToReadableMem, ConstSize],
        ctx = &SK_BUFF
    ),
    // 31: skb_change_proto
    proto!(
        "skb_change_proto",
        Integer,
        [PtrToCtx, Anything, Anything],
        realloc,
        ctx = &SK_BUFF
    ),
    // 32: skb_change_type
    proto!(
        "skb_change_type",
        Integer,
        [PtrToCtx, Anything],
        ctx = &SK_BUFF
    ),
    // 33: skb_under_cgroup
    proto!(
        "skb_under_cgroup",
        Integer,
        [PtrToCtx, PtrToMap, Anything],
        ctx = &SK_BUFF
    )
    .with_allowed_map_types(MT_CGROUP_ARRAY),
    // 34: get_hash_recalc
    proto!("get_hash_recalc", Integer, [PtrToCtx], ctx = &SK_BUFF),
    // 35: get_current_task
    proto!("get_current_task", Integer),
    // 36: probe_write_user
    proto!(
        "probe_write_user",
        Integer,
        [Anything, PtrToReadableMem, ConstSize]
    ),
    // 37: current_task_under_cgroup
    proto!("current_task_under_cgroup", Integer, [PtrToMap, Anything])
        .with_allowed_map_types(MT_CGROUP_ARRAY),
    // 38: skb_change_tail
    proto!(
        "skb_change_tail",
        Integer,
        [PtrToCtx, Anything, Anything],
        realloc,
        ctx = &SK_BUFF
    ),
    // 39: skb_pull_data
    proto!(
        "skb_pull_data",
        Integer,
        [PtrToCtx, Anything],
        realloc,
        ctx = &SK_BUFF
    ),
    // 40: csum_update
    proto!("csum_update", Integer, [PtrToCtx, Anything], ctx = &SK_BUFF),
    // 41: set_hash_invalid
    proto!("set_hash_invalid", Integer, [PtrToCtx], ctx = &SK_BUFF),
    // 42: get_numa_node_id
    proto!("get_numa_node_id", Integer),
    // 43: skb_change_head
    proto!(
        "skb_change_head",
        Integer,
        [PtrToCtx, Anything, Anything],
        realloc,
        ctx = &SK_BUFF
    ),
    // 44: xdp_adjust_head
    proto!(
        "xdp_adjust_head",
        Integer,
        [PtrToCtx, Anything],
        realloc,
        ctx = &XDP_MD
    ),
    // 45: probe_read_str
    proto!(
        "probe_read_str",
        Integer,
        [PtrToWritableMem, ConstSizeOrZero, Anything]
    ),
    // 46: get_socket_cookie
    proto!("get_socket_cookie", Integer, [PtrToCtx]),
    // 47: get_socket_uid
    proto!("get_socket_uid", Integer, [PtrToCtx], ctx = &SK_BUFF),
    // 48: set_hash
    proto!("set_hash", Integer, [PtrToCtx, Anything], ctx = &SK_BUFF),
    // 49: setsockopt
    proto!(
        "setsockopt",
        Integer,
        [PtrToCtx, Anything, Anything, PtrToReadableMem, ConstSize]
    ),
    // 50: skb_adjust_room
    proto!(
        "skb_adjust_room",
        Integer,
        [PtrToCtx, Anything, Anything, Anything],
        realloc,
        ctx = &SK_BUFF
    ),
    // 51: redirect_map
    proto!("redirect_map", Integer, [PtrToMap, Anything, Anything])
        .with_allowed_map_types(MT_DEVMAP | MT_DEVMAP_HASH | MT_CPUMAP | MT_XSKMAP),
    // 52: sk_redirect_map
    proto!(
        "sk_redirect_map",
        Integer,
        [PtrToCtx, PtrToMap, Anything, Anything],
        ctx = &SK_BUFF
    )
    .with_allowed_map_types(MT_SOCKMAP),
    // 53: sock_map_update
    proto!(
        "sock_map_update",
        Integer,
        [PtrToCtx, PtrToMap, PtrToMapKey, Anything, DontCare],
        ctx = &SOCK_OPS_DESCR
    )
    .with_allowed_map_types(MT_SOCKMAP),
    // 54: xdp_adjust_meta
    proto!(
        "xdp_adjust_meta",
        Integer,
        [PtrToCtx, Anything],
        realloc,
        ctx = &XDP_MD
    ),
    // 55: perf_event_read_value
    proto!(
        "perf_event_read_value",
        Integer,
        [PtrToMap, Anything, PtrToWritableMem, ConstSize]
    )
    .with_allowed_map_types(MT_PERF_EVENT_ARRAY),
    // 56: perf_prog_read_value
    proto!(
        "perf_prog_read_value",
        Integer,
        [PtrToCtx, PtrToWritableMem, ConstSize],
        ctx = &PERF_EVENT_DESCR
    ),
    // 57: getsockopt
    proto!(
        "getsockopt",
        Integer,
        [PtrToCtx, Anything, Anything, PtrToWritableMem, ConstSize]
    ),
    // 58: override_return
    proto!(
        "override_return",
        Integer,
        [PtrToCtx, Anything],
        ctx = &KPROBE_DESCR
    ),
    // 59: sock_ops_cb_flags_set
    proto!(
        "sock_ops_cb_flags_set",
        Integer,
        [PtrToCtx, Anything],
        ctx = &SOCK_OPS_DESCR
    ),
    // 60: msg_redirect_map
    proto!(
        "msg_redirect_map",
        Integer,
        [PtrToCtx, PtrToMap, Anything, Anything],
        ctx = &SK_MSG_MD
    )
    .with_allowed_map_types(MT_SOCKMAP),
    // 61: msg_apply_bytes
    proto!(
        "msg_apply_bytes",
        Integer,
        [PtrToCtx, Anything],
        ctx = &SK_MSG_MD
    ),
    // 62: msg_cork_bytes
    proto!(
        "msg_cork_bytes",
        Integer,
        [PtrToCtx, Anything],
        ctx = &SK_MSG_MD
    ),
    // 63: msg_pull_data
    proto!(
        "msg_pull_data",
        Integer,
        [PtrToCtx, Anything, Anything, Anything],
        realloc,
        ctx = &SK_MSG_MD
    ),
    // 64: bind
    proto!(
        "bind",
        Integer,
        [PtrToCtx, PtrToReadableMem, ConstSize],
        ctx = &SOCK_ADDR_DESCR
    ),
    // 65: xdp_adjust_tail
    proto!(
        "xdp_adjust_tail",
        Integer,
        [PtrToCtx, Anything],
        realloc,
        ctx = &XDP_MD
    ),
    // 66: skb_get_xfrm_state
    proto!(
        "skb_get_xfrm_state",
        Integer,
        [PtrToCtx, Anything, PtrToWritableMem, ConstSize, Anything],
        ctx = &SK_BUFF
    ),
    // 67: get_stack
    proto!(
        "get_stack",
        Integer,
        [PtrToCtx, PtrToWritableMem, ConstSizeOrZero, Anything]
    ),
    // 68: skb_load_bytes_relative
    proto!(
        "skb_load_bytes_relative",
        Integer,
        [PtrToCtx, Anything, PtrToWritableMem, ConstSize, Anything],
        ctx = &SK_BUFF
    ),
    // 69: fib_lookup
    proto!(
        "fib_lookup",
        Integer,
        [PtrToCtx, PtrToReadWriteMem, ConstSize, Anything]
    ),
    // 70: sock_hash_update
    proto!(
        "sock_hash_update",
        Integer,
        [PtrToCtx, PtrToMap, PtrToMapKey, Anything, DontCare],
        ctx = &SOCK_OPS_DESCR
    )
    .with_allowed_map_types(MT_SOCKHASH),
    // 71: msg_redirect_hash
    proto!(
        "msg_redirect_hash",
        Integer,
        [PtrToCtx, PtrToMap, PtrToMapKey, Anything],
        ctx = &SK_MSG_MD
    )
    .with_allowed_map_types(MT_SOCKHASH),
    // 72: sk_redirect_hash
    proto!(
        "sk_redirect_hash",
        Integer,
        [PtrToCtx, PtrToMap, PtrToMapKey, Anything],
        ctx = &SK_BUFF
    )
    .with_allowed_map_types(MT_SOCKHASH),
    // 73: lwt_push_encap
    proto!(
        "lwt_push_encap",
        Integer,
        [PtrToCtx, Anything, PtrToReadableMem, ConstSize],
        realloc,
        ctx = &SK_BUFF
    ),
    // 74: lwt_seg6_store_bytes
    proto!(
        "lwt_seg6_store_bytes",
        Integer,
        [PtrToCtx, Anything, PtrToReadableMem, ConstSize],
        realloc,
        ctx = &SK_BUFF
    ),
    // 75: lwt_seg6_adjust_srh
    proto!(
        "lwt_seg6_adjust_srh",
        Integer,
        [PtrToCtx, Anything, Anything],
        realloc,
        ctx = &SK_BUFF
    ),
    // 76: lwt_seg6_action
    proto!(
        "lwt_seg6_action",
        Integer,
        [PtrToCtx, Anything, PtrToReadableMem, ConstSize],
        realloc,
        ctx = &SK_BUFF
    ),
    // 77: rc_repeat
    proto!("rc_repeat", Integer, [PtrToCtx], ctx = &LIRC_MODE2_DESCR),
    // 78: rc_keydown
    proto!(
        "rc_keydown",
        Integer,
        [PtrToCtx, Anything, Anything, Anything],
        ctx = &LIRC_MODE2_DESCR
    ),
    // 79: skb_cgroup_id
    proto!("skb_cgroup_id", Integer, [PtrToCtx], ctx = &SK_BUFF),
    // 80: get_current_cgroup_id
    proto!("get_current_cgroup_id", Integer),
    // 81: get_local_storage
    // C++ return type: EBPF_RETURN_TYPE_PTR_TO_MAP_VALUE -> alias for PTR_TO_MAP_VALUE_OR_NULL
    // Kernel requires the flags argument (R2) to be provably zero.
    proto!(
        "get_local_storage",
        PtrToMapValueOrNull,
        [PtrToMap, Anything],
        zero_args = 1 << 1
    )
    .with_allowed_map_types(MT_CGROUP_STORAGE | MT_PERCPU_CGROUP_STORAGE),
    // 82: sk_select_reuseport
    proto!(
        "sk_select_reuseport",
        Integer,
        [PtrToCtx, PtrToMap, PtrToMapKey, Anything],
        ctx = &SK_REUSEPORT_DESCR
    )
    .with_allowed_map_types(MT_REUSEPORT_SOCKARRAY | MT_SOCKMAP | MT_SOCKHASH),
    // 83: skb_ancestor_cgroup_id
    proto!(
        "skb_ancestor_cgroup_id",
        Integer,
        [PtrToCtx, Anything],
        ctx = &SK_BUFF
    ),
    // 84: sk_lookup_tcp
    // C++ return type: EBPF_RETURN_TYPE_PTR_TO_SOCK_COMMON_OR_NULL
    proto!(
        "sk_lookup_tcp",
        PtrToSockCommonOrNull,
        [PtrToCtx, PtrToReadableMem, ConstSize, Anything, Anything]
    ),
    // 85: sk_lookup_udp
    // C++ return type: EBPF_RETURN_TYPE_PTR_TO_SOCKET_OR_NULL
    proto!(
        "sk_lookup_udp",
        PtrToSocketOrNull,
        [PtrToCtx, PtrToReadableMem, ConstSize, Anything, Anything]
    ),
    // 86: sk_release
    // C++ arg: EBPF_ARGUMENT_TYPE_PTR_TO_BTF_ID_SOCK_COMMON
    proto!("sk_release", Integer, [PtrToBtfIdSockCommon]),
    // 87: map_push_elem
    proto!(
        "map_push_elem",
        Integer,
        [PtrToMap, PtrToMapValue, Anything]
    )
    .with_allowed_map_types(MT_QUEUE | MT_STACK | MT_BLOOM_FILTER)
    .modifying_map(),
    // 88: map_pop_elem
    proto!("map_pop_elem", Integer, [PtrToMap, PtrToUninitMapValue])
        .with_allowed_map_types(MT_QUEUE | MT_STACK)
        .modifying_map(),
    // 89: map_peek_elem
    // C++ arg: CONST_PTR_TO_MAP -> PtrToMap
    proto!("map_peek_elem", Integer, [PtrToMap, PtrToUninitMapValue])
        .with_allowed_map_types(MT_QUEUE | MT_STACK | MT_BLOOM_FILTER),
    // 90: msg_push_data
    proto!(
        "msg_push_data",
        Integer,
        [PtrToCtx, Anything, Anything, Anything],
        realloc,
        ctx = &SK_MSG_MD
    ),
    // 91: msg_pop_data
    proto!(
        "msg_pop_data",
        Integer,
        [PtrToCtx, Anything, Anything, Anything],
        realloc,
        ctx = &SK_MSG_MD
    ),
    // 92: rc_pointer_rel
    proto!(
        "rc_pointer_rel",
        Integer,
        [PtrToCtx, Anything, Anything],
        ctx = &LIRC_MODE2_DESCR
    ),
    // 93: spin_lock
    // C++ arg: EBPF_ARGUMENT_TYPE_PTR_TO_SPIN_LOCK
    proto!("spin_lock", Integer, [PtrToSpinLock]),
    // 94: spin_unlock
    // C++ arg: EBPF_ARGUMENT_TYPE_PTR_TO_SPIN_LOCK
    proto!("spin_unlock", Integer, [PtrToSpinLock]),
    // 95: sk_fullsock
    // C++ return: PTR_TO_SOCKET_OR_NULL; arg: PTR_TO_SOCK_COMMON
    proto!("sk_fullsock", PtrToSocketOrNull, [PtrToSockCommon]),
    // 96: tcp_sock
    // C++ return: PTR_TO_TCP_SOCKET_OR_NULL; arg: PTR_TO_SOCK_COMMON
    proto!("tcp_sock", PtrToTcpSocketOrNull, [PtrToSockCommon]),
    // 97: skb_ecn_set_ce
    proto!("skb_ecn_set_ce", Integer, [PtrToCtx], ctx = &SK_BUFF),
    // 98: get_listener_sock
    // C++ return: PTR_TO_TCP_SOCKET_OR_NULL; arg: PTR_TO_SOCK_COMMON
    proto!("get_listener_sock", PtrToTcpSocketOrNull, [PtrToSockCommon]),
    // 99: skc_lookup_tcp
    // C++ return: PTR_TO_SOCK_COMMON_OR_NULL
    proto!(
        "skc_lookup_tcp",
        PtrToSockCommonOrNull,
        [PtrToCtx, PtrToReadableMem, ConstSize, Anything, Anything]
    ),
    // 100: tcp_check_syncookie
    // C++ arg1: PTR_TO_BTF_ID_SOCK_COMMON; args 2,4: PTR_TO_READONLY_MEM -> PtrToReadableMem
    proto!(
        "tcp_check_syncookie",
        Integer,
        [
            PtrToBtfIdSockCommon,
            PtrToReadableMem,
            ConstSize,
            PtrToReadableMem,
            ConstSize
        ]
    ),
    // 101: sysctl_get_name
    proto!(
        "sysctl_get_name",
        Integer,
        [PtrToCtx, PtrToReadWriteMem, ConstSize, Anything],
        ctx = &CGROUP_SYSCTL_DESCR
    ),
    // 102: sysctl_get_current_value
    proto!(
        "sysctl_get_current_value",
        Integer,
        [PtrToCtx, PtrToWritableMem, ConstSize],
        ctx = &CGROUP_SYSCTL_DESCR
    ),
    // 103: sysctl_get_new_value
    proto!(
        "sysctl_get_new_value",
        Integer,
        [PtrToCtx, PtrToWritableMem, ConstSize],
        ctx = &CGROUP_SYSCTL_DESCR
    ),
    // 104: sysctl_set_new_value
    // C++ arg: PTR_TO_READONLY_MEM -> PtrToReadableMem
    proto!(
        "sysctl_set_new_value",
        Integer,
        [PtrToCtx, PtrToReadableMem, ConstSize],
        ctx = &CGROUP_SYSCTL_DESCR
    ),
    // 105: strtol
    // C++ args: PTR_TO_READONLY_MEM -> PtrToReadableMem; PTR_TO_LONG
    proto!(
        "strtol",
        Integer,
        [PtrToReadableMem, ConstSize, Anything, PtrToLong]
    ),
    // 106: strtoul
    // C++ args: PTR_TO_READONLY_MEM -> PtrToReadableMem; PTR_TO_LONG
    proto!(
        "strtoul",
        Integer,
        [PtrToReadableMem, ConstSize, Anything, PtrToLong]
    ),
    // 107: sk_storage_get
    // C++ args: PTR_TO_BTF_ID_SOCK_COMMON; PTR_TO_MAP_VALUE_OR_NULL -> PtrToMapValue
    proto!(
        "sk_storage_get",
        PtrToMapValueOrNull,
        [PtrToMap, PtrToBtfIdSockCommon, PtrToMapValue, Anything]
    )
    .with_allowed_map_types(MT_SK_STORAGE),
    // 108: sk_storage_delete
    // C++ arg: PTR_TO_BTF_ID_SOCK_COMMON
    proto!(
        "sk_storage_delete",
        Integer,
        [PtrToMap, PtrToBtfIdSockCommon]
    )
    .with_allowed_map_types(MT_SK_STORAGE),
    // 109: send_signal
    proto!("send_signal", Integer, [Anything]),
    // 110: tcp_gen_syncookie
    // C++ arg1: PTR_TO_BTF_ID_SOCK_COMMON; args 2,4: PTR_TO_READONLY_MEM -> PtrToReadableMem
    proto!(
        "tcp_gen_syncookie",
        Integer,
        [
            PtrToBtfIdSockCommon,
            PtrToReadableMem,
            ConstSize,
            PtrToReadableMem,
            ConstSize
        ]
    ),
    // 111: skb_output (name = "skb_event_output")
    // C++ arg1: PTR_TO_BTF_ID
    proto!(
        "skb_event_output",
        Integer,
        [
            PtrToBtfId,
            PtrToMap,
            Anything,
            PtrToReadableMem,
            ConstSizeOrZero
        ]
    )
    .with_allowed_map_types(MT_PERF_EVENT_ARRAY),
    // 112: probe_read_user
    proto!(
        "probe_read_user",
        Integer,
        [PtrToWritableMem, ConstSizeOrZero, Anything]
    ),
    // 113: probe_read_kernel
    proto!(
        "probe_read_kernel",
        Integer,
        [PtrToWritableMem, ConstSizeOrZero, Anything]
    ),
    // 114: probe_read_user_str
    proto!(
        "probe_read_user_str",
        Integer,
        [PtrToWritableMem, ConstSizeOrZero, Anything]
    ),
    // 115: probe_read_kernel_str
    proto!(
        "probe_read_kernel_str",
        Integer,
        [PtrToWritableMem, ConstSizeOrZero, Anything]
    ),
    // 116: tcp_send_ack
    // C++ arg1: PTR_TO_BTF_ID
    proto!("tcp_send_ack", Integer, [PtrToBtfId, Anything]),
    // 117: send_signal_thread
    proto!("send_signal_thread", Integer, [Anything]),
    // 118: jiffies64
    proto!("jiffies64", Integer),
    // 119: read_branch_records
    proto!(
        "read_branch_records",
        Integer,
        [PtrToCtx, PtrToReadWriteMemOrNull, ConstSizeOrZero, Anything],
        ctx = &PERF_EVENT_DESCR
    ),
    // 120: get_ns_current_pid_tgid
    proto!(
        "get_ns_current_pid_tgid",
        Integer,
        [Anything, Anything, PtrToWritableMemOrNull, ConstSize]
    ),
    // 121: xdp_output (name = "xdp_event_output")
    // C++ arg1: PTR_TO_BTF_ID; PTR_TO_READONLY_MEM -> PtrToReadableMem
    proto!(
        "xdp_event_output",
        Integer,
        [
            PtrToBtfId,
            PtrToMap,
            Anything,
            PtrToReadableMem,
            ConstSizeOrZero
        ]
    )
    .with_allowed_map_types(MT_PERF_EVENT_ARRAY),
    // 122: get_netns_cookie
    proto!("get_netns_cookie", Integer, [PtrToCtxOrNull]),
    // 123: get_current_ancestor_cgroup_id
    proto!("get_current_ancestor_cgroup_id", Integer, [Anything]),
    // 124: sk_assign
    // C++ arg2: PTR_TO_BTF_ID_SOCK_COMMON
    proto!(
        "sk_assign",
        Integer,
        [PtrToCtx, PtrToBtfIdSockCommon, Anything]
    ),
    // 125: ktime_get_boot_ns
    proto!("ktime_get_boot_ns", Integer),
    // 126: seq_printf
    // C++ arg1: PTR_TO_BTF_ID
    proto!(
        "seq_printf",
        Integer,
        [
            PtrToBtfId,
            PtrToReadableMem,
            ConstSize,
            PtrToReadableMemOrNull,
            ConstSizeOrZero
        ]
    ),
    // 127: seq_write
    // C++ arg1: PTR_TO_BTF_ID
    proto!(
        "seq_write",
        Integer,
        [PtrToBtfId, PtrToReadableMem, ConstSizeOrZero]
    ),
    // 128: sk_cgroup_id
    // C++ arg: PTR_TO_BTF_ID_SOCK_COMMON
    proto!("sk_cgroup_id", Integer, [PtrToBtfIdSockCommon]),
    // 129: sk_ancestor_cgroup_id
    // C++ arg1: PTR_TO_BTF_ID_SOCK_COMMON
    proto!(
        "sk_ancestor_cgroup_id",
        Integer,
        [PtrToBtfIdSockCommon, Anything]
    ),
    // 130: ringbuf_output
    proto!(
        "ringbuf_output",
        Integer,
        [PtrToMap, PtrToReadableMem, ConstSizeOrZero, Anything]
    )
    .with_allowed_map_types(MT_RINGBUF),
    // 131: ringbuf_reserve
    // C++ return: PTR_TO_ALLOC_MEM_OR_NULL; arg2: CONST_ALLOC_SIZE_OR_ZERO
    proto!(
        "ringbuf_reserve",
        PtrToAllocMemOrNull,
        [PtrToMap, ConstAllocSizeOrZero, Anything]
    )
    .with_allowed_map_types(MT_RINGBUF),
    // 132: ringbuf_submit
    // C++ arg1: PTR_TO_ALLOC_MEM
    proto!("ringbuf_submit", Integer, [PtrToAllocMem, Anything]),
    // 133: ringbuf_discard
    // C++ arg1: PTR_TO_ALLOC_MEM
    proto!("ringbuf_discard", Integer, [PtrToAllocMem, Anything]),
    // 134: ringbuf_query
    // C++ arg: CONST_PTR_TO_MAP -> PtrToMap
    proto!("ringbuf_query", Integer, [PtrToMap, Anything]).with_allowed_map_types(MT_RINGBUF),
    // 135: csum_level
    proto!("csum_level", Integer, [PtrToCtx, Anything], ctx = &SK_BUFF),
    // 136: skc_to_tcp6_sock
    // C++ return: PTR_TO_BTF_ID_OR_NULL; arg: PTR_TO_BTF_ID_SOCK_COMMON
    proto!("skc_to_tcp6_sock", PtrToBtfIdOrNull, [PtrToBtfIdSockCommon]),
    // 137: skc_to_tcp_sock
    // C++ return: PTR_TO_BTF_ID_OR_NULL; arg: PTR_TO_BTF_ID_SOCK_COMMON
    proto!("skc_to_tcp_sock", PtrToBtfIdOrNull, [PtrToBtfIdSockCommon]),
    // 138: skc_to_tcp_timewait_sock
    // C++ return: PTR_TO_BTF_ID_OR_NULL; arg: PTR_TO_BTF_ID_SOCK_COMMON
    proto!(
        "skc_to_tcp_timewait_sock",
        PtrToBtfIdOrNull,
        [PtrToBtfIdSockCommon]
    ),
    // 139: skc_to_tcp_request_sock
    // C++ return: PTR_TO_BTF_ID_OR_NULL; arg: PTR_TO_BTF_ID_SOCK_COMMON
    proto!(
        "skc_to_tcp_request_sock",
        PtrToBtfIdOrNull,
        [PtrToBtfIdSockCommon]
    ),
    // 140: skc_to_udp6_sock
    // C++ return: PTR_TO_BTF_ID_OR_NULL; arg: PTR_TO_BTF_ID_SOCK_COMMON
    proto!("skc_to_udp6_sock", PtrToBtfIdOrNull, [PtrToBtfIdSockCommon]),
    // 141: get_task_stack
    // C++ arg1: PTR_TO_BTF_ID
    proto!(
        "get_task_stack",
        Integer,
        [PtrToBtfId, PtrToWritableMem, ConstSizeOrZero, Anything]
    ),
    // 142: load_hdr_opt
    proto!(
        "load_hdr_opt",
        Integer,
        [PtrToCtx, PtrToReadWriteMem, ConstSize, Anything],
        ctx = &SOCK_OPS_DESCR
    ),
    // 143: store_hdr_opt
    proto!(
        "store_hdr_opt",
        Integer,
        [PtrToCtx, PtrToReadableMem, ConstSize, Anything],
        realloc,
        ctx = &SOCK_OPS_DESCR
    ),
    // 144: reserve_hdr_opt
    proto!(
        "reserve_hdr_opt",
        Integer,
        [PtrToCtx, Anything, Anything],
        ctx = &SOCK_OPS_DESCR
    ),
    // 145: inode_storage_get
    // C++ arg2: PTR_TO_BTF_ID; arg3: PTR_TO_MAP_VALUE_OR_NULL -> PtrToMapValue
    proto!(
        "inode_storage_get",
        PtrToMapValueOrNull,
        [PtrToMap, PtrToBtfId, PtrToMapValue, Anything]
    )
    .with_allowed_map_types(MT_INODE_STORAGE),
    // 146: inode_storage_delete
    // C++ arg2: PTR_TO_BTF_ID
    proto!("inode_storage_delete", Integer, [PtrToMap, PtrToBtfId])
        .with_allowed_map_types(MT_INODE_STORAGE),
    // 147: d_path
    // C++ arg1: PTR_TO_BTF_ID
    proto!(
        "d_path",
        Integer,
        [PtrToBtfId, PtrToReadWriteMem, ConstSizeOrZero],
        might_sleep
    ),
    // 148: copy_from_user
    proto!(
        "copy_from_user",
        Integer,
        [PtrToWritableMem, ConstSizeOrZero, Anything],
        might_sleep
    ),
    // 149: snprintf_btf
    proto!(
        "snprintf_btf",
        Integer,
        [
            PtrToReadWriteMem,
            ConstSize,
            PtrToReadableMem,
            ConstSize,
            Anything
        ]
    ),
    // 150: seq_printf_btf
    // C++ arg1: PTR_TO_BTF_ID
    proto!(
        "seq_printf_btf",
        Integer,
        [PtrToBtfId, PtrToReadableMem, ConstSizeOrZero, Anything]
    ),
    // 151: skb_cgroup_classid
    proto!("skb_cgroup_classid", Integer, [PtrToCtx], ctx = &SK_BUFF),
    // 152: redirect_neigh
    proto!(
        "redirect_neigh",
        Integer,
        [Anything, PtrToReadableMemOrNull, ConstSizeOrZero, Anything]
    ),
    // 153: per_cpu_ptr
    // C++ return: PTR_TO_MEM_OR_BTF_ID_OR_NULL; arg: PTR_TO_PERCPU_BTF_ID
    proto!(
        "per_cpu_ptr",
        PtrToMemOrBtfIdOrNull,
        [PtrToPercpuBtfId, Anything]
    ),
    // 154: this_cpu_ptr
    // C++ return: PTR_TO_MEM_OR_BTF_ID; arg: PTR_TO_PERCPU_BTF_ID
    proto!("this_cpu_ptr", PtrToMemOrBtfId, [PtrToPercpuBtfId]),
    // 155: redirect_peer
    proto!("redirect_peer", Integer, [Anything, Anything]),
    // 156: task_storage_get
    // C++ arg2: PTR_TO_BTF_ID; arg3: PTR_TO_MAP_VALUE_OR_NULL -> PtrToMapValue
    proto!(
        "task_storage_get",
        PtrToMapValueOrNull,
        [PtrToMap, PtrToBtfId, PtrToMapValue, Anything]
    )
    .with_allowed_map_types(MT_TASK_STORAGE),
    // 157: task_storage_delete
    // C++ arg2: PTR_TO_BTF_ID
    proto!("task_storage_delete", Integer, [PtrToMap, PtrToBtfId])
        .with_allowed_map_types(MT_TASK_STORAGE),
    // 158: get_current_task_btf
    // C++ return: PTR_TO_BTF_ID
    proto!("get_current_task_btf", EbpfReturnType::PtrToBtfId),
    // 159: bprm_opts_set
    // C++ arg1: PTR_TO_BTF_ID
    proto!("bprm_opts_set", Integer, [PtrToBtfId, Anything]),
    // 160: ktime_get_coarse_ns
    proto!("ktime_get_coarse_ns", Integer),
    // 161: ima_inode_hash
    // C++ arg1: PTR_TO_BTF_ID
    proto!(
        "ima_inode_hash",
        Integer,
        [PtrToBtfId, PtrToWritableMem, ConstSize],
        might_sleep
    ),
    // 162: sock_from_file
    // C++ return: PTR_TO_BTF_ID_OR_NULL; arg: PTR_TO_BTF_ID
    proto!("sock_from_file", PtrToBtfIdOrNull, [PtrToBtfId]),
    // 163: check_mtu
    // C++ arg3: PTR_TO_INT
    proto!(
        "check_mtu",
        Integer,
        [PtrToCtx, Anything, PtrToInt, Anything, Anything]
    ),
    // 164: for_each_map_elem
    proto!(
        "for_each_map_elem",
        Integer,
        [PtrToMap, PtrToFunc, PtrToStackOrNull, Anything]
    )
    // LPM_TRIE does not implement map_for_each_callback.
    .with_allowed_map_types(MT_GENERIC & !MT_LPM_TRIE),
    // 165: snprintf
    // C++ arg3: PTR_TO_CONST_STR -> Unsupported; arg4: PTR_TO_READONLY_MEM_OR_NULL -> PtrToReadableMemOrNull
    proto!(
        "snprintf",
        Integer,
        [
            PtrToReadWriteMemOrNull,
            ConstSizeOrZero,
            ARG_UNSUPPORTED,
            PtrToReadableMemOrNull,
            ConstSizeOrZero
        ]
    ),
    // 166: sys_bpf
    // C++ arg2: PTR_TO_READONLY_MEM -> PtrToReadableMem
    proto!("sys_bpf", Integer, [Anything, PtrToReadWriteMem, ConstSize]),
    // 167: btf_find_by_name_kind
    // C++ arg1: PTR_TO_READONLY_MEM -> PtrToReadableMem
    proto!(
        "btf_find_by_name_kind",
        Integer,
        [PtrToReadableMem, ConstSize, Anything, Anything]
    ),
    // 168: sys_close
    proto!("sys_close", Integer, [Anything]),
    // 169: timer_init
    // C++ arg1: PTR_TO_TIMER; arg2: CONST_PTR_TO_MAP -> PtrToMap
    // Only these map types may hold a bpf_timer in their value.
    proto!("timer_init", Integer, [PtrToTimer, PtrToMap, Anything])
        .with_allowed_map_types(MT_HASH | MT_ARRAY | MT_LRU_HASH),
    // 170: timer_set_callback
    // C++ arg1: PTR_TO_TIMER
    proto!("timer_set_callback", Integer, [PtrToTimer, PtrToFunc]),
    // 171: timer_start
    // C++ arg1: PTR_TO_TIMER
    proto!("timer_start", Integer, [PtrToTimer, Anything, Anything]),
    // 172: timer_cancel
    // C++ arg1: PTR_TO_TIMER
    proto!("timer_cancel", Integer, [PtrToTimer]),
    // 173: get_func_ip
    proto!("get_func_ip", Integer, [PtrToCtx]),
    // 174: get_attach_cookie
    proto!("get_attach_cookie", Integer, [PtrToCtx]),
    // 175: task_pt_regs
    // C++ return: PTR_TO_BTF_ID; arg: PTR_TO_BTF_ID
    proto!("task_pt_regs", EbpfReturnType::PtrToBtfId, [PtrToBtfId]),
    // 176: get_branch_snapshot
    proto!(
        "get_branch_snapshot",
        Integer,
        [PtrToWritableMem, ConstSizeOrZero]
    ),
    // 177: trace_vprintk
    // C++ args: PTR_TO_READONLY_MEM -> PtrToReadableMem; PTR_TO_READONLY_MEM_OR_NULL -> PtrToReadableMemOrNull
    proto!(
        "trace_vprintk",
        Integer,
        [
            PtrToReadableMem,
            ConstSize,
            PtrToReadableMemOrNull,
            ConstSizeOrZero
        ]
    ),
    // 178: skc_to_unix_sock
    // C++ return: PTR_TO_BTF_ID_OR_NULL; arg: PTR_TO_BTF_ID_SOCK_COMMON
    proto!("skc_to_unix_sock", PtrToBtfIdOrNull, [PtrToBtfIdSockCommon]),
    // 179: kallsyms_lookup_name
    // C++ arg4: PTR_TO_LONG
    proto!(
        "kallsyms_lookup_name",
        Integer,
        [PtrToReadableMem, ConstSizeOrZero, Anything, PtrToLong]
    ),
    // 180: find_vma
    // C++ arg1: PTR_TO_BTF_ID
    proto!(
        "find_vma",
        Integer,
        [PtrToBtfId, Anything, PtrToFunc, PtrToStackOrNull, Anything]
    ),
    // 181: loop
    proto!(
        "loop",
        Integer,
        [Anything, PtrToFunc, PtrToStackOrNull, Anything]
    ),
    // 182: strncmp
    // C++ arg3: PTR_TO_CONST_STR -> Unsupported
    proto!(
        "strncmp",
        Integer,
        [PtrToReadableMem, ConstSize, ARG_UNSUPPORTED]
    ),
    // 183: get_func_arg
    // C++ arg3: PTR_TO_LONG
    proto!(
        "get_func_arg",
        Integer,
        [PtrToCtx, Anything, PtrToLong],
        ctx = &TRACING_DESCR
    ),
    // 184: get_func_ret
    // C++ arg2: PTR_TO_LONG
    proto!(
        "get_func_ret",
        Integer,
        [PtrToCtx, PtrToLong],
        ctx = &TRACING_DESCR
    ),
    // 185: get_func_arg_cnt
    proto!(
        "get_func_arg_cnt",
        Integer,
        [PtrToCtx],
        ctx = &TRACING_DESCR
    ),
    // 186: get_retval
    proto!("get_retval", Integer),
    // 187: set_retval
    proto!("set_retval", Integer, [Anything]),
    // 188: xdp_get_buff_len
    proto!("xdp_get_buff_len", Integer, [PtrToCtx], ctx = &XDP_MD),
    // 189: xdp_load_bytes
    proto!(
        "xdp_load_bytes",
        Integer,
        [PtrToCtx, Anything, PtrToWritableMem, ConstSize],
        ctx = &XDP_MD
    ),
    // 190: xdp_store_bytes
    proto!(
        "xdp_store_bytes",
        Integer,
        [PtrToCtx, Anything, PtrToReadableMem, ConstSize],
        ctx = &XDP_MD
    ),
    // 191: copy_from_user_task
    // C++ arg4: PTR_TO_BTF_ID
    proto!(
        "copy_from_user_task",
        Integer,
        [
            PtrToWritableMem,
            ConstSizeOrZero,
            Anything,
            PtrToBtfId,
            Anything
        ],
        might_sleep
    ),
    // 192: skb_set_tstamp
    proto!(
        "skb_set_tstamp",
        Integer,
        [PtrToCtx, Anything, Anything],
        ctx = &SK_BUFF
    ),
    // 193: ima_file_hash
    // C++ arg1: PTR_TO_BTF_ID
    proto!(
        "ima_file_hash",
        Integer,
        [PtrToBtfId, PtrToWritableMem, ConstSize],
        might_sleep
    ),
    // 194: kptr_xchg
    // C++ return: PTR_TO_BTF_ID_OR_NULL; arg2: PTR_TO_BTF_ID
    // UNSUPPORTED - kptr fields and ownership transfer not implemented. The dst argument is an
    // 8-byte kptr slot inside a map value, but no map is passed to the helper, so its bounds cannot
    // be checked against a map argument.
    proto!(
        "kptr_xchg",
        PtrToBtfIdOrNull,
        [PtrToMapValue, PtrToBtfId],
        unsupported
    ),
    // 195: map_lookup_percpu_elem
    proto!(
        "map_lookup_percpu_elem",
        PtrToMapValueOrNull,
        [PtrToMap, PtrToMapKey, Anything, DontCare, DontCare]
    )
    .with_allowed_map_types(MT_PERCPU_ARRAY | MT_PERCPU_HASH | MT_LRU_PERCPU_HASH),
    // 196: skc_to_mptcp_sock
    // C++ return: PTR_TO_BTF_ID_OR_NULL; arg: PTR_TO_BTF_ID_SOCK_COMMON
    proto!(
        "skc_to_mptcp_sock",
        PtrToBtfIdOrNull,
        [PtrToBtfIdSockCommon]
    ),
    // 197: dynptr_from_mem (unsupported = true)
    proto!(
        "dynptr_from_mem",
        Integer,
        [PtrToMapValue, Anything, Anything, PtrToWritableMem],
        unsupported
    ),
    // 198: ringbuf_reserve_dynptr (unsupported = true)
    // C++ return: PTR_TO_ALLOC_MEM_OR_NULL
    proto!(
        "ringbuf_reserve_dynptr",
        PtrToAllocMemOrNull,
        [PtrToMap, Anything, Anything, Anything],
        unsupported
    )
    .with_allowed_map_types(MT_RINGBUF),
    // 199: ringbuf_submit_dynptr (unsupported = true)
    proto!(
        "ringbuf_submit_dynptr",
        Integer,
        [Anything, Anything],
        unsupported
    ),
    // 200: ringbuf_discard_dynptr (unsupported = true)
    proto!(
        "ringbuf_discard_dynptr",
        Integer,
        [Anything, Anything],
        unsupported
    ),
    // 201: dynptr_read (unsupported = true)
    proto!(
        "dynptr_read",
        Integer,
        [
            PtrToWritableMem,
            ConstSize,
            PtrToReadableMem,
            Anything,
            Anything
        ],
        unsupported
    ),
    // 202: dynptr_write (unsupported = true)
    proto!(
        "dynptr_write",
        Integer,
        [
            PtrToWritableMem,
            Anything,
            PtrToReadableMem,
            ConstSize,
            Anything
        ],
        unsupported
    ),
    // 203: dynptr_data (unsupported = true)
    // C++ return: PTR_TO_MEM_OR_BTF_ID_OR_NULL
    proto!(
        "dynptr_data",
        PtrToMemOrBtfIdOrNull,
        [PtrToReadableMem, Anything, Anything],
        unsupported
    ),
    // 204: tcp_raw_gen_syncookie_ipv4
    proto!(
        "tcp_raw_gen_syncookie_ipv4",
        Integer,
        [PtrToReadableMem, PtrToReadableMem, Anything]
    ),
    // 205: tcp_raw_gen_syncookie_ipv6
    proto!(
        "tcp_raw_gen_syncookie_ipv6",
        Integer,
        [PtrToReadableMem, PtrToReadableMem, Anything]
    ),
    // 206: tcp_raw_check_syncookie_ipv4
    proto!(
        "tcp_raw_check_syncookie_ipv4",
        Integer,
        [PtrToReadableMem, PtrToReadableMem]
    ),
    // 207: tcp_raw_check_syncookie_ipv6
    proto!(
        "tcp_raw_check_syncookie_ipv6",
        Integer,
        [PtrToReadableMem, PtrToReadableMem]
    ),
    // 208: ktime_get_tai_ns
    proto!("ktime_get_tai_ns", Integer),
    // 209: user_ringbuf_drain (unsupported = true)
    proto!(
        "user_ringbuf_drain",
        Integer,
        [PtrToMap, PtrToFunc, PtrToStackOrNull, Anything],
        unsupported
    )
    .with_allowed_map_types(MT_USER_RINGBUF),
    // 210: cgrp_storage_get
    // C++ arg2: PTR_TO_BTF_ID
    proto!(
        "cgrp_storage_get",
        PtrToMapValueOrNull,
        [PtrToMap, PtrToBtfId, PtrToMapValue, Anything]
    )
    .with_allowed_map_types(MT_CGRP_STORAGE),
    // 211: cgrp_storage_delete
    // C++ arg2: PTR_TO_BTF_ID
    proto!("cgrp_storage_delete", Integer, [PtrToMap, PtrToBtfId])
        .with_allowed_map_types(MT_CGRP_STORAGE),
];

// ── Lookup functions ───────────────────────────────────────────────

/// Return the prototype for BPF helper `n`.
///
/// Panics if `n` is out of range.
pub fn get_helper_prototype(n: i32) -> &'static HelperPrototype {
    assert!(
        (0..PROTOTYPES.len() as i32).contains(&n),
        "helper id {n} out of range"
    );
    &PROTOTYPES[n as usize]
}

/// Return the prototype for BPF helper `n`, or `None` if `n` is out of range.
///
/// Mirrors the C++ `get_helper_prototype_linux` post-change behavior of
/// returning a default (empty-named) prototype rather than throwing for
/// unknown helper ids.
pub fn try_get_helper_prototype(n: i32) -> Option<&'static HelperPrototype> {
    if (0..PROTOTYPES.len() as i32).contains(&n) {
        Some(&PROTOTYPES[n as usize])
    } else {
        None
    }
}

/// Resolve a helper function by name, returning its index in the prototype table.
///
/// Strips `bpf_` or `ebpf_` prefix before matching against prototype names.
pub fn resolve_helper_id(name: &str) -> Option<i32> {
    let candidate = if let Some(rest) = name.strip_prefix("bpf_") {
        rest
    } else if let Some(rest) = name.strip_prefix("ebpf_") {
        rest
    } else {
        name
    };

    for (id, proto) in PROTOTYPES.iter().enumerate() {
        if candidate == proto.name {
            return Some(id as i32);
        }
    }
    None
}

// ── Helper availability by program type ─────────────────────────────
//
// Linux decides per program type whether a program may call a helper: every program type has a
// get_func_proto() callback that maps a helper id to the function the id stands for in that type, or to none.
// A helper that is safe where the hook has prepared for it is not safe elsewhere: bpf_skb_pull_data(), say,
// recomputes two pointers into skb->cb, which belongs to the program in a tc hook and to the receiving protocol
// in a socket filter.
//
// The sets below transcribe those callbacks from Linux 6.18. Each is named after the kernel function it
// transcribes and is built the way that function is: the cases of its own switch, joined with the set of the
// function it falls back to.
//
// An id is in a set only if the prototype row above describes the function the id is bound to there. Linux
// binds some ids to functions of different signatures in different program types. Where the row takes the
// context and the bound function takes something else (a `struct sock *`, an `xdp_buff *`), the id is left
// out, with a comment: the context is the one argument such a function must not be given. Those functions
// are not modeled, so the program type cannot call the helper at all.
//
// Capabilities (CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN), lockdown and kernel configuration are taken as granted:
// the sets are what a fully privileged loader on a full kernel is offered.
//
// `EbpfProgramType::name` does not tell the attach types of a program type apart, nor the functions a program
// attaches to. A helper that a callback offers to some of them only is offered to the whole program type, and
// its set says so (docs/parity/program-types.md).

/// Whether `a` and `b` are the same string.
const fn str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The id of the helper called `name`. Panics if there is none, so a misspelt name in a set below
/// does not compile.
const fn helper_id(name: &str) -> usize {
    let mut id = 0;
    while id < PROTOTYPES.len() {
        if str_eq(name, PROTOTYPES[id].name) {
            return id;
        }
        id += 1;
    }
    panic!("no helper has this name")
}

/// A set of helper ids.
#[derive(Clone, Copy)]
struct HelperSet {
    words: [u64; PROTOTYPES.len().div_ceil(64)],
}

impl HelperSet {
    const EMPTY: HelperSet = HelperSet {
        words: [0; PROTOTYPES.len().div_ceil(64)],
    };

    /// The helpers of these names: the names of the prototype rows, which are those of the kernel's
    /// `BPF_FUNC_<name>` but for two rows (see `TRACING_PROG_FUNC_PROTO_ANY`).
    const fn of(names: &[&str]) -> Self {
        let mut result = Self::EMPTY;
        let mut i = 0;
        while i < names.len() {
            let id = helper_id(names[i]);
            result.words[id / 64] |= 1 << (id % 64);
            i += 1;
        }
        result
    }

    const fn union(mut self, other: HelperSet) -> Self {
        let mut i = 0;
        while i < self.words.len() {
            self.words[i] |= other.words[i];
            i += 1;
        }
        self
    }

    const fn without(mut self, other: HelperSet) -> Self {
        let mut i = 0;
        while i < self.words.len() {
            self.words[i] &= !other.words[i];
            i += 1;
        }
        self
    }

    fn contains(&self, id: i32) -> bool {
        usize::try_from(id)
            .is_ok_and(|id| id < PROTOTYPES.len() && (self.words[id / 64] >> (id % 64)) & 1 != 0)
    }
}

// kernel/bpf/helpers.c
// get_cgroup_classid is bpf_get_cgroup_classid_curr() here, which takes no argument and reads the current task.
// The row asks for an sk_buff context, which is more than that function needs and harms nothing.
const BPF_BASE_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "map_lookup_elem",
    "map_update_elem",
    "map_delete_elem",
    "map_push_elem",
    "map_pop_elem",
    "map_peek_elem",
    "map_lookup_percpu_elem",
    "get_prandom_u32",
    "get_smp_processor_id",
    "get_numa_node_id",
    "tail_call",
    "ktime_get_ns",
    "ktime_get_boot_ns",
    "ktime_get_tai_ns",
    "ringbuf_output",
    "ringbuf_reserve",
    "ringbuf_submit",
    "ringbuf_discard",
    "ringbuf_query",
    "strncmp",
    "strtol",
    "strtoul",
    "get_current_pid_tgid",
    "get_ns_current_pid_tgid",
    "get_current_uid_gid",
    "spin_lock",
    "spin_unlock",
    "jiffies64",
    "per_cpu_ptr",
    "this_cpu_ptr",
    "timer_init",
    "timer_set_callback",
    "timer_start",
    "timer_cancel",
    "kptr_xchg",
    "for_each_map_elem",
    "loop",
    "user_ringbuf_drain",
    "ringbuf_reserve_dynptr",
    "ringbuf_submit_dynptr",
    "ringbuf_discard_dynptr",
    "dynptr_from_mem",
    "dynptr_read",
    "dynptr_write",
    "dynptr_data",
    "cgrp_storage_get",
    "cgrp_storage_delete",
    "get_current_cgroup_id",
    "get_current_ancestor_cgroup_id",
    "current_task_under_cgroup",
    "get_cgroup_classid",
    "task_storage_get",
    "task_storage_delete",
    "trace_printk",
    "get_current_task",
    "get_current_task_btf",
    "get_current_comm",
    "probe_read_user",
    "probe_read_kernel",
    "probe_read_user_str",
    "probe_read_kernel_str",
    "copy_from_user",
    "copy_from_user_task",
    "snprintf_btf",
    "snprintf",
    "task_pt_regs",
    "trace_vprintk",
    "perf_event_read_value",
    "perf_event_read",
    "send_signal",
    "send_signal_thread",
    "get_task_stack",
    "get_branch_snapshot",
    "find_vma",
]);

// kernel/bpf/cgroup.c: cgroup_common_func_proto(), which the cgroup program types consult first. It offers
// get_local_storage to all of them. It offers get_retval and set_retval except on the attach types
// BPF_CGROUP_INET_INGRESS and BPF_CGROUP_INET_EGRESS (all of cgroup_skb), BPF_CGROUP_SOCK_OPS (all of sock_ops)
// and the recvmsg, getpeername and getsockname hooks of cgroup_sock_addr.
const CGROUP_COMMON_STORAGE: HelperSet = HelperSet::of(&["get_local_storage"]);
const CGROUP_COMMON_FUNC_PROTO: HelperSet =
    HelperSet::of(&["get_retval", "set_retval"]).union(CGROUP_COMMON_STORAGE);

// net/core/filter.c
const BPF_SK_BASE_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "skc_to_tcp6_sock",
    "skc_to_tcp_sock",
    "skc_to_tcp_timewait_sock",
    "skc_to_tcp_request_sock",
    "skc_to_udp6_sock",
    "skc_to_unix_sock",
    "skc_to_mptcp_sock",
    "ktime_get_coarse_ns",
])
.union(BPF_BASE_FUNC_PROTO);

// cgroup_sock: the context is the socket, a struct bpf_sock.
const SOCK_FILTER_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "get_socket_cookie",
    "get_netns_cookie",
    "perf_event_output",
    "sk_storage_get",
    "ktime_get_coarse_ns",
])
.union(BPF_BASE_FUNC_PROTO)
.union(CGROUP_COMMON_FUNC_PROTO);

// cgroup_sock_addr. Offered to some of its attach types only, and listed because the program type has one
// name here:
// - bind: the connect4 and connect6 hooks, which hold the lock of the socket they would rebind.
// - get_retval, set_retval: all but the recvmsg, getpeername and getsockname hooks (see
//   CGROUP_COMMON_FUNC_PROTO above).
// setsockopt and getsockopt are bpf_sock_addr_setsockopt(ctx) and bpf_sock_addr_getsockopt(ctx), on every attach
// type of the program type.
const SOCK_ADDR_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "bind",
    "get_socket_cookie",
    "get_netns_cookie",
    "perf_event_output",
    "sk_lookup_tcp",
    "sk_lookup_udp",
    "sk_release",
    "skc_lookup_tcp",
    "sk_storage_get",
    "sk_storage_delete",
    "setsockopt",
    "getsockopt",
])
.union(BPF_SK_BASE_FUNC_PROTO)
.union(CGROUP_COMMON_FUNC_PROTO);

// socket_filter
const SK_FILTER_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "skb_load_bytes",
    "skb_load_bytes_relative",
    "get_socket_cookie",
    "get_netns_cookie",
    "get_socket_uid",
    "perf_event_output",
])
.union(BPF_SK_BASE_FUNC_PROTO);

// cgroup_skb. Not get_retval and set_retval (see CGROUP_COMMON_FUNC_PROTO above).
const CG_SKB_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "sk_fullsock",
    "sk_storage_get",
    "sk_storage_delete",
    "perf_event_output",
    "skb_cgroup_id",
    "skb_ancestor_cgroup_id",
    "sk_cgroup_id",
    "sk_ancestor_cgroup_id",
    "sk_lookup_tcp",
    "sk_lookup_udp",
    "sk_release",
    "skc_lookup_tcp",
    "tcp_sock",
    "get_listener_sock",
    "skb_ecn_set_ce",
])
.union(SK_FILTER_FUNC_PROTO)
.union(CGROUP_COMMON_STORAGE);

// sched_cls and sched_act
const TC_CLS_ACT_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "skb_store_bytes",
    "skb_load_bytes",
    "skb_load_bytes_relative",
    "skb_pull_data",
    "csum_diff",
    "csum_update",
    "csum_level",
    "l3_csum_replace",
    "l4_csum_replace",
    "clone_redirect",
    "get_cgroup_classid",
    "skb_vlan_push",
    "skb_vlan_pop",
    "skb_change_proto",
    "skb_change_type",
    "skb_adjust_room",
    "skb_change_tail",
    "skb_change_head",
    "skb_get_tunnel_key",
    "skb_set_tunnel_key",
    "skb_get_tunnel_opt",
    "skb_set_tunnel_opt",
    "redirect",
    "redirect_neigh",
    "redirect_peer",
    "get_route_realm",
    "get_hash_recalc",
    "set_hash_invalid",
    "set_hash",
    "perf_event_output",
    "get_smp_processor_id",
    "skb_under_cgroup",
    "get_socket_cookie",
    "get_netns_cookie",
    "get_socket_uid",
    "fib_lookup",
    "check_mtu",
    "sk_fullsock",
    "sk_storage_get",
    "sk_storage_delete",
    "skb_get_xfrm_state",
    "skb_cgroup_classid",
    "skb_cgroup_id",
    "skb_ancestor_cgroup_id",
    "sk_lookup_tcp",
    "sk_lookup_udp",
    "sk_release",
    "tcp_sock",
    "get_listener_sock",
    "skc_lookup_tcp",
    "tcp_check_syncookie",
    "skb_ecn_set_ce",
    "tcp_gen_syncookie",
    "sk_assign",
    "skb_set_tstamp",
    "tcp_raw_gen_syncookie_ipv4",
    "tcp_raw_gen_syncookie_ipv6",
    "tcp_raw_check_syncookie_ipv4",
    "tcp_raw_check_syncookie_ipv6",
])
.union(BPF_SK_BASE_FUNC_PROTO);

const XDP_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "perf_event_output",
    "get_smp_processor_id",
    "csum_diff",
    "xdp_adjust_head",
    "xdp_adjust_meta",
    "redirect",
    "redirect_map",
    "xdp_adjust_tail",
    "xdp_get_buff_len",
    "xdp_load_bytes",
    "xdp_store_bytes",
    "fib_lookup",
    "check_mtu",
    "sk_lookup_udp",
    "sk_lookup_tcp",
    "sk_release",
    "skc_lookup_tcp",
    "tcp_check_syncookie",
    "tcp_gen_syncookie",
    "tcp_raw_gen_syncookie_ipv4",
    "tcp_raw_gen_syncookie_ipv6",
    "tcp_raw_check_syncookie_ipv4",
    "tcp_raw_check_syncookie_ipv6",
])
.union(BPF_SK_BASE_FUNC_PROTO);

// setsockopt and getsockopt are bpf_sock_ops_setsockopt(ctx) and bpf_sock_ops_getsockopt(ctx).
// Not get_retval and set_retval (see CGROUP_COMMON_FUNC_PROTO above).
const SOCK_OPS_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "setsockopt",
    "getsockopt",
    "sock_ops_cb_flags_set",
    "sock_map_update",
    "sock_hash_update",
    "get_socket_cookie",
    "perf_event_output",
    "sk_storage_get",
    "sk_storage_delete",
    "get_netns_cookie",
    "load_hdr_opt",
    "store_hdr_opt",
    "reserve_hdr_opt",
    "tcp_sock",
])
.union(BPF_SK_BASE_FUNC_PROTO)
.union(CGROUP_COMMON_STORAGE);

const SK_MSG_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "msg_redirect_map",
    "msg_redirect_hash",
    "msg_apply_bytes",
    "msg_cork_bytes",
    "msg_pull_data",
    "msg_push_data",
    "msg_pop_data",
    "perf_event_output",
    "sk_storage_get",
    "sk_storage_delete",
    "get_netns_cookie",
])
.union(BPF_SK_BASE_FUNC_PROTO);

// skb_pull_data, skb_change_tail, skb_change_head and skb_adjust_room are sk_skb's own functions here, which
// do not recompute the packet pointers in skb->cb.
const SK_SKB_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "skb_store_bytes",
    "skb_load_bytes",
    "skb_pull_data",
    "skb_change_tail",
    "skb_change_head",
    "skb_adjust_room",
    "get_socket_cookie",
    "get_socket_uid",
    "sk_redirect_map",
    "sk_redirect_hash",
    "perf_event_output",
    "sk_lookup_tcp",
    "sk_lookup_udp",
    "sk_release",
    "skc_lookup_tcp",
])
.union(BPF_SK_BASE_FUNC_PROTO);

const FLOW_DISSECTOR_FUNC_PROTO: HelperSet =
    HelperSet::of(&["skb_load_bytes"]).union(BPF_SK_BASE_FUNC_PROTO);

const LWT_OUT_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "skb_load_bytes",
    "skb_pull_data",
    "csum_diff",
    "get_cgroup_classid",
    "get_route_realm",
    "get_hash_recalc",
    "perf_event_output",
    "get_smp_processor_id",
    "skb_under_cgroup",
])
.union(BPF_SK_BASE_FUNC_PROTO);

const LWT_IN_FUNC_PROTO: HelperSet = HelperSet::of(&["lwt_push_encap"]).union(LWT_OUT_FUNC_PROTO);

const LWT_XMIT_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "skb_get_tunnel_key",
    "skb_set_tunnel_key",
    "skb_get_tunnel_opt",
    "skb_set_tunnel_opt",
    "redirect",
    "clone_redirect",
    "skb_change_tail",
    "skb_change_head",
    "skb_store_bytes",
    "csum_update",
    "csum_level",
    "l3_csum_replace",
    "l4_csum_replace",
    "set_hash_invalid",
    "lwt_push_encap",
])
.union(LWT_OUT_FUNC_PROTO);

// Not skb_pull_data, which Linux 6.18 offers here through lwt_out_func_proto() and later kernels refuse
// (commit e4a62833adff): the hook keeps a pointer to the segment routing header in per-CPU state, and the
// helper may reallocate the packet head that it points into.
const LWT_SEG6LOCAL_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "lwt_seg6_store_bytes",
    "lwt_seg6_action",
    "lwt_seg6_adjust_srh",
])
.union(LWT_OUT_FUNC_PROTO.without(HelperSet::of(&["skb_pull_data"])));

// Not get_socket_cookie: here the id is bpf_get_socket_ptr_cookie(sk).
const SK_REUSEPORT_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "sk_select_reuseport",
    "skb_load_bytes",
    "skb_load_bytes_relative",
    "ktime_get_coarse_ns",
])
.union(BPF_BASE_FUNC_PROTO);

const SK_LOOKUP_FUNC_PROTO: HelperSet =
    HelperSet::of(&["perf_event_output", "sk_assign", "sk_release"]).union(BPF_SK_BASE_FUNC_PROTO);

// kernel/bpf/cgroup.c
const CGROUP_DEV_FUNC_PROTO: HelperSet = HelperSet::of(&["perf_event_output"])
    .union(BPF_BASE_FUNC_PROTO)
    .union(CGROUP_COMMON_FUNC_PROTO);

const SYSCTL_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "sysctl_get_name",
    "sysctl_get_current_value",
    "sysctl_get_new_value",
    "sysctl_set_new_value",
    "ktime_get_coarse_ns",
    "perf_event_output",
])
.union(BPF_BASE_FUNC_PROTO)
.union(CGROUP_COMMON_FUNC_PROTO);

// cgroup_sockopt. Not setsockopt and getsockopt: here the ids are bpf_sk_setsockopt(sk) and
// bpf_sk_getsockopt(sk), offered to the setsockopt hook only.
const CG_SOCKOPT_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "get_netns_cookie",
    "sk_storage_get",
    "sk_storage_delete",
    "tcp_sock",
    "perf_event_output",
])
.union(BPF_BASE_FUNC_PROTO)
.union(CGROUP_COMMON_FUNC_PROTO);

// kernel/trace/bpf_trace.c
//
// bpf_tracing_func_proto() also has a case for get_func_ip, but the verifier then refuses the call
// (check_get_func_ip()) except in kprobe programs and in tracing programs that run from a trampoline, so the
// helper is listed with those two.
const BPF_TRACING_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "get_smp_processor_id",
    "probe_read",
    "probe_read_str",
    "probe_write_user",
])
.union(BPF_BASE_FUNC_PROTO);

const KPROBE_PROG_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "perf_event_output",
    "get_stackid",
    "get_stack",
    "override_return",
    "get_func_ip",
    "get_attach_cookie",
])
.union(BPF_TRACING_FUNC_PROTO);

// tracepoint
const TP_PROG_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "perf_event_output",
    "get_stackid",
    "get_stack",
    "get_attach_cookie",
])
.union(BPF_TRACING_FUNC_PROTO);

// perf_event
const PE_PROG_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "perf_event_output",
    "get_stackid",
    "get_stack",
    "perf_prog_read_value",
    "read_branch_records",
    "get_attach_cookie",
])
.union(BPF_TRACING_FUNC_PROTO);

// raw_tracepoint and raw_tracepoint_writable
const RAW_TP_PROG_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "perf_event_output",
    "get_stackid",
    "get_stack",
    "get_attach_cookie",
])
.union(BPF_TRACING_FUNC_PROTO);

// What tracing_prog_func_proto() offers whatever the program is: what it takes from raw_tp_prog_func_proto(),
// and those of its own cases that depend neither on the attach type nor on an `allowed` callback of the
// function. It serves the tracing, lsm and syscall program types.
// skb_event_output and xdp_event_output are the rows of BPF_FUNC_skb_output and BPF_FUNC_xdp_output.
// Not get_socket_cookie: here the id is bpf_get_socket_ptr_cookie(sk).
// Not xdp_get_buff_len: here the id is a function that takes an `xdp_buff *`, not the context.
// Not get_attach_cookie: tracing_prog_func_proto() has a case of its own, which hides the one of
// raw_tp_prog_func_proto() and offers the helper to tp_btf programs and to programs run from a trampoline.
const TRACING_PROG_FUNC_PROTO_ANY: HelperSet = HelperSet::of(&[
    "perf_event_output",
    "get_stackid",
    "get_stack",
    "skb_event_output",
    "xdp_event_output",
    "skc_to_tcp6_sock",
    "skc_to_tcp_sock",
    "skc_to_tcp_timewait_sock",
    "skc_to_tcp_request_sock",
    "skc_to_udp6_sock",
    "skc_to_unix_sock",
    "skc_to_mptcp_sock",
    "sock_from_file",
])
.union(BPF_TRACING_FUNC_PROTO);

// The tracing program type. What follows is offered to some of its attach types only, and is listed because
// the program type has one name here:
// - seq_printf, seq_write, seq_printf_btf: iter programs.
// - get_func_arg, get_func_ret, get_func_arg_cnt, get_func_ip: programs run from a trampoline (fentry,
//   fexit, fmod_ret).
// - get_attach_cookie: those and tp_btf programs.
// - sk_storage_get, sk_storage_delete (bpf_sk_storage_tracing_allowed()): iter and tp_btf programs, and
//   fentry and fexit programs that do not trace the socket storage functions themselves.
// - d_path (bpf_d_path_allowed()): iter programs, and programs attached to one of a list of functions.
// An iter program is also offered what its target adds (bpf_iter_get_func_proto()): the tcp and unix socket
// iterators add setsockopt and getsockopt as bpf_sk_setsockopt(sk) and bpf_sk_getsockopt(sk), which are left
// out like every other socket-taking binding of those ids.
const TRACING_PROG_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "seq_printf",
    "seq_write",
    "seq_printf_btf",
    "get_func_arg",
    "get_func_ret",
    "get_func_arg_cnt",
    "get_func_ip",
    "get_attach_cookie",
    "sk_storage_get",
    "sk_storage_delete",
    "d_path",
])
.union(TRACING_PROG_FUNC_PROTO_ANY);

// kernel/bpf/bpf_lsm.c, for the attach type BPF_LSM_MAC, which is what the sections `lsm/` and `lsm.s/` hold.
// Such a program runs from a trampoline, so tracing_prog_func_proto() offers it get_func_arg, get_func_ret and
// get_func_arg_cnt; check_get_func_ip() refuses get_func_ip outside kprobe and tracing programs.
// d_path, ima_inode_hash and ima_file_hash are offered to the hooks that may sleep.
// Not cgroup_common_func_proto(), setsockopt and getsockopt: those are for BPF_LSM_CGROUP, and the last two
// are bpf_sk_setsockopt(sk) and bpf_sk_getsockopt(sk).
const BPF_LSM_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "inode_storage_get",
    "inode_storage_delete",
    "sk_storage_get",
    "sk_storage_delete",
    "spin_lock",
    "spin_unlock",
    "bprm_opts_set",
    "ima_inode_hash",
    "ima_file_hash",
    "get_attach_cookie",
    "get_func_arg",
    "get_func_ret",
    "get_func_arg_cnt",
    "d_path",
])
.union(TRACING_PROG_FUNC_PROTO_ANY);

// kernel/bpf/syscall.c. A syscall program has no attach type, so it gets none of what
// tracing_prog_func_proto() offers by attach type or attach target.
const SYSCALL_PROG_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "sys_bpf",
    "btf_find_by_name_kind",
    "sys_close",
    "kallsyms_lookup_name",
])
.union(TRACING_PROG_FUNC_PROTO_ANY);

// struct_ops: each kernel structure that programs can implement has a callback of its own. This is
// bpf_tcp_ca_get_func_proto() of net/ipv4/bpf_tcp_ca.c, for tcp_congestion_ops; sched_ext_ops, Qdisc_ops and
// hid_bpf_ops offer bpf_base_func_proto() alone. Which structure a program implements is not known here, so
// the larger set is offered: what it adds is a clock, and helpers that work on a socket passed to them.
// Not setsockopt and getsockopt: here the ids are bpf_sk_setsockopt(sk) and bpf_sk_getsockopt(sk).
const BPF_TCP_CA_GET_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "tcp_send_ack",
    "sk_storage_get",
    "sk_storage_delete",
    "ktime_get_coarse_ns",
])
.union(BPF_BASE_FUNC_PROTO);

// drivers/media/rc/bpf-lirc.c. This callback does not fall back to bpf_base_func_proto().
const LIRC_MODE2_FUNC_PROTO: HelperSet = HelperSet::of(&[
    "rc_repeat",
    "rc_keydown",
    "rc_pointer_rel",
    "map_lookup_elem",
    "map_update_elem",
    "map_delete_elem",
    "map_push_elem",
    "map_pop_elem",
    "map_peek_elem",
    "ktime_get_ns",
    "ktime_get_boot_ns",
    "tail_call",
    "get_prandom_u32",
    "trace_printk",
]);

// net/netfilter/nf_bpf_link.c
const BPF_NF_FUNC_PROTO: HelperSet = BPF_BASE_FUNC_PROTO;

/// The helpers each program type may call, by `EbpfProgramType::name`.
static HELPERS_BY_PROGRAM_TYPE: [(&str, HelperSet); 33] = [
    ("socket_filter", SK_FILTER_FUNC_PROTO),
    ("xdp", XDP_FUNC_PROTO),
    ("cgroup_device", CGROUP_DEV_FUNC_PROTO),
    ("cgroup_skb", CG_SKB_FUNC_PROTO),
    ("cgroup_sock", SOCK_FILTER_FUNC_PROTO),
    ("kprobe", KPROBE_PROG_FUNC_PROTO),
    ("lwt_in", LWT_IN_FUNC_PROTO),
    ("lwt_out", LWT_OUT_FUNC_PROTO),
    ("lwt_xmit", LWT_XMIT_FUNC_PROTO),
    ("perf_event", PE_PROG_FUNC_PROTO),
    ("sched_act", TC_CLS_ACT_FUNC_PROTO),
    ("sched_cls", TC_CLS_ACT_FUNC_PROTO),
    ("sk_skb", SK_SKB_FUNC_PROTO),
    ("sock_ops", SOCK_OPS_FUNC_PROTO),
    ("tracepoint", TP_PROG_FUNC_PROTO),
    ("cgroup_sockopt", CG_SOCKOPT_FUNC_PROTO),
    ("sk_msg", SK_MSG_FUNC_PROTO),
    ("raw_tracepoint", RAW_TP_PROG_FUNC_PROTO),
    ("raw_tracepoint_writable", RAW_TP_PROG_FUNC_PROTO),
    ("cgroup_sock_addr", SOCK_ADDR_FUNC_PROTO),
    ("lwt_seg6local", LWT_SEG6LOCAL_FUNC_PROTO),
    ("lirc_mode2", LIRC_MODE2_FUNC_PROTO),
    ("sk_reuseport", SK_REUSEPORT_FUNC_PROTO),
    ("flow_dissector", FLOW_DISSECTOR_FUNC_PROTO),
    ("cgroup_sysctl", SYSCTL_FUNC_PROTO),
    // A freplace program takes the place of a function of another program and is offered what that program's
    // type is. The target is not known here, so only the helpers that every callback but lirc_mode2's falls
    // back to are offered.
    ("ext", BPF_BASE_FUNC_PROTO),
    ("tracing", TRACING_PROG_FUNC_PROTO),
    ("struct_ops", BPF_TCP_CA_GET_FUNC_PROTO),
    ("lsm", BPF_LSM_FUNC_PROTO),
    ("sk_lookup", SK_LOOKUP_FUNC_PROTO),
    ("syscall", SYSCALL_PROG_FUNC_PROTO),
    ("netfilter", BPF_NF_FUNC_PROTO),
    // cilium's name for a sched_cls program.
    ("lxc", TC_CLS_ACT_FUNC_PROTO),
];

/// What at least one program type may call.
const HELPERS_OF_SOME_PROGRAM_TYPE: HelperSet = {
    let mut result = HelperSet::EMPTY;
    let mut i = 0;
    while i < HELPERS_BY_PROGRAM_TYPE.len() {
        result = result.union(HELPERS_BY_PROGRAM_TYPE[i].1);
        i += 1;
    }
    result
};

/// The helpers left out of some set above because the id is bound there to a function that does not
/// take the context where the prototype row does.
const HELPERS_OF_SEVERAL_SIGNATURES: HelperSet = HelperSet::of(&[
    "get_socket_cookie",
    "setsockopt",
    "getsockopt",
    "xdp_get_buff_len",
]);

/// Whether Linux offers the helper to programs of the type, bound to the function that the helper's
/// prototype row describes. A program type that the table does not name is offered nothing.
fn is_helper_offered_to(id: i32, program_type_name: Option<&str>) -> bool {
    let Some(program_type_name) = program_type_name else {
        return false;
    };
    // A section whose name names no program type: what the program will be loaded as is not known, so
    // neither is what it will be offered. It may call what some program type may, except where the id
    // stands for functions of different signatures: there the program type decides what the first
    // argument must be. The helper's context descriptor, if it has one, is then the only other
    // restriction (docs/parity/program-types.md of the C++ project).
    if program_type_name == UNKNOWN_PROGRAM_TYPE_NAME {
        return HELPERS_OF_SOME_PROGRAM_TYPE.contains(id)
            && !HELPERS_OF_SEVERAL_SIGNATURES.contains(id);
    }
    HELPERS_BY_PROGRAM_TYPE
        .iter()
        .find(|(name, _)| *name == program_type_name)
        .is_some_and(|(_, helpers)| helpers.contains(id))
}

/// Check whether helper `n` is usable in the current program context.
///
/// A helper is *not* usable when:
/// - `n` is out of the valid range,
/// - it is explicitly marked `unsupported`,
/// - Linux does not offer it to the program type,
/// - it may sleep and the program may not, or
/// - it requires a specific context descriptor that is not the program's.
///
/// `program_context` is the context descriptor of the program type being
/// verified.  If null, context-dependent helpers are rejected.
///
pub fn is_helper_usable(
    n: i32,
    program_context: Option<&EbpfCtxDescriptor>,
    program_type_name: Option<&str>,
    is_sleepable: bool,
) -> bool {
    if n < 0 || n >= PROTOTYPES.len() as i32 {
        return false;
    }
    let proto = &PROTOTYPES[n as usize];

    // Explicitly unsupported.
    if proto.unsupported {
        return false;
    }

    // The program type must be one that Linux offers the helper to.
    if !is_helper_offered_to(n, program_type_name) {
        return false;
    }

    // Sleepable helpers are only usable in sleepable programs.
    if proto.might_sleep && !is_sleepable {
        return false;
    }

    // If the helper has a context descriptor, it must be the hook's: the same object, since contexts
    // that differ in what surrounds them may have descriptors of equal value.
    // `SK_BUFF_NO_META` is the same `__sk_buff` struct as `SK_BUFF` without the tc-only data_meta
    // pointer, so `__sk_buff` helpers accept both.
    if let Some(required_ctx) = proto.ctx_descriptor {
        let Some(program_ctx) = program_context else {
            return false;
        };
        let hook_ctx = if std::ptr::eq(program_ctx, &raw const SK_BUFF_NO_META) {
            &SK_BUFF
        } else {
            program_ctx
        };
        if !std::ptr::eq(required_ctx, hook_ctx) {
            return false;
        }
    }

    true
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::spec_type_descriptors::{RAW_TRACEPOINT_DESCR, SK_SKB_REGIONS};

    #[test]
    fn test_prototype_count() {
        assert_eq!(PROTOTYPES.len(), 212);
    }

    #[test]
    fn test_first_entry_is_unspec() {
        let p = &PROTOTYPES[0];
        assert_eq!(p.name, "unspec");
        assert_eq!(p.return_type, EbpfReturnType::Unsupported);
    }

    #[test]
    fn test_last_entry_is_cgrp_storage_delete() {
        let p = &PROTOTYPES[211];
        assert_eq!(p.name, "cgrp_storage_delete");
        assert_eq!(p.return_type, EbpfReturnType::Integer);
    }

    #[test]
    fn test_tail_call_prototype() {
        let p = &PROTOTYPES[12];
        assert_eq!(p.name, "tail_call");
        assert_eq!(p.return_type, EbpfReturnType::VoidOrNoReturnIfSucceed);
        assert!(p.reallocate_packet);
        assert_eq!(p.argument_type[0], EbpfArgumentType::PtrToCtx);
        assert_eq!(p.argument_type[1], EbpfArgumentType::PtrToMapOfPrograms);
        assert_eq!(p.argument_type[2], EbpfArgumentType::Anything);
    }

    #[test]
    fn test_map_lookup_elem_prototype() {
        let p = &PROTOTYPES[1];
        assert_eq!(p.name, "map_lookup_elem");
        assert_eq!(p.return_type, EbpfReturnType::PtrToMapValueOrNull);
        assert_eq!(p.argument_type[0], EbpfArgumentType::PtrToMap);
        assert_eq!(p.argument_type[1], EbpfArgumentType::PtrToMapKey);
    }

    #[test]
    fn test_reallocate_packet_helpers() {
        // skb_adjust_room (50), skb_change_head (43), xdp_adjust_head (44),
        // xdp_adjust_tail (65), xdp_adjust_meta (54), lwt_seg6_adjust_srh (75)
        let realloc_ids = [9, 18, 19, 31, 38, 39, 43, 44, 50, 54, 65, 75, 90, 91];
        for &id in &realloc_ids {
            assert!(
                PROTOTYPES[id].reallocate_packet,
                "helper {id} should have reallocate_packet=true"
            );
        }
        // Most helpers should NOT reallocate.
        assert!(!PROTOTYPES[1].reallocate_packet);
        assert!(!PROTOTYPES[0].reallocate_packet);
    }

    #[test]
    fn test_ctx_descriptor_helpers() {
        // skb_store_bytes (9) requires SK_BUFF context
        let p = &PROTOTYPES[9];
        assert!(p.ctx_descriptor.is_some());
        let ctx = p.ctx_descriptor.unwrap();
        assert_eq!(ctx.size, SK_SKB_REGIONS);

        // get_prandom_u32 (7) has no context requirement
        assert!(PROTOTYPES[7].ctx_descriptor.is_none());
    }

    #[test]
    fn test_unsupported_dynptr_helpers() {
        // dynptr helpers 197-203 are explicitly unsupported
        for (id, proto) in PROTOTYPES.iter().enumerate().take(203 + 1).skip(197) {
            assert!(proto.unsupported, "helper {id} should be unsupported");
        }
        // user_ringbuf_drain (209) is also unsupported
        assert!(PROTOTYPES[209].unsupported);
    }

    #[test]
    fn test_is_helper_usable_out_of_range() {
        assert!(!is_helper_usable(-1, None, None, false));
        assert!(!is_helper_usable(212, None, None, false));
        assert!(!is_helper_usable(i32::MAX, None, None, false));
    }

    #[test]
    fn test_is_helper_usable_unsupported() {
        // dynptr_from_mem (197) is explicitly unsupported
        assert!(!is_helper_usable(197, None, None, false));
    }

    #[test]
    fn test_is_helper_usable_no_context_required() {
        // get_prandom_u32 (7) has no context requirement, should be usable
        assert!(is_helper_usable(7, None, Some("xdp"), false));
        // A program type that the table does not name is offered nothing.
        assert!(!is_helper_usable(7, None, Some("no_such_type"), false));
        assert!(!is_helper_usable(7, None, None, false));
    }

    #[test]
    fn test_is_helper_usable_context_match() {
        // skb_store_bytes (9) requires SK_BUFF context
        let tc = Some("sched_cls");
        assert!(is_helper_usable(9, Some(&SK_BUFF), tc, false));
        // The same struct without data_meta.
        assert!(is_helper_usable(9, Some(&SK_BUFF_NO_META), tc, false));
        // Should fail with XDP context
        assert!(!is_helper_usable(9, Some(&XDP_MD), tc, false));
        // Should fail with null context
        assert!(!is_helper_usable(9, None, tc, false));
    }

    #[test]
    fn test_is_helper_usable_context_is_matched_by_identity() {
        // get_func_arg (183) reads the words around the argument array, which only a trampoline
        // lays out. A raw tracepoint's context has a descriptor of the same value.
        let tracing = Some("tracing");
        assert_eq!(TRACING_DESCR, RAW_TRACEPOINT_DESCR);
        assert!(is_helper_usable(183, Some(&TRACING_DESCR), tracing, false));
        assert!(!is_helper_usable(
            183,
            Some(&RAW_TRACEPOINT_DESCR),
            tracing,
            false
        ));
    }

    #[test]
    fn test_unknown_program_type_may_call_what_some_type_may() {
        let unknown = Some(UNKNOWN_PROGRAM_TYPE_NAME);
        assert!(is_helper_usable(9, Some(&SK_BUFF_NO_META), unknown, false));
        // get_socket_cookie (46) stands for functions of different signatures.
        assert!(!is_helper_usable(
            46,
            Some(&SK_BUFF_NO_META),
            unknown,
            false
        ));
    }

    #[test]
    fn test_socket_cookie_program_type_gating() {
        assert!(is_helper_usable(
            46,
            Some(&SK_BUFF),
            Some("socket_filter"),
            false
        ));
        assert!(is_helper_usable(
            46,
            Some(&SOCK_ADDR_DESCR),
            Some("cgroup_sock_addr"),
            false
        ));
        assert!(!is_helper_usable(46, Some(&XDP_MD), Some("xdp"), false));
        assert!(!is_helper_usable(46, Some(&SK_BUFF), None, false));
        assert!(!is_helper_usable(
            47,
            Some(&SOCK_ADDR_DESCR),
            Some("cgroup_sock_addr"),
            false
        ));
    }

    #[test]
    fn test_might_sleep_helpers_require_sleepable_program() {
        // d_path (147), copy_from_user (148), ima_inode_hash (161),
        // copy_from_user_task (191), ima_file_hash (193) all sleep.
        for &id in &[147, 148, 161, 191, 193] {
            assert!(
                PROTOTYPES[id as usize].might_sleep,
                "helper {id} should be marked might_sleep"
            );
            assert!(
                !is_helper_usable(id, None, Some("tracing"), false),
                "might_sleep helper {id} must be rejected in non-sleepable program"
            );
            let program_type = if matches!(id, 161 | 193) {
                "lsm"
            } else {
                "tracing"
            };
            assert!(
                is_helper_usable(id, None, Some(program_type), true),
                "might_sleep helper {id} must be allowed in sleepable program"
            );
        }
    }

    #[test]
    fn test_all_names_non_empty() {
        for (i, p) in PROTOTYPES.iter().enumerate() {
            assert!(!p.name.is_empty(), "helper {i} has empty name");
        }
    }
}
