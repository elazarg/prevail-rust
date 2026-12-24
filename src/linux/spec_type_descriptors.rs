// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Context descriptors and context layouts of the Linux eBPF program types.
//! Ported from `src/linux/gpl/spec_type_descriptors.hpp`.

use crate::spec::ebpf_base::EbpfCtxDescriptor;
use crate::spec::type_descriptors::{
    EbpfFieldRange, EbpfStructDescriptor, EbpfStructFieldDescriptor as Field, join_fields,
    select_fields,
};

// Context struct sizes — verified against kernel 6.14 uapi headers.
// A size is the upper bound every context access is checked against, so it
// must never exceed the object the program actually receives: rounding up
// accepts out-of-bounds accesses. pt_regs is architecture-specific and an
// ELF object does not name its target, so kprobe and perf_event model the
// x86_64 layout; that is merely conservative for targets with a larger
// pt_regs (e.g. arm64), and a platform targeting a smaller one must supply
// its own descriptors.
pub const PERF_MAX_TRACE_SIZE: i32 = 2048;
pub const PTREGS_SIZE: i32 = 21 * 8; // sizeof(pt_regs) on x86_64: r15 through ss
pub const CGROUP_DEV_REGIONS: i32 = 12; // sizeof(bpf_cgroup_dev_ctx): 3 × u32
pub const KPROBE_REGIONS: i32 = PTREGS_SIZE; // sizeof(pt_regs)
pub const TRACEPOINT_REGIONS: i32 = PERF_MAX_TRACE_SIZE;
pub const PERF_EVENT_REGIONS: i32 = PTREGS_SIZE + 2 * 8; // sizeof(bpf_perf_event_data): regs, sample_period, addr
pub const SK_SKB_REGIONS: i32 = 192; // sizeof(__sk_buff): 48 fields through hwtstamp
pub const XDP_REGIONS: i32 = 24; // sizeof(xdp_md): 6 × u32, incl. egress_ifindex
pub const CGROUP_SOCK_REGIONS: i32 = 80; // sizeof(bpf_sock): through rx_queue_mapping
pub const SOCK_OPS_REGIONS: i32 = 224; // sizeof(bpf_sock_ops): through skb_hwtstamp
pub const SOCK_ADDR_REGIONS: i32 = 72; // sizeof(bpf_sock_addr)
pub const SOCKOPT_REGIONS: i32 = 40; // sizeof(bpf_sockopt)
pub const SK_LOOKUP_REGIONS: i32 = 72; // sizeof(bpf_sk_lookup)
pub const SK_MSG_REGIONS: i32 = 80; // sizeof(sk_msg_md)
pub const SK_REUSEPORT_REGIONS: i32 = 56; // sizeof(sk_reuseport_md)
pub const CGROUP_SYSCTL_REGIONS: i32 = 8; // sizeof(bpf_sysctl): 2 × u32
// Tracing, LSM, struct_ops and raw tracepoint programs receive arguments as context:
// an array of u64 values. The kernel allows up to 12 args
// (MAX_BPF_FUNC_ARGS), but typical functions have at most 5.
pub const TRACING_REGIONS: i32 = 12 * 8;
// LIRC_MODE2: context is a single u32 (pulse/space sample).
pub const LIRC_MODE2_REGIONS: i32 = 4;
// Netfilter: context is struct bpf_nf_ctx { nf_hook_state*, sk_buff* }.
pub const NETFILTER_REGIONS: i32 = 2 * 8;
// Syscall: context is user-supplied buffer, kernel allows up to U16_MAX.
pub const SYSCALL_REGIONS: i32 = 65535;

const fn range(begin: i32, end: i32) -> EbpfFieldRange {
    EbpfFieldRange { begin, end }
}

/// The field of four bytes at `offset`, as a range.
const fn u32_at(offset: i32) -> EbpfFieldRange {
    range(offset, offset + 4)
}

/// The field of eight bytes at `offset`, as a range.
const fn u64_at(offset: i32) -> EbpfFieldRange {
    range(offset, offset + 8)
}

const fn struct_layout(size: i32, fields: &'static [Field]) -> EbpfStructDescriptor {
    EbpfStructDescriptor { size, fields }
}

// The tables below state which accesses Linux admits to the fields of a structure that it does not let a
// program access as memory: it rewrites each access into one to the kernel object behind the field (the
// convert_ctx_access() of a program type), and its verifier admits an access only if the is_valid_access() of
// the program type does. Each table mirrors the function it names, as of Linux 6.18. Offsets are those of the
// uapi structs in include/uapi/linux/bpf.h.
//
// Five shapes recur. Linux loads a field of Field::narrow() whole and narrows the result, so any aligned load
// within it is admitted, but a store only of the whole field. A Field::narrow_at_start() is the same, except
// that is_valid_access() matches it by its offset alone, so a narrow load must be at its start. An
// Field::exact() admits only an access of its whole width. A Field::pointer() is a Field::exact() whose load
// runs as the load of a 64-bit pointer, so Linux admits no sign-extending load of it. A Field::memory() is
// accessed as written.
//
// A context that Linux does not rewrite accesses to (the pt_regs of a kprobe, a trace record, an array of
// arguments) is memory, and has a table all the same: its is_valid_access() still says which of its bytes a
// program may load, and that every access is aligned to its width.

// A port of 16 bits, narrowed like any field, which Linux also admits a 32-bit load of at its start: the
// field was once 32 bits wide. The 16 bits of padding behind it are not part of it.
const fn port16_field(offset: i32) -> Field {
    let mut field = Field::narrow(offset, 2);
    field.extra_read_widths_at_start = 4;
    field
}

// struct bpf_sock.
mod bpf_sock_field {
    use super::{EbpfFieldRange, range, u32_at};
    pub const BOUND_DEV_IF: i32 = 0;
    pub const FAMILY: i32 = 4;
    pub const TYPE: i32 = 8;
    pub const PROTOCOL: i32 = 12;
    pub const MARK: i32 = 16;
    pub const PRIORITY: i32 = 20;
    pub const SRC_IP4: i32 = 24;
    pub const SRC_IP6: i32 = 28; // [4]
    pub const SRC_PORT: i32 = 44;
    pub const DST_PORT: i32 = 48; // __be16, followed by 16 bits of padding
    pub const DST_IP4: i32 = 52;
    pub const DST_IP6: i32 = 56; // [4]
    pub const STATE: i32 = 72;
    pub const RX_QUEUE_MAPPING: i32 = 76;
    pub const BOUND_DEV_IF_RANGE: EbpfFieldRange = u32_at(BOUND_DEV_IF);
    pub const MARK_AND_PRIORITY: EbpfFieldRange = range(MARK, SRC_IP4);
    pub const SRC_IP4_RANGE: EbpfFieldRange = u32_at(SRC_IP4);
    pub const SRC_IP6_RANGE: EbpfFieldRange = range(SRC_IP6, SRC_PORT);
}

// bpf_sock_is_valid_access(): the shape of an access to each field, whoever makes it.
const BPF_SOCK_FIELDS: [Field; 14] = [
    Field::exact(bpf_sock_field::BOUND_DEV_IF, 4),
    Field::narrow_at_start(bpf_sock_field::FAMILY, 4),
    Field::narrow_at_start(bpf_sock_field::TYPE, 4),
    Field::narrow_at_start(bpf_sock_field::PROTOCOL, 4),
    Field::exact(bpf_sock_field::MARK, 4),
    Field::exact(bpf_sock_field::PRIORITY, 4),
    Field::narrow(bpf_sock_field::SRC_IP4, 4),
    Field::narrow(bpf_sock_field::SRC_IP6, 4).array(4),
    Field::narrow_at_start(bpf_sock_field::SRC_PORT, 4),
    // The padding after it admits nothing.
    port16_field(bpf_sock_field::DST_PORT),
    Field::narrow(bpf_sock_field::DST_IP4, 4),
    Field::narrow(bpf_sock_field::DST_IP6, 4).array(4),
    Field::narrow_at_start(bpf_sock_field::STATE, 4),
    Field::narrow_at_start(bpf_sock_field::RX_QUEUE_MAPPING, 4),
];

// bpf_sock_common_is_valid_access(): a socket reached through a pointer, which may be one of several kinds of
// socket, so the fields from type to priority are withheld. Prevail collapses Linux's PTR_TO_SOCK_COMMON and
// PTR_TO_SOCKET into one T_SOCKET, so direct socket access uses this common subset.
const BPF_SOCK_COMMON_FIELDS: [Field; BPF_SOCK_FIELDS.len()] = select_fields(
    BPF_SOCK_FIELDS,
    &[range(bpf_sock_field::TYPE, bpf_sock_field::SRC_IP4)],
    &[],
);
pub static BPF_SOCK_COMMON_LAYOUT: EbpfStructDescriptor =
    struct_layout(CGROUP_SOCK_REGIONS, &BPF_SOCK_COMMON_FIELDS);

// sock_filter_is_valid_access() for the sock_create and sock_release attach points of cgroup_sock, where the
// socket is not bound yet or no longer: no source address, and the three fields a hook may set are writable
// (__sock_filter_check_attach_type()).
const BPF_SOCK_CREATE_FIELDS: [Field; BPF_SOCK_FIELDS.len()] = select_fields(
    BPF_SOCK_FIELDS,
    &[range(bpf_sock_field::SRC_IP4, bpf_sock_field::DST_PORT)],
    &[
        bpf_sock_field::BOUND_DEV_IF,
        bpf_sock_field::MARK,
        bpf_sock_field::PRIORITY,
    ],
);
pub static BPF_SOCK_CREATE_LAYOUT: EbpfStructDescriptor =
    struct_layout(CGROUP_SOCK_REGIONS, &BPF_SOCK_CREATE_FIELDS);

// sock_filter_is_valid_access() for the post_bind attach points of cgroup_sock: the socket is bound, so it has
// a source port and the source address of its family. The three fields that the hooks above may set are not
// for these hooks, not even to load, and they may store to nothing.
const BPF_SOCK_POST_BIND4_FIELDS: [Field; BPF_SOCK_FIELDS.len()] = select_fields(
    BPF_SOCK_FIELDS,
    &[
        bpf_sock_field::BOUND_DEV_IF_RANGE,
        bpf_sock_field::MARK_AND_PRIORITY,
        bpf_sock_field::SRC_IP6_RANGE,
    ],
    &[],
);
const BPF_SOCK_POST_BIND6_FIELDS: [Field; BPF_SOCK_FIELDS.len()] = select_fields(
    BPF_SOCK_FIELDS,
    &[
        bpf_sock_field::BOUND_DEV_IF_RANGE,
        bpf_sock_field::MARK_AND_PRIORITY,
        bpf_sock_field::SRC_IP4_RANGE,
    ],
    &[],
);
// A post_bind hook whose section name does not tell the family sees the address of neither.
const BPF_SOCK_POST_BIND_FIELDS: [Field; BPF_SOCK_FIELDS.len()] = select_fields(
    BPF_SOCK_FIELDS,
    &[
        bpf_sock_field::BOUND_DEV_IF_RANGE,
        bpf_sock_field::MARK_AND_PRIORITY,
        bpf_sock_field::SRC_IP4_RANGE,
        bpf_sock_field::SRC_IP6_RANGE,
    ],
    &[],
);
pub static BPF_SOCK_POST_BIND4_LAYOUT: EbpfStructDescriptor =
    struct_layout(CGROUP_SOCK_REGIONS, &BPF_SOCK_POST_BIND4_FIELDS);
pub static BPF_SOCK_POST_BIND6_LAYOUT: EbpfStructDescriptor =
    struct_layout(CGROUP_SOCK_REGIONS, &BPF_SOCK_POST_BIND6_FIELDS);
pub static BPF_SOCK_POST_BIND_LAYOUT: EbpfStructDescriptor =
    struct_layout(CGROUP_SOCK_REGIONS, &BPF_SOCK_POST_BIND_FIELDS);

// Context layouts: the accesses that each program type's is_valid_access() admits in Linux, which rewrites a
// context access into an access to the kernel object behind the field at its offset.

// bpf_perf_event_data (pe_prog_is_valid_access, pe_prog_convert_ctx_access): every load outside sample_period
// and addr runs as a load of a whole word of the interrupted pt_regs, so only those are admitted; the two
// u64 fields are loaded whole and then narrowed, so they admit narrow loads.
const BPF_PERF_EVENT_DATA_FIELDS: [Field; 3] = [
    Field::exact(0, 8).array(PTREGS_SIZE / 8),
    Field::narrow(PTREGS_SIZE, 8),     // sample_period
    Field::narrow(PTREGS_SIZE + 8, 8), // addr
];
pub static BPF_PERF_EVENT_DATA_LAYOUT: EbpfStructDescriptor =
    struct_layout(PERF_EVENT_REGIONS, &BPF_PERF_EVENT_DATA_FIELDS);

// struct __sk_buff.
mod sk_buff_field {
    use super::{EbpfFieldRange, range};
    pub const LEN: i32 = 0;
    pub const PKT_TYPE: i32 = 4;
    pub const MARK: i32 = 8;
    pub const QUEUE_MAPPING: i32 = 12;
    pub const PROTOCOL: i32 = 16;
    pub const VLAN_PRESENT: i32 = 20;
    pub const VLAN_TCI: i32 = 24;
    pub const VLAN_PROTO: i32 = 28;
    pub const PRIORITY: i32 = 32;
    pub const INGRESS_IFINDEX: i32 = 36;
    pub const IFINDEX: i32 = 40;
    pub const TC_INDEX: i32 = 44;
    pub const CB: i32 = 48; // [5]
    pub const HASH: i32 = 68;
    pub const TC_CLASSID: i32 = 72;
    pub const DATA: i32 = 76;
    pub const DATA_END: i32 = 80;
    pub const NAPI_ID: i32 = 84;
    pub const FAMILY: i32 = 88;
    pub const REMOTE_IP4: i32 = 92;
    pub const LOCAL_IP4: i32 = 96;
    pub const REMOTE_IP6: i32 = 100; // [4]
    pub const LOCAL_IP6: i32 = 116; // [4]
    pub const REMOTE_PORT: i32 = 132;
    pub const LOCAL_PORT: i32 = 136;
    pub const DATA_META: i32 = 140;
    pub const FLOW_KEYS: i32 = 144;
    pub const TSTAMP: i32 = 152;
    pub const WIRE_LEN: i32 = 160;
    pub const GSO_SEGS: i32 = 164;
    pub const SK: i32 = 168;
    pub const GSO_SIZE: i32 = 176;
    pub const TSTAMP_TYPE: i32 = 180; // __u8, followed by 24 bits of padding
    pub const HWTSTAMP: i32 = 184;
    // The socket fields that only some program types may see, as one range: family to local_port.
    pub const SOCKET_FIELDS: EbpfFieldRange = range(FAMILY, DATA_META);
}

// bpf_skb_is_valid_access(): the shape of an access to each field, in whichever program type may make it.
// Which fields a program type sees and which it may store to is its own is_valid_access(), below. flow_keys
// (flow_dissector only) and the padding after tstamp_type are left out: nothing here admits them.
const SK_BUFF_FIELDS: [Field; 32] = [
    Field::narrow(sk_buff_field::LEN, 4),
    Field::narrow(sk_buff_field::PKT_TYPE, 4),
    Field::narrow(sk_buff_field::MARK, 4),
    Field::narrow(sk_buff_field::QUEUE_MAPPING, 4),
    Field::narrow(sk_buff_field::PROTOCOL, 4),
    Field::narrow(sk_buff_field::VLAN_PRESENT, 4),
    Field::narrow(sk_buff_field::VLAN_TCI, 4),
    Field::narrow(sk_buff_field::VLAN_PROTO, 4),
    Field::narrow(sk_buff_field::PRIORITY, 4),
    Field::narrow(sk_buff_field::INGRESS_IFINDEX, 4),
    Field::narrow(sk_buff_field::IFINDEX, 4),
    Field::narrow(sk_buff_field::TC_INDEX, 4),
    // The program's scratch space: 20 bytes of skb->cb, accessed as written.
    Field::memory(sk_buff_field::CB, 20, 8),
    Field::narrow(sk_buff_field::HASH, 4),
    Field::narrow(sk_buff_field::TC_CLASSID, 4),
    // Loads of the packet pointers run as loads of 64-bit pointers.
    Field::pointer(sk_buff_field::DATA, 4),
    Field::pointer(sk_buff_field::DATA_END, 4),
    Field::narrow(sk_buff_field::NAPI_ID, 4),
    Field::narrow(sk_buff_field::FAMILY, 4),
    Field::exact(sk_buff_field::REMOTE_IP4, 4),
    Field::exact(sk_buff_field::LOCAL_IP4, 4),
    Field::exact(sk_buff_field::REMOTE_IP6, 4).array(4),
    Field::exact(sk_buff_field::LOCAL_IP6, 4).array(4),
    Field::narrow(sk_buff_field::REMOTE_PORT, 4),
    Field::narrow(sk_buff_field::LOCAL_PORT, 4),
    Field::pointer(sk_buff_field::DATA_META, 4),
    Field::exact(sk_buff_field::TSTAMP, 8),
    Field::narrow(sk_buff_field::WIRE_LEN, 4),
    Field::narrow(sk_buff_field::GSO_SEGS, 4),
    Field::exact(sk_buff_field::SK, 8),
    Field::narrow(sk_buff_field::GSO_SIZE, 4),
    Field::exact(sk_buff_field::HWTSTAMP, 8),
];

// sk_filter_is_valid_access(): socket_filter. No packet pointers, and only the scratch space is writable.
const SK_FILTER_CTX_FIELDS: [Field; SK_BUFF_FIELDS.len()] = select_fields(
    SK_BUFF_FIELDS,
    &[
        u32_at(sk_buff_field::TC_CLASSID),
        u32_at(sk_buff_field::DATA),
        u32_at(sk_buff_field::DATA_END),
        sk_buff_field::SOCKET_FIELDS,
        u32_at(sk_buff_field::DATA_META),
        u64_at(sk_buff_field::TSTAMP),
        u32_at(sk_buff_field::WIRE_LEN),
        u64_at(sk_buff_field::HWTSTAMP),
    ],
    &[sk_buff_field::CB],
);
pub static SK_FILTER_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(SK_SKB_REGIONS, &SK_FILTER_CTX_FIELDS);

// cg_skb_is_valid_access(): cgroup_skb. Two of its rules depend on whether the loader has CAP_BPF, which is
// not known here. Without it Linux admits no store to tstamp, so none is admitted. Without it Linux also
// withholds data and data_end, but those stay: the program type is modeled as one that reads the packet
// (EbpfProgramType::packet_writable; see docs/parity/program-types.md).
const CG_SKB_CTX_FIELDS: [Field; SK_BUFF_FIELDS.len()] = select_fields(
    SK_BUFF_FIELDS,
    &[
        u32_at(sk_buff_field::TC_CLASSID),
        u32_at(sk_buff_field::DATA_META),
        u32_at(sk_buff_field::WIRE_LEN),
    ],
    &[
        sk_buff_field::MARK,
        sk_buff_field::PRIORITY,
        sk_buff_field::CB,
    ],
);
pub static CG_SKB_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(SK_SKB_REGIONS, &CG_SKB_CTX_FIELDS);

// lwt_is_valid_access(): lwt_in, lwt_out, lwt_xmit and lwt_seg6local.
const LWT_CTX_FIELDS: [Field; SK_BUFF_FIELDS.len()] = select_fields(
    SK_BUFF_FIELDS,
    &[
        u32_at(sk_buff_field::TC_CLASSID),
        sk_buff_field::SOCKET_FIELDS,
        u32_at(sk_buff_field::DATA_META),
        u64_at(sk_buff_field::TSTAMP),
        u32_at(sk_buff_field::WIRE_LEN),
        u64_at(sk_buff_field::HWTSTAMP),
    ],
    &[
        sk_buff_field::MARK,
        sk_buff_field::PRIORITY,
        sk_buff_field::CB,
    ],
);
pub static LWT_CTX_LAYOUT: EbpfStructDescriptor = struct_layout(SK_SKB_REGIONS, &LWT_CTX_FIELDS);

// Every field of __sk_buff, with the stores that sched_cls and sched_act may make and the one byte of
// tstamp_type that only they may load. None of the program types here admits a store that this does not.
const SK_BUFF_WIDEST_FIELDS: [Field; SK_BUFF_FIELDS.len() + 1] = join_fields(
    select_fields(
        SK_BUFF_FIELDS,
        &[],
        &[
            sk_buff_field::MARK,
            sk_buff_field::TC_INDEX,
            sk_buff_field::PRIORITY,
            sk_buff_field::TC_CLASSID,
            sk_buff_field::CB,
            sk_buff_field::TSTAMP,
            sk_buff_field::QUEUE_MAPPING,
        ],
    ),
    [Field::exact(sk_buff_field::TSTAMP_TYPE, 1)],
);

// tc_cls_act_is_valid_access(): sched_cls and sched_act see all of that but the socket fields.
const TC_CTX_FIELDS: [Field; SK_BUFF_WIDEST_FIELDS.len()] =
    select_fields(SK_BUFF_WIDEST_FIELDS, &[sk_buff_field::SOCKET_FIELDS], &[]);
pub static TC_CTX_LAYOUT: EbpfStructDescriptor = struct_layout(SK_SKB_REGIONS, &TC_CTX_FIELDS);

// sk_skb_is_valid_access(): sk_skb.
const SK_SKB_CTX_FIELDS: [Field; SK_BUFF_FIELDS.len()] = select_fields(
    SK_BUFF_FIELDS,
    &[
        u32_at(sk_buff_field::MARK),
        u32_at(sk_buff_field::TC_CLASSID),
        u32_at(sk_buff_field::DATA_META),
        u64_at(sk_buff_field::TSTAMP),
        u32_at(sk_buff_field::WIRE_LEN),
        u64_at(sk_buff_field::HWTSTAMP),
    ],
    &[sk_buff_field::TC_INDEX, sk_buff_field::PRIORITY],
);
pub static SK_SKB_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(SK_SKB_REGIONS, &SK_SKB_CTX_FIELDS);

// A program in a section whose name names no program type (linux_unknown_program_type). It is checked on an
// __sk_buff, but it may be any of the program types above, or none of them. An access is admitted if one of
// them admits it. bpf_convert_ctx_access(), which all of them share, then rewrites it the same way whichever
// of them the program turns out to be: a store so admitted has a store form there, and a load is of the width
// and at the offset that the rewriting of its field expects. Which fields the program really has depends on
// its type, which stays unknown (see docs/parity/program-types.md).
pub static SK_BUFF_UNKNOWN_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(SK_SKB_REGIONS, &SK_BUFF_WIDEST_FIELDS);

// flow_dissector_is_valid_access(): of a struct __sk_buff, a flow dissector sees the packet pointers and the
// pointer to the keys it fills in, and may store to nothing.
const FLOW_DISSECTOR_CTX_FIELDS: [Field; 3] = [
    Field::pointer(sk_buff_field::DATA, 4),
    Field::pointer(sk_buff_field::DATA_END, 4),
    Field::exact(sk_buff_field::FLOW_KEYS, 8),
];
pub static FLOW_DISSECTOR_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(SK_SKB_REGIONS, &FLOW_DISSECTOR_CTX_FIELDS);

// struct xdp_md, xdp_is_valid_access(): six words, each loaded whole, three of them packet pointers. Linux lets
// a program that is offloaded to a device store to rx_queue_index, which is not known here: no store is
// admitted.
mod xdp_md_field {
    pub const DATA: i32 = 0;
    pub const DATA_END: i32 = 4;
    pub const DATA_META: i32 = 8;
    pub const INGRESS_IFINDEX: i32 = 12;
    pub const RX_QUEUE_INDEX: i32 = 16;
    pub const EGRESS_IFINDEX: i32 = 20;
}

const XDP_MD_FIELDS: [Field; 6] = [
    // Loads of the packet pointers run as loads of 64-bit pointers.
    Field::pointer(xdp_md_field::DATA, 4),
    Field::pointer(xdp_md_field::DATA_END, 4),
    Field::pointer(xdp_md_field::DATA_META, 4),
    // The indices of devices and of a queue are numbers.
    Field::exact(xdp_md_field::INGRESS_IFINDEX, 4),
    Field::exact(xdp_md_field::RX_QUEUE_INDEX, 4),
    Field::exact(xdp_md_field::EGRESS_IFINDEX, 4),
];
// Only a program that a devmap runs when a frame is transmitted has a device that the frame leaves through.
const XDP_CTX_FIELDS: [Field; XDP_MD_FIELDS.len()] =
    select_fields(XDP_MD_FIELDS, &[u32_at(xdp_md_field::EGRESS_IFINDEX)], &[]);
pub static XDP_CTX_LAYOUT: EbpfStructDescriptor = struct_layout(XDP_REGIONS, &XDP_CTX_FIELDS);
pub static XDP_DEVMAP_CTX_LAYOUT: EbpfStructDescriptor = struct_layout(XDP_REGIONS, &XDP_MD_FIELDS);

// struct sk_msg_md, sk_msg_is_valid_access(): every field is loaded whole, and none is stored to.
mod sk_msg_md_field {
    pub const DATA: i32 = 0;
    pub const DATA_END: i32 = 8;
    pub const FAMILY: i32 = 16;
    pub const REMOTE_IP4: i32 = 20;
    pub const LOCAL_IP4: i32 = 24;
    pub const REMOTE_IP6: i32 = 28; // [4]
    pub const LOCAL_IP6: i32 = 44; // [4]
    pub const REMOTE_PORT: i32 = 60;
    pub const LOCAL_PORT: i32 = 64;
    pub const SIZE: i32 = 68;
    pub const SK: i32 = 72;
}

const SK_MSG_MD_FIELDS: [Field; 11] = [
    Field::exact(sk_msg_md_field::DATA, 8),
    Field::exact(sk_msg_md_field::DATA_END, 8),
    Field::exact(sk_msg_md_field::FAMILY, 4),
    Field::exact(sk_msg_md_field::REMOTE_IP4, 4),
    Field::exact(sk_msg_md_field::LOCAL_IP4, 4),
    Field::exact(sk_msg_md_field::REMOTE_IP6, 4).array(4),
    Field::exact(sk_msg_md_field::LOCAL_IP6, 4).array(4),
    Field::exact(sk_msg_md_field::REMOTE_PORT, 4),
    Field::exact(sk_msg_md_field::LOCAL_PORT, 4),
    Field::exact(sk_msg_md_field::SIZE, 4),
    Field::exact(sk_msg_md_field::SK, 8),
];
pub static SK_MSG_MD_LAYOUT: EbpfStructDescriptor =
    struct_layout(SK_MSG_REGIONS, &SK_MSG_MD_FIELDS);

// struct bpf_sk_lookup, sk_lookup_is_valid_access(): read only, and narrowed anywhere but in sk.
mod bpf_sk_lookup_field {
    pub const SK: i32 = 0; // in a union with a 64-bit cookie
    pub const FAMILY: i32 = 8;
    pub const PROTOCOL: i32 = 12;
    pub const REMOTE_IP4: i32 = 16;
    pub const REMOTE_IP6: i32 = 20; // [4]
    pub const REMOTE_PORT: i32 = 36; // __be16, followed by 16 bits of padding
    pub const LOCAL_IP4: i32 = 40;
    pub const LOCAL_IP6: i32 = 44; // [4]
    pub const LOCAL_PORT: i32 = 60;
    pub const INGRESS_IFINDEX: i32 = 64;
}

const BPF_SK_LOOKUP_FIELDS: [Field; 11] = [
    Field::exact(bpf_sk_lookup_field::SK, 8),
    Field::narrow(bpf_sk_lookup_field::FAMILY, 4),
    Field::narrow(bpf_sk_lookup_field::PROTOCOL, 4),
    Field::narrow(bpf_sk_lookup_field::REMOTE_IP4, 4),
    Field::narrow(bpf_sk_lookup_field::REMOTE_IP6, 4).array(4),
    port16_field(bpf_sk_lookup_field::REMOTE_PORT),
    // Here Linux admits loads of the padding too, narrowed within its 16 bits: they yield zero.
    Field::narrow(bpf_sk_lookup_field::REMOTE_PORT + 2, 2),
    Field::narrow(bpf_sk_lookup_field::LOCAL_IP4, 4),
    Field::narrow(bpf_sk_lookup_field::LOCAL_IP6, 4).array(4),
    Field::narrow(bpf_sk_lookup_field::LOCAL_PORT, 4),
    Field::narrow(bpf_sk_lookup_field::INGRESS_IFINDEX, 4),
];
pub static BPF_SK_LOOKUP_LAYOUT: EbpfStructDescriptor =
    struct_layout(SK_LOOKUP_REGIONS, &BPF_SK_LOOKUP_FIELDS);

// struct sk_reuseport_md, sk_reuseport_is_valid_access(): read only.
mod sk_reuseport_md_field {
    pub const DATA: i32 = 0;
    pub const DATA_END: i32 = 8;
    pub const LEN: i32 = 16;
    pub const ETH_PROTOCOL: i32 = 20;
    pub const IP_PROTOCOL: i32 = 24;
    pub const BIND_INANY: i32 = 28;
    pub const HASH: i32 = 32; // followed by 32 bits of padding
    pub const SK: i32 = 40;
    pub const MIGRATING_SK: i32 = 48;
}

const SK_REUSEPORT_MD_FIELDS: [Field; 10] = [
    Field::exact(sk_reuseport_md_field::DATA, 8),
    Field::exact(sk_reuseport_md_field::DATA_END, 8),
    Field::narrow(sk_reuseport_md_field::LEN, 4),
    // Narrowed to no less than the 16 bits of the field behind it: the whole word, or either half.
    Field::exact(sk_reuseport_md_field::ETH_PROTOCOL, 4),
    Field::exact(sk_reuseport_md_field::ETH_PROTOCOL, 2).array(2),
    Field::narrow(sk_reuseport_md_field::IP_PROTOCOL, 4),
    Field::narrow(sk_reuseport_md_field::BIND_INANY, 4),
    Field::exact(sk_reuseport_md_field::HASH, 4),
    Field::exact(sk_reuseport_md_field::SK, 8),
    Field::exact(sk_reuseport_md_field::MIGRATING_SK, 8),
];
pub static SK_REUSEPORT_MD_LAYOUT: EbpfStructDescriptor =
    struct_layout(SK_REUSEPORT_REGIONS, &SK_REUSEPORT_MD_FIELDS);

// struct bpf_cgroup_dev_ctx, cgroup_dev_is_valid_access(): read only. access_type is narrowed; major and minor
// are loaded whole.
const BPF_CGROUP_DEV_CTX_FIELDS: [Field; 3] =
    [Field::narrow(0, 4), Field::exact(4, 4), Field::exact(8, 4)];
pub static BPF_CGROUP_DEV_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(CGROUP_DEV_REGIONS, &BPF_CGROUP_DEV_CTX_FIELDS);

// lirc_mode2_is_valid_access(): the context is one sample, a u32, loaded whole.
const LIRC_MODE2_CTX_FIELDS: [Field; 1] = [Field::exact(0, 4)];
pub static LIRC_MODE2_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(LIRC_MODE2_REGIONS, &LIRC_MODE2_CTX_FIELDS);

// struct bpf_nf_ctx, nf_is_valid_access(): the pointers to the hook state and to the sk_buff, loaded whole.
const BPF_NF_CTX_FIELDS: [Field; 2] = [Field::exact(0, 8), Field::exact(8, 8)];
pub static BPF_NF_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(NETFILTER_REGIONS, &BPF_NF_CTX_FIELDS);

// The contexts below are memory: Linux runs an access to one as written. What their is_valid_access() adds to
// the bounds is the alignment of every access to its width, and for some the bytes that may be loaded.

// kprobe_prog_is_valid_access(): the context is the pt_regs of the probed code.
const PT_REGS_CTX_FIELDS: [Field; 1] = [Field::memory(0, KPROBE_REGIONS, 8)];
pub static PT_REGS_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(KPROBE_REGIONS, &PT_REGS_CTX_FIELDS);

// tp_prog_is_valid_access(): the record of a trace event. Its first word is a pointer that the kernel keeps
// there for itself, and that the program may not load.
const TRACEPOINT_CTX_FIELDS: [Field; 1] = [Field::memory(8, TRACEPOINT_REGIONS - 8, 8)];
pub static TRACEPOINT_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(TRACEPOINT_REGIONS, &TRACEPOINT_CTX_FIELDS);

// bpf_tracing_ctx_access(), for raw_tracepoint: the arguments of the tracepoint, an array of u64.
const RAW_TRACEPOINT_CTX_FIELDS: [Field; 1] = [Field::memory(0, TRACING_REGIONS, 8)];
pub static RAW_TRACEPOINT_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(TRACING_REGIONS, &RAW_TRACEPOINT_CTX_FIELDS);

// raw_tp_writable_prog_is_valid_access(): the same, but the first argument is the pointer to the buffer that
// the program may write, and a load at its start must be of all of it. Linux still admits narrow loads of its
// other seven bytes, which are bytes of that pointer; they are not admitted here.
const RAW_TRACEPOINT_WRITABLE_CTX_FIELDS: [Field; 2] =
    [Field::exact(0, 8), Field::memory(8, TRACING_REGIONS - 8, 8)];
pub static RAW_TRACEPOINT_WRITABLE_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(TRACING_REGIONS, &RAW_TRACEPOINT_WRITABLE_CTX_FIELDS);

// bpf_tracing_btf_ctx_access() and btf_ctx_access(), for the program types whose context is the arguments of
// a function with a BTF prototype (tracing, lsm, struct_ops): an array of u64, one argument to a word, and
// behind the arguments the result of the function where the program sees one. A load must be at the start of
// a word. It may be narrower than the word if the argument is a number and not a pointer. Which of the two an
// argument is, and how many arguments there are, is in the prototype, which is not known here: the narrow
// load is admitted for every word. It runs as written, and a pointer loads as a number whatever the width.
const BTF_ARGS_CTX_FIELDS: [Field; 1] = [Field::narrow_at_start(0, 8).array(TRACING_REGIONS / 8)];
pub static BTF_ARGS_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(TRACING_REGIONS, &BTF_ARGS_CTX_FIELDS);

// syscall_prog_is_valid_access(): a buffer of the caller's, which the program may also store to.
const SYSCALL_CTX_FIELDS: [Field; 1] = [Field::memory(0, SYSCALL_REGIONS, 8).writable()];
pub static SYSCALL_CTX_LAYOUT: EbpfStructDescriptor =
    struct_layout(SYSCALL_REGIONS, &SYSCALL_CTX_FIELDS);

// A program type whose context is not known (ext, which takes the place of a function of another program) or
// that has none: no access is admitted.
pub static NO_CTX_LAYOUT: EbpfStructDescriptor = struct_layout(0, &[]);

// struct bpf_sock_addr.
mod bpf_sock_addr_field {
    use super::{EbpfFieldRange, range, u32_at};
    pub const USER_FAMILY: i32 = 0;
    pub const USER_IP4: i32 = 4;
    pub const USER_IP6: i32 = 8; // [4]
    pub const USER_PORT: i32 = 24;
    pub const FAMILY: i32 = 28;
    pub const TYPE: i32 = 32;
    pub const PROTOCOL: i32 = 36;
    pub const MSG_SRC_IP4: i32 = 40;
    pub const MSG_SRC_IP6: i32 = 44; // [4]
    pub const SK: i32 = 64;
    pub const USER_IP4_RANGE: EbpfFieldRange = u32_at(USER_IP4);
    pub const USER_IP6_RANGE: EbpfFieldRange = range(USER_IP6, USER_PORT);
    pub const MSG_SRC_IP4_RANGE: EbpfFieldRange = u32_at(MSG_SRC_IP4);
    pub const MSG_SRC_IP6_RANGE: EbpfFieldRange = range(MSG_SRC_IP6, MSG_SRC_IP6 + 16);
}

// sock_addr_is_valid_access(), all of it but the choice of address fields by attach point. The addresses and
// the port may be rewritten. The two IPv6 addresses also admit 8-byte loads and stores where one is aligned
// (bpf_ctx_wide_access_ok()): both halves of user_ip6, the middle of msg_src_ip6.
const BPF_SOCK_ADDR_FIELDS: [Field; 12] = [
    Field::exact(bpf_sock_addr_field::USER_FAMILY, 4),
    Field::narrow(bpf_sock_addr_field::USER_IP4, 4).writable(),
    Field::narrow(bpf_sock_addr_field::USER_IP6, 4)
        .writable()
        .array(4),
    Field::exact(bpf_sock_addr_field::USER_IP6, 8)
        .writable()
        .array(2),
    Field::narrow(bpf_sock_addr_field::USER_PORT, 4).writable(),
    Field::exact(bpf_sock_addr_field::FAMILY, 4),
    Field::exact(bpf_sock_addr_field::TYPE, 4),
    Field::exact(bpf_sock_addr_field::PROTOCOL, 4),
    Field::narrow(bpf_sock_addr_field::MSG_SRC_IP4, 4).writable(),
    Field::narrow(bpf_sock_addr_field::MSG_SRC_IP6, 4)
        .writable()
        .array(4),
    Field::exact(bpf_sock_addr_field::MSG_SRC_IP6 + 4, 8).writable(),
    Field::exact(bpf_sock_addr_field::SK, 8),
];

// The address fields that sock_addr_is_valid_access() admits depend on the attach point: the user address of
// the hook's own family, and the source address of the message only where a message is being sent.
// An AF_UNIX hook, or one whose family the section name does not tell, sees none of them.
const BPF_SOCK_ADDR_INET4_FIELDS: [Field; BPF_SOCK_ADDR_FIELDS.len()] = select_fields(
    BPF_SOCK_ADDR_FIELDS,
    &[
        bpf_sock_addr_field::USER_IP6_RANGE,
        bpf_sock_addr_field::MSG_SRC_IP4_RANGE,
        bpf_sock_addr_field::MSG_SRC_IP6_RANGE,
    ],
    &[],
);
const BPF_SOCK_ADDR_INET6_FIELDS: [Field; BPF_SOCK_ADDR_FIELDS.len()] = select_fields(
    BPF_SOCK_ADDR_FIELDS,
    &[
        bpf_sock_addr_field::USER_IP4_RANGE,
        bpf_sock_addr_field::MSG_SRC_IP4_RANGE,
        bpf_sock_addr_field::MSG_SRC_IP6_RANGE,
    ],
    &[],
);
const BPF_SOCK_ADDR_SENDMSG4_FIELDS: [Field; BPF_SOCK_ADDR_FIELDS.len()] = select_fields(
    BPF_SOCK_ADDR_FIELDS,
    &[
        bpf_sock_addr_field::USER_IP6_RANGE,
        bpf_sock_addr_field::MSG_SRC_IP6_RANGE,
    ],
    &[],
);
const BPF_SOCK_ADDR_SENDMSG6_FIELDS: [Field; BPF_SOCK_ADDR_FIELDS.len()] = select_fields(
    BPF_SOCK_ADDR_FIELDS,
    &[
        bpf_sock_addr_field::USER_IP4_RANGE,
        bpf_sock_addr_field::MSG_SRC_IP4_RANGE,
    ],
    &[],
);
const BPF_SOCK_ADDR_OTHER_FIELDS: [Field; BPF_SOCK_ADDR_FIELDS.len()] = select_fields(
    BPF_SOCK_ADDR_FIELDS,
    &[
        bpf_sock_addr_field::USER_IP4_RANGE,
        bpf_sock_addr_field::USER_IP6_RANGE,
        bpf_sock_addr_field::MSG_SRC_IP4_RANGE,
        bpf_sock_addr_field::MSG_SRC_IP6_RANGE,
    ],
    &[],
);
pub static BPF_SOCK_ADDR_INET4_LAYOUT: EbpfStructDescriptor =
    struct_layout(SOCK_ADDR_REGIONS, &BPF_SOCK_ADDR_INET4_FIELDS);
pub static BPF_SOCK_ADDR_INET6_LAYOUT: EbpfStructDescriptor =
    struct_layout(SOCK_ADDR_REGIONS, &BPF_SOCK_ADDR_INET6_FIELDS);
pub static BPF_SOCK_ADDR_SENDMSG4_LAYOUT: EbpfStructDescriptor =
    struct_layout(SOCK_ADDR_REGIONS, &BPF_SOCK_ADDR_SENDMSG4_FIELDS);
pub static BPF_SOCK_ADDR_SENDMSG6_LAYOUT: EbpfStructDescriptor =
    struct_layout(SOCK_ADDR_REGIONS, &BPF_SOCK_ADDR_SENDMSG6_FIELDS);
pub static BPF_SOCK_ADDR_OTHER_LAYOUT: EbpfStructDescriptor =
    struct_layout(SOCK_ADDR_REGIONS, &BPF_SOCK_ADDR_OTHER_FIELDS);

// struct bpf_sock_ops, sock_ops_is_valid_access(): 42 words of which a program may store to reply and
// sk_txhash, then the byte counters, three pointers, and what describes the packet being handled. Only
// skb_tcp_flags admits a narrow load, at its start.
mod bpf_sock_ops_field {
    pub const OP: i32 = 0;
    pub const REPLY: i32 = 4; // the first word of the union with args[4] and replylong[4]
    pub const SK_TXHASH: i32 = 164;
    pub const BYTES_RECEIVED: i32 = 168;
    pub const BYTES_ACKED: i32 = 176;
    pub const SK: i32 = 184;
    pub const SKB_DATA: i32 = 192;
    pub const SKB_DATA_END: i32 = 200;
    pub const SKB_LEN: i32 = 208;
    pub const SKB_TCP_FLAGS: i32 = 212;
    pub const SKB_HWTSTAMP: i32 = 216;
}

const BPF_SOCK_OPS_FIELDS: [Field; 12] = [
    Field::exact(bpf_sock_ops_field::OP, 4),
    Field::exact(bpf_sock_ops_field::REPLY, 4).writable(),
    // The rest of the union, and family through sacked_out.
    Field::exact(bpf_sock_ops_field::REPLY + 4, 4)
        .array((bpf_sock_ops_field::SK_TXHASH - bpf_sock_ops_field::REPLY - 4) / 4),
    Field::exact(bpf_sock_ops_field::SK_TXHASH, 4).writable(),
    Field::exact(bpf_sock_ops_field::BYTES_RECEIVED, 8),
    Field::exact(bpf_sock_ops_field::BYTES_ACKED, 8),
    Field::exact(bpf_sock_ops_field::SK, 8),
    Field::exact(bpf_sock_ops_field::SKB_DATA, 8),
    Field::exact(bpf_sock_ops_field::SKB_DATA_END, 8),
    Field::exact(bpf_sock_ops_field::SKB_LEN, 4),
    Field::narrow_at_start(bpf_sock_ops_field::SKB_TCP_FLAGS, 4),
    Field::exact(bpf_sock_ops_field::SKB_HWTSTAMP, 8),
];
pub static BPF_SOCK_OPS_LAYOUT: EbpfStructDescriptor =
    struct_layout(SOCK_OPS_REGIONS, &BPF_SOCK_OPS_FIELDS);

// struct bpf_sockopt, cg_sockopt_is_valid_access().
mod bpf_sockopt_field {
    pub const SK: i32 = 0;
    pub const OPTVAL: i32 = 8;
    pub const OPTVAL_END: i32 = 16;
    pub const LEVEL: i32 = 24;
    pub const OPTNAME: i32 = 28;
    pub const OPTLEN: i32 = 32;
    pub const RETVAL: i32 = 36;
}

// What both attach points admit: every field is read whole, and optlen may be stored to.
const BPF_SOCKOPT_FIELDS: [Field; 7] = [
    Field::exact(bpf_sockopt_field::SK, 8),
    Field::exact(bpf_sockopt_field::OPTVAL, 8),
    Field::exact(bpf_sockopt_field::OPTVAL_END, 8),
    Field::exact(bpf_sockopt_field::LEVEL, 4),
    Field::exact(bpf_sockopt_field::OPTNAME, 4),
    Field::exact(bpf_sockopt_field::OPTLEN, 4).writable(),
    Field::exact(bpf_sockopt_field::RETVAL, 4),
];
// A getsockopt hook may also replace the result of the call.
const BPF_GETSOCKOPT_FIELDS: [Field; BPF_SOCKOPT_FIELDS.len()] =
    select_fields(BPF_SOCKOPT_FIELDS, &[], &[bpf_sockopt_field::RETVAL]);
// A setsockopt hook has no result to see, and may redirect the call to another option.
const BPF_SETSOCKOPT_FIELDS: [Field; BPF_SOCKOPT_FIELDS.len()] = select_fields(
    BPF_SOCKOPT_FIELDS,
    &[u32_at(bpf_sockopt_field::RETVAL)],
    &[bpf_sockopt_field::LEVEL, bpf_sockopt_field::OPTNAME],
);
pub static BPF_GETSOCKOPT_LAYOUT: EbpfStructDescriptor =
    struct_layout(SOCKOPT_REGIONS, &BPF_GETSOCKOPT_FIELDS);
pub static BPF_SETSOCKOPT_LAYOUT: EbpfStructDescriptor =
    struct_layout(SOCKOPT_REGIONS, &BPF_SETSOCKOPT_FIELDS);

// struct bpf_sysctl, sysctl_is_valid_access(): write is read only, file_pos may be set.
const BPF_SYSCTL_FIELDS: [Field; 2] = [Field::narrow(0, 4), Field::narrow(4, 4).writable()];
pub static BPF_SYSCTL_LAYOUT: EbpfStructDescriptor =
    struct_layout(CGROUP_SYSCTL_REGIONS, &BPF_SYSCTL_FIELDS);

const fn descriptor(size: i32, data: i32, end: i32, meta: i32) -> EbpfCtxDescriptor {
    EbpfCtxDescriptor {
        size,
        data,
        end,
        meta,
    }
}

/// A context that holds no packet pointers.
const fn plain_descriptor(size: i32) -> EbpfCtxDescriptor {
    descriptor(size, -1, -1, -1)
}

pub static SK_BUFF: EbpfCtxDescriptor = descriptor(SK_SKB_REGIONS, 76, 80, 140); // data/data_end/data_meta

/// `__sk_buff` outside tc: Linux rejects data_meta for these program types, and the
/// cgroup_skb, sk_skb and socket_filter entry points never compute the pointer
/// behind it (the slot holds unrelated skb->cb bytes), so it must not be typed
/// as a packet pointer.
pub static SK_BUFF_NO_META: EbpfCtxDescriptor = descriptor(SK_SKB_REGIONS, 76, 80, -1);

pub static XDP_MD: EbpfCtxDescriptor = descriptor(XDP_REGIONS, 0, 4, 8); // data/data_end/data_meta
pub static SK_MSG_MD: EbpfCtxDescriptor = descriptor(SK_MSG_REGIONS, 0, 8, -1); // data/data_end
pub static UNSPEC_DESCR: EbpfCtxDescriptor = plain_descriptor(0);

// Four kinds of context are arrays of u64 of this one size. They differ in what lies around the
// array, and so in the helpers that may be handed the context. A helper names the context it works
// on by the address of the descriptor (`is_helper_usable`), so each kind has a descriptor object of
// its own.

/// The arguments of a traced function or of an LSM hook, saved by a BPF trampoline (fentry, fexit,
/// fmod_ret, lsm). The trampoline stores the number of arguments in the word in front of the array
/// and, where the program runs after the function, the function's result in the word behind it.
/// bpf_get_func_arg(), bpf_get_func_arg_cnt() and bpf_get_func_ret() read those words.
pub static TRACING_DESCR: EbpfCtxDescriptor = plain_descriptor(TRACING_REGIONS);

/// The arguments of a tracepoint, which bpf_trace_run\<N\>() collects in a local array of its own for
/// a raw_tracepoint, raw_tracepoint_writable or tp_btf program. No count precedes that array and no
/// result follows it: the words around it are whatever else the frame holds.
pub static RAW_TRACEPOINT_DESCR: EbpfCtxDescriptor = plain_descriptor(TRACING_REGIONS);

/// `struct bpf_iter__<target>`: a pointer to the metadata of the iteration, then pointers to the
/// object visited.
pub static ITER_DESCR: EbpfCtxDescriptor = plain_descriptor(TRACING_REGIONS);

/// The arguments of the kernel callback that a struct_ops program implements. The program is the
/// callback: no function is traced, and no result of one lies behind the array.
pub static STRUCT_OPS_DESCR: EbpfCtxDescriptor = plain_descriptor(TRACING_REGIONS);

pub static LIRC_MODE2_DESCR: EbpfCtxDescriptor = plain_descriptor(LIRC_MODE2_REGIONS);
pub static NETFILTER_DESCR: EbpfCtxDescriptor = plain_descriptor(NETFILTER_REGIONS);
pub static SYSCALL_DESCR: EbpfCtxDescriptor = plain_descriptor(SYSCALL_REGIONS);
pub static CGROUP_DEV_DESCR: EbpfCtxDescriptor = plain_descriptor(CGROUP_DEV_REGIONS);
pub static KPROBE_DESCR: EbpfCtxDescriptor = plain_descriptor(KPROBE_REGIONS);
pub static TRACEPOINT_DESCR: EbpfCtxDescriptor = plain_descriptor(TRACEPOINT_REGIONS);
pub static PERF_EVENT_DESCR: EbpfCtxDescriptor = plain_descriptor(PERF_EVENT_REGIONS);
pub static CGROUP_SOCK_DESCR: EbpfCtxDescriptor = plain_descriptor(CGROUP_SOCK_REGIONS);
pub static SOCK_OPS_DESCR: EbpfCtxDescriptor = plain_descriptor(SOCK_OPS_REGIONS);
pub static SOCK_ADDR_DESCR: EbpfCtxDescriptor = plain_descriptor(SOCK_ADDR_REGIONS);
pub static SOCKOPT_DESCR: EbpfCtxDescriptor = plain_descriptor(SOCKOPT_REGIONS);
pub static SK_LOOKUP_DESCR: EbpfCtxDescriptor = plain_descriptor(SK_LOOKUP_REGIONS);
pub static SK_REUSEPORT_DESCR: EbpfCtxDescriptor = descriptor(SK_REUSEPORT_REGIONS, 0, 8, -1);
pub static CGROUP_SYSCTL_DESCR: EbpfCtxDescriptor = plain_descriptor(CGROUP_SYSCTL_REGIONS);

/// flow_dissector uses the `__sk_buff` layout but without data_meta.
pub static FLOW_DISSECTOR_DESCR: EbpfCtxDescriptor = descriptor(SK_SKB_REGIONS, 76, 80, -1);

// The following all use the __sk_buff context struct; only tc programs get data_meta.
// In C++ these are #define aliases; in Rust, we just re-export references.
pub static SCHED_DESCR: &EbpfCtxDescriptor = &SK_BUFF;
pub static SOCKET_FILTER_DESCR: &EbpfCtxDescriptor = &SK_BUFF_NO_META;
pub static LWT_XMIT_DESCR: &EbpfCtxDescriptor = &SK_BUFF_NO_META;
pub static LWT_INOUT_DESCR: &EbpfCtxDescriptor = &SK_BUFF_NO_META;
pub static SK_SKB_DESCR: &EbpfCtxDescriptor = &SK_BUFF_NO_META;

pub static XDP_DESCR: &EbpfCtxDescriptor = &XDP_MD;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_linux_ctx_descriptor_layouts() {
        assert_eq!(SOCK_ADDR_DESCR.size, 72);
        assert_eq!(SOCK_ADDR_DESCR.data, -1);
        assert_eq!(SOCK_ADDR_DESCR.end, -1);
        assert_eq!(SOCK_ADDR_DESCR.meta, -1);

        assert_eq!(SOCKOPT_DESCR.size, 40);
        assert_eq!(SOCKOPT_DESCR.data, -1);
        assert_eq!(SOCKOPT_DESCR.end, -1);
        assert_eq!(SOCKOPT_DESCR.meta, -1);

        assert_eq!(SK_LOOKUP_DESCR.size, 72);
        assert_eq!(SK_LOOKUP_DESCR.data, -1);
        assert_eq!(SK_LOOKUP_DESCR.end, -1);
        assert_eq!(SK_LOOKUP_DESCR.meta, -1);

        assert_eq!(SK_REUSEPORT_DESCR.size, 56);
        assert_eq!(SK_REUSEPORT_DESCR.data, 0);
        assert_eq!(SK_REUSEPORT_DESCR.end, 8);
        assert_eq!(SK_REUSEPORT_DESCR.meta, -1);

        assert_eq!(FLOW_DISSECTOR_DESCR.size, SK_SKB_REGIONS);
        assert_eq!(FLOW_DISSECTOR_DESCR.data, 76);
        assert_eq!(FLOW_DISSECTOR_DESCR.end, 80);
        assert_eq!(FLOW_DISSECTOR_DESCR.meta, -1);

        assert_eq!(CGROUP_SYSCTL_DESCR.size, 8);
        assert_eq!(CGROUP_SYSCTL_DESCR.data, -1);
        assert_eq!(CGROUP_SYSCTL_DESCR.end, -1);
        assert_eq!(CGROUP_SYSCTL_DESCR.meta, -1);
    }
}
