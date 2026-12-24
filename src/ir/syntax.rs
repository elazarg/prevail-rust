// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! IR syntax types, mirroring `src/ir/syntax.hpp`.
//! These are Rust-native enums with discriminant values matching the C++ enum class order.

/// Binary ALU operations.
/// Discriminant values match C++ `Bin::Op` enum class order.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    MOV = 0,
    ADD = 1,
    SUB = 2,
    MUL = 3,
    UDIV = 4,
    UMOD = 5,
    OR = 6,
    AND = 7,
    LSH = 8,
    RSH = 9,
    ARSH = 10,
    XOR = 11,
    SDIV = 12,
    SMOD = 13,
    MOVSX8 = 14,
    MOVSX16 = 15,
    MOVSX32 = 16,
}

/// Unary operations.
/// Discriminant values match C++ `Un::Op` enum class order.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnOp {
    BE16 = 0,
    BE32 = 1,
    BE64 = 2,
    LE16 = 3,
    LE32 = 4,
    LE64 = 5,
    SWAP16 = 6,
    SWAP32 = 7,
    SWAP64 = 8,
    NEG = 9,
}

/// Comparison condition operators.
/// Discriminant values match C++ `Condition::Op` enum class order.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionOp {
    EQ = 0,
    NE = 1,
    SET = 2,
    NSET = 3, // Does not exist in eBPF
    LT = 4,
    LE = 5,
    GT = 6,
    GE = 7,
    SLT = 8,
    SLE = 9,
    SGT = 10,
    SGE = 11,
}

/// Atomic memory operations.
/// Values match C++ `Atomic::Op` enum.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicOp {
    ADD = 0x00,
    OR = 0x40,
    AND = 0x50,
    XOR = 0xa0,
    XCHG = 0xe0,    // Only valid with fetch=true.
    CMPXCHG = 0xf0, // Only valid with fetch=true.
}

// ============================================================================
// Full instruction types (ported from ir/syntax.hpp)
// ============================================================================

use std::rc::Rc;

use crate::cfg::label::Label;
pub use crate::crab::type_encoding::{TypeEncoding, TypeGroup};
use crate::spec::vm_isa::AccessSize;

/// Immediate argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Imm {
    pub v: u64,
}

/// Register argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Reg {
    pub v: u8,
}

/// Either an immediate or a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    Imm(Imm),
    Reg(Reg),
}

/// Binary operation instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bin {
    pub op: BinOp,
    pub dst: Reg,
    pub v: Value,
    pub is64: bool,
    pub lddw: bool,
}

/// Unary operation instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Un {
    pub op: UnOp,
    pub dst: Reg,
    pub is64: bool,
}

/// Load a map file descriptor into a register (encoded like LDDW).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadMapFd {
    pub dst: Reg,
    pub mapfd: i32,
}

/// Load the address of a map value into a register.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadMapAddress {
    pub dst: Reg,
    pub mapfd: i32,
    pub offset: i32,
}

/// Addressing payload for LDDW pseudo forms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PseudoAddress {
    pub kind: PseudoAddressKind,
    pub imm: i32,
    pub next_imm: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PseudoAddressKind {
    VariableAddr, // src=3
    /// src=4; `imm` holds the label of the target, not the encoded relative offset.
    CodeAddr,
    MapByIdx,      // src=5
    MapValueByIdx, // src=6
    /// src=0 at an index in `ProgramInfo::extern_address_offsets`: an unknown number.
    ExternAddr,
    /// src=0 at an index in `ProgramInfo::func_address_offsets`: some function's address.
    FuncAddr,
}

/// Load one of the LDDW pseudo forms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadPseudo {
    pub dst: Reg,
    pub addr: PseudoAddress,
}

/// A condition comparing a register with a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    pub op: ConditionOp,
    pub left: Reg,
    pub right: Value,
    pub is64: bool,
}

/// Whether a comparison may take a pointer operand. Only a 64-bit unsigned or equality comparison
/// has an outcome determined by pointer offsets within one region, or by a pointer being null:
/// a signed or 32-bit view of an address depends on where the region lies, which is unknown.
pub fn admits_pointer_operands(cond: &Condition) -> bool {
    match cond.op {
        ConditionOp::SLT | ConditionOp::SLE | ConditionOp::SGT | ConditionOp::SGE => false,
        _ => cond.is64,
    }
}

/// Conditional or unconditional jump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Jmp {
    pub cond: Option<Condition>,
    pub target: Label,
}

/// Single argument to a helper call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgSingle {
    pub kind: ArgSingleKind,
    pub or_null: bool,
    pub reg: Reg,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgSingleKind {
    MapFd,
    MapFdPrograms,
    PtrToMapKey,
    PtrToMapValue,
    PtrToWritableMapValue,
    PtrToCtx,
    PtrToStack,
    PtrToFunc,
    Anything,
    PtrToSocket,
    PtrToBtfId,
    PtrToAllocMem,
    PtrToSpinLock,
    PtrToTimer,
    ConstSizeOrZero,
    PtrToWritableLong,
    PtrToWritableInt,
}

/// Pair of arguments (pointer + size) to a helper call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgPair {
    pub kind: ArgPairKind,
    pub or_null: bool,
    pub mem: Reg,
    pub size: Reg,
    pub can_be_zero: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgPairKind {
    /// Read by the callee; contents are preserved.
    PtrToReadableMem,
    /// Fully initialized by the callee; may be uninitialized before the call.
    PtrToWritableMem,
    /// Read and possibly overwritten by the callee; must be initialized before the call.
    PtrToReadWriteMem,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallKind {
    /// Resolved via platform.get_helper_prototype.
    Helper,
    /// Resolved via platform.resolve_kfunc_call (CALL src=2).
    Kfunc,
    /// Compiler intrinsic (memset/memcpy/...) emitted as a relocation target
    /// by the ELF loader; resolved via platform.get_builtin_call.
    Builtin,
}

/// What a helper / kfunc requires of its arguments and how it shapes its
/// return. Consumed by assertion extraction and the abstract transformer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallContract {
    pub singles: Vec<ArgSingle>,
    pub pairs: Vec<ArgPair>,
    /// Non-integer return pointer type, if any.
    pub return_ptr_type: Option<TypeEncoding>,
    /// Whether the return pointer may be null.
    pub return_nullable: bool,
    /// Whether the call may leave r0 unwritten (failed tail call).
    pub return_void: bool,
    /// Argument register the call returns unchanged, if any.
    pub return_arg: Option<Reg>,
    pub is_map_lookup: bool,
    pub reallocate_packet: bool,
    /// Whether the call, if it succeeds, replaces the calling function by another program.
    pub is_tail_call: bool,
    /// Register holding allocation size (for T_ALLOC_MEM returns).
    pub alloc_size_reg: Option<Reg>,
    /// Bitmask of argument positions (bit i covers R(i+1), for i in 0..=4) that must be provably zero.
    pub zero_args_mask: u8,
    /// Bitmask of platform-specific map types accepted by this helper (bit N set ⇒ map type N allowed).
    /// Zero means "any map type is accepted" — used for backwards compatibility with helpers that don't restrict.
    pub allowed_map_types: u64,
    /// Whether the helper adds, replaces or removes elements of that map.
    pub modifies_map: bool,
}

/// Static call to a helper / kfunc. The triple `(func, kind, module)` is the
/// call's identity (used for `PartialEq`); `name` and support flags are
/// resolved metadata; `contract` collects the argument requirements, return
/// contract, and side-effects consumed by the verifier. Mirrors upstream
/// `Call`/`ResolvedCall` (we keep one shape because the Rust port resolves
/// at IR-build time and stores the resolved form).
///
/// `module` is only meaningful when `kind == CallKind::Kfunc`: it carries the
/// `CallBtf::module` from which this call was lowered so that two kfuncs
/// sharing the same BTF id across distinct kernel modules remain
/// distinguishable. For helper and builtin calls the field is unused (0).
#[derive(Clone, Debug)]
pub struct Call {
    pub func: i32,
    pub kind: CallKind,
    pub module: i16,
    pub name: Rc<str>,
    pub is_supported: bool,
    pub unsupported_reason: Rc<str>,
    pub contract: CallContract,
    /// Variable prefix at point of call.
    pub stack_frame_prefix: Rc<str>,
}

impl PartialEq for Call {
    // Equality intentionally matches only functional identity (func, kind, module);
    // metadata like is_supported/unsupported_reason and the contract are
    // diagnostic / derivable.
    fn eq(&self, other: &Self) -> bool {
        self.func == other.func && self.kind == other.kind && self.module == other.module
    }
}

impl Eq for Call {}

/// Call a local function (macro) within the same program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallLocal {
    pub target: Label,
    pub stack_frame_prefix: Rc<str>,
}

/// Exit from a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exit {
    pub stack_frame_prefix: Rc<str>,
    /// Control returns here from a program reached by a tail call, not from this frame's own
    /// code, so r0 holds that program's return value: some number.
    pub after_tail_call: bool,
}

/// Experimental callx instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Callx {
    pub func: Reg,
}

/// Call helper by BTF id (CALL src=2).
/// The module field (i16, matching BPF instruction offset width) identifies
/// which kernel module provides the kfunc; 0 means vmlinux (the default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallBtf {
    pub btf_id: i32,
    pub module: i16,
}

/// Memory dereference descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deref {
    pub width: AccessSize,
    pub basereg: Reg,
    pub offset: i32,
}

/// Load/store instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mem {
    pub access: Deref,
    pub value: Value,
    pub is_load: bool,
    pub is_signed: bool,
}

/// Deprecated checked packet access instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub width: AccessSize,
    pub offset: i32,
    pub regoffset: Option<Reg>,
}

/// Atomic memory operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Atomic {
    pub op: AtomicOp,
    pub fetch: bool,
    pub access: Deref,
    pub valreg: Reg,
}

/// Placeholder for undefined/invalid instructions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Undefined {
    pub opcode: i32,
}

/// Assumption instruction (replaces conditional jumps in nondeterministic CFG form).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assume {
    pub cond: Condition,
    pub is_implicit: bool,
}

/// Increment loop counter for bounded loop verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncrementLoopCounter {
    pub name: Label,
}

/// Sum type of all eBPF instructions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Instruction {
    Undefined(Undefined),
    Bin(Bin),
    Un(Un),
    LoadMapFd(LoadMapFd),
    LoadMapAddress(LoadMapAddress),
    LoadPseudo(LoadPseudo),
    Call(Call),
    CallLocal(CallLocal),
    Callx(Callx),
    CallBtf(CallBtf),
    Exit(Exit),
    Jmp(Jmp),
    Mem(Mem),
    Packet(Packet),
    Atomic(Atomic),
    Assume(Assume),
    IncrementLoopCounter(IncrementLoopCounter),
}

/// A labeled instruction with optional BTF line info.
pub type LabeledInstruction = (Label, Instruction, Option<BtfLineInfo>);

/// Sequence of labeled instructions.
pub type InstructionSeq = Vec<LabeledInstruction>;

pub use crate::spec::type_descriptors::BtfLineInfo;

// ============================================================================
// Assertion types (safety checks emitted by the verifier)
// ============================================================================

/// Check that something is a valid size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidSize {
    pub reg: Reg,
    pub can_be_zero: bool,
}

/// Check that two registers can be compared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comparable {
    pub r1: Reg,
    pub r2: Reg,
    pub or_r2_is_number: bool,
}

/// Check that a pointer and number can be added.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Addable {
    pub ptr: Reg,
    pub num: Reg,
}

/// Check that a pointer operand of arithmetic has been null-checked. A nullable
/// pointer (map value, socket, allocated memory) records "may be null" only as 0 being a
/// possible value; moving it would move that value along with the offset, after which
/// neither a dereference nor a comparison with 0 can tell the null case apart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonNull {
    pub reg: Reg,
}

/// Check that a divisor -- a register or an immediate -- is a non-zero number.
///
/// `is64` is the width of the division that consumes it: a 32-bit division
/// divides by the divisor's low half, so only those bytes have to be non-zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidDivisor {
    pub divisor: Value,
    pub is_signed: bool,
    pub is64: bool,
}

/// How memory is being accessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessType {
    Compare,
    Read,
    Write,
}

/// Check that a memory access is valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidAccess {
    pub call_stack_depth: i32,
    pub reg: Reg,
    pub offset: i32,
    pub width: Value,
    pub or_null: bool,
    pub access_type: AccessType,
    /// The access is a load that sign-extends what it reads. That is as valid as the plain load
    /// wherever the load runs as written. Where the runtime rewrites the load (a field of the
    /// context), the field decides.
    pub sign_extending: bool,
}

/// Check that a map key/value is valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidMapKeyValue {
    pub access_reg: Reg,
    pub map_fd_reg: Reg,
    pub key: bool,
    /// `Write` when the helper stores a map value there, `Read` otherwise.
    pub access_type: AccessType,
}

/// Check that a store to memory is valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidStore {
    pub mem: Reg,
    pub val: Reg,
}

/// Check that a register has a specific type group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeConstraint {
    pub reg: Reg,
    pub types: TypeGroup,
}

/// Check that a callback target register holds a valid top-level code label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidCallbackTarget {
    pub reg: Reg,
}

/// Check that a register holds a function pointer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuncConstraint {
    pub reg: Reg,
    /// Of the function making the call (1 for the entry function).
    pub call_stack_depth: i32,
}

/// Check that context offset is zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZeroCtxOffset {
    pub reg: Reg,
    pub or_null: bool,
}

/// Check that a loop counter is within bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundedLoopCount {
    pub name: Label,
    /// The most iterations the loop may make (`EbpfRuntimeConfig::max_loop_iterations`): checked
    /// on arrival at the head against the count of earlier arrivals. A loop whose counter cannot
    /// be proved to stay at or below it might not terminate, and is rejected.
    pub limit: i32,
}

/// Check that a register value is provably zero (used to enforce kernel-required
/// "flags must be 0" arguments on helpers such as `bpf_get_local_storage`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidArgZero {
    pub reg: Reg,
}

/// Check that a pointer argument is provably non-null. Helper results such as a ringbuf
/// record, a looked-up socket or an inner map are modeled as possibly null until the
/// program tests them; a helper whose prototype requires the pointer must not get that case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidArgNonNull {
    pub reg: Reg,
}

/// Check that the map type backing a MAP_FD argument is in the helper's allowed set, and that the
/// program may modify the map if the helper does.
/// Encodes the function→map direction of the kernel's `check_map_func_compatibility`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidMapType {
    pub map_fd_reg: Reg,
    pub allowed_map_types: u64,
    pub helper_name: Rc<str>,
    pub modifies_map: bool,
}

/// Check that the value returned by the program is provably one its program type may return.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidReturnValue {
    pub min: i32,
    pub max: i32,
}

/// Sum type of all assertion checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Assertion {
    Comparable(Comparable),
    Addable(Addable),
    NonNull(NonNull),
    ValidDivisor(ValidDivisor),
    ValidAccess(ValidAccess),
    ValidStore(ValidStore),
    ValidSize(ValidSize),
    ValidMapKeyValue(ValidMapKeyValue),
    ValidCallbackTarget(ValidCallbackTarget),
    TypeConstraint(TypeConstraint),
    FuncConstraint(FuncConstraint),
    ZeroCtxOffset(ZeroCtxOffset),
    BoundedLoopCount(BoundedLoopCount),
    ValidArgZero(ValidArgZero),
    ValidArgNonNull(ValidArgNonNull),
    ValidMapType(ValidMapType),
    ValidReturnValue(ValidReturnValue),
}
