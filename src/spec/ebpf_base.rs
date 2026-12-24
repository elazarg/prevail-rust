// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! eBPF base types shared between verifier and runtime.
//! Mirrors `src/spec/ebpf_base.h`.

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EbpfReturnType {
    Integer = 0,
    PtrToMapValueOrNull = 1,
    IntegerOrNoReturnIfSucceed = 2,
    Unsupported = 3,
    PtrToSockCommonOrNull = 4,
    PtrToSocketOrNull = 5,
    PtrToTcpSocketOrNull = 6,
    PtrToAllocMemOrNull = 7,
    PtrToBtfIdOrNull = 8,
    PtrToMemOrBtfIdOrNull = 9,
    PtrToBtfId = 10,
    PtrToMemOrBtfId = 11,
    /// Like [`Self::IntegerOrNoReturnIfSucceed`], except that a failed call falls
    /// through without writing r0.
    VoidOrNoReturnIfSucceed = 12,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EbpfArgumentType {
    DontCare = 0,
    Anything = 1,
    ConstSize = 2,
    ConstSizeOrZero = 3,
    PtrToCtx = 4,
    PtrToMap = 5,
    PtrToMapOfPrograms = 6,
    PtrToMapKey = 7,
    PtrToMapValue = 8,
    /// Memory must have been initialized.
    PtrToReadableMem = 9,
    PtrToReadableMemOrNull = 10,
    /// The helper must initialize the full writable region described by the
    /// paired size argument on every return path, including failure returns.
    /// The verifier treats the whole region as initialized after the call, so a
    /// helper that only conditionally writes it needs a different contract.
    PtrToWritableMem = 11,
    PtrToStack = 12,
    PtrToStackOrNull = 13,
    PtrToCtxOrNull = 14,
    /// Same as [`Self::PtrToWritableMem`], except the pointer may be null when the
    /// paired size argument is zero.
    PtrToWritableMemOrNull = 15,
    PtrToBtfIdSockCommon = 17,
    PtrToSpinLock = 18,
    PtrToSockCommon = 19,
    PtrToBtfId = 20,
    PtrToLong = 21,
    PtrToInt = 22,
    PtrToConstStr = 23,
    PtrToFunc = 24,
    ConstAllocSizeOrZero = 25,
    PtrToAllocMem = 26,
    PtrToTimer = 27,
    PtrToPercpuBtfId = 28,
    PtrToReadonlyMem = 29,
    PtrToReadonlyMemOrNull = 30,
    PtrToUninitMapValue = 31,
    ConstPtrToMap = 32,
    Unsupported = 33,
    /// In/out memory: must have been initialized, and the helper may overwrite any
    /// part of it.
    PtrToReadWriteMem = 34,
    /// Same as [`Self::PtrToReadWriteMem`], except the pointer may be null when the
    /// paired size is zero.
    PtrToReadWriteMemOrNull = 35,
}

/// Describes how to access the layout in memory of the data (e.g. actual packet).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EbpfCtxDescriptor {
    pub size: i32,
    pub data: i32,
    pub end: i32,
    pub meta: i32,
}
