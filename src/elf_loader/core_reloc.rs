// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! CO-RE relocations, which `.BTF.ext` lists apart from the relocation sections of the ELF object.
//!
//! Ports `src/io/elf_core_reloc.cpp`.

use std::collections::BTreeMap;

use super::elf_file::Elf;
use super::elf_reader::{LDDW_CONTINUATION_OPCODE, bytes_to_instructions};
use super::{UnmarshalError, narrow};
use crate::btf::type_data::BtfTypeData;
use crate::btf::{
    BTF_HEADER_MAGIC, BTF_HEADER_VERSION, BtfExtInfoSec, BtfHeader, BtfKind, BtfStructMember,
};
use crate::spec::type_descriptors::RawProgram;
use crate::spec::vm_isa::{
    EbpfInst, INST_CLS_ALU, INST_CLS_ALU64, INST_CLS_LD, INST_CLS_LDX, INST_CLS_MASK, INST_CLS_ST,
    INST_CLS_STX, INST_MODE_ATOMIC, INST_MODE_MASK, INST_MODE_MEM, INST_MODE_MEMSX,
    INST_OP_LDDW_IMM, INST_SRC_REG,
};

/// CO-RE relocation kinds (from linux/bpf.h).
mod core_relo_kind {
    pub const FIELD_BYTE_OFFSET: u32 = 0;
    pub const FIELD_BYTE_SIZE: u32 = 1;
    pub const FIELD_EXISTS: u32 = 2;
    pub const FIELD_SIGNED: u32 = 3;
    pub const FIELD_LSHIFT_U64: u32 = 4;
    pub const FIELD_RSHIFT_U64: u32 = 5;
    pub const TYPE_ID_LOCAL: u32 = 6;
    pub const TYPE_ID_TARGET: u32 = 7;
    pub const TYPE_EXISTS: u32 = 8;
    pub const TYPE_SIZE: u32 = 9;
    pub const ENUMVAL_EXISTS: u32 = 10;
    pub const ENUMVAL_VALUE: u32 = 11;
    pub const TYPE_MATCHES: u32 = 12;
}

/// Byte offset of `core_relo_off` in the full `.BTF.ext` header.
const BTF_EXT_CORE_RELO_OFF_OFFSET: usize = 24;
/// Byte offset of `core_relo_len` in the full `.BTF.ext` header.
const BTF_EXT_CORE_RELO_LEN_OFFSET: usize = 28;

/// The fields every `.BTF.ext` header starts with, whatever its `hdr_len`.
#[repr(C)]
#[derive(Clone, Copy, zerocopy::FromBytes)]
struct BtfExtPreamble {
    magic: u16,
    version: u8,
    flags: u8,
    hdr_len: u32,
    func_info: [u32; 2],
    line_info: [u32; 2],
}

/// One record of the `.BTF.ext` core_relo subsection (`struct bpf_core_relo`).
#[repr(C)]
#[derive(Clone, Copy, zerocopy::FromBytes)]
struct BpfCoreRelo {
    insn_off: u32,
    type_id: u32,
    access_str_off: u32,
    kind: u32,
}

/// Read a `T` at byte `offset` of `data`.
fn read_at<T: zerocopy::FromBytes>(
    data: &[u8],
    offset: usize,
    what: &str,
) -> Result<T, UnmarshalError> {
    data.get(offset..)
        .and_then(|rest| T::read_from_prefix(rest).ok())
        .map(|(value, _)| value)
        .ok_or_else(|| UnmarshalError(format!("{what} out of bounds")))
}

/// `start + length`, provided it neither overflows nor passes `limit`.
fn checked_end(
    start: usize,
    length: usize,
    limit: usize,
    what: &str,
) -> Result<usize, UnmarshalError> {
    start
        .checked_add(length)
        .filter(|&end| end <= limit)
        .ok_or_else(|| UnmarshalError(format!("{what} out of bounds")))
}

fn btf_string_table(btf: &[u8]) -> Result<&[u8], UnmarshalError> {
    let header: BtfHeader = read_at(btf, 0, "BTF header")?;
    if header.magic != BTF_HEADER_MAGIC || header.version != BTF_HEADER_VERSION {
        return Err(UnmarshalError("Invalid .BTF header".into()));
    }
    let hdr_len = header.hdr_len as usize;
    if hdr_len < size_of::<BtfHeader>() || hdr_len > btf.len() {
        return Err(UnmarshalError("Invalid .BTF header length".into()));
    }
    let what = "BTF string table";
    let start = checked_end(hdr_len, header.str_off as usize, btf.len(), what)?;
    let end = checked_end(start, header.str_len as usize, btf.len(), what)?;
    Ok(&btf[start..end])
}

fn btf_string_at<'a>(
    strings: &'a [u8],
    offset: u32,
    what: &str,
) -> Result<&'a str, UnmarshalError> {
    let tail = strings
        .get(offset as usize..)
        .filter(|tail| !tail.is_empty())
        .ok_or_else(|| UnmarshalError(format!("Invalid BTF string offset for {what}")))?;
    let length = tail
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(|| UnmarshalError(format!("Unterminated BTF string for {what}")))?;
    std::str::from_utf8(&tail[..length])
        .map_err(|e| UnmarshalError(format!("Non-UTF8 BTF string for {what}: {e}")))
}

/// Unwrap typedef/const/volatile/restrict/type_tag to reach the underlying type.
fn strip_type_modifiers(btf_data: &BtfTypeData, mut type_id: u32) -> Result<u32, UnmarshalError> {
    for _ in 0..255 {
        match btf_data.get_kind(type_id)?.modifier_target(true) {
            Some(inner) => type_id = inner,
            None => return Ok(type_id),
        }
    }
    Err(UnmarshalError(
        "CO-RE type resolution exceeded depth limit (possible corrupt BTF)".into(),
    ))
}

/// Parse a CO-RE access string (e.g., "0:1:2") into a vector of indices.
fn parse_core_access_string(s: &str) -> Result<Vec<u32>, UnmarshalError> {
    s.split(':')
        .filter(|item| !item.is_empty())
        .map(|item| {
            item.parse()
                .map_err(|_| UnmarshalError(format!("Invalid CO-RE access string: {s}")))
        })
        .collect()
}

// ── CO-RE field resolution ──────────────────────────────────────────

/// Where a struct or union member lies, decoded from the offset field of its btf_member.
struct MemberLocation {
    bit_offset: u32,
    bitfield_size: u32,
}

/// With kind_flag clear, the offset field of a btf_member is the member's bit offset, all 32 bits of it.
/// With kind_flag set, it packs the bitfield size into its top 8 bits and the bit offset into its low 24.
fn decode_btf_member_offset(offset_field: u32, kind_flag: bool) -> MemberLocation {
    if kind_flag {
        MemberLocation {
            bit_offset: offset_field & 0x00ff_ffff,
            bitfield_size: offset_field >> 24,
        }
    } else {
        MemberLocation {
            bit_offset: offset_field,
            bitfield_size: 0,
        }
    }
}

/// Result of resolving a CO-RE field access path.
struct CoreField {
    type_id: u32,
    offset_bits: u64,
    /// The declared width of the field when the access ends at a bitfield member of a struct or union
    /// whose BTF kind_flag is set, and 0 otherwise.
    bitfield_size: u32,
}

/// Walk a CO-RE access string to resolve a field within a BTF type.
fn resolve_core_field(
    btf_data: &BtfTypeData,
    type_id: u32,
    access_string: &str,
) -> Result<CoreField, UnmarshalError> {
    let error =
        |why: String| UnmarshalError(format!("CO-RE: {why} for access path {access_string}"));
    let indices = parse_core_access_string(access_string)?;
    let mut result = CoreField {
        type_id: strip_type_modifiers(btf_data, type_id)?,
        offset_bits: 0,
        bitfield_size: 0,
    };

    // The first accessor is not a member index: it indexes the root type as an array element (ptr[N],
    // contributing N * sizeof(root) bytes), and Clang emits 0 unless the source indexes the pointer.
    // Member and array indices start with the second accessor.
    let Some((&root_index, indices)) = indices.split_first() else {
        return Ok(result);
    };
    if root_index != 0 {
        let root_size = u64::from(btf_data.get_size(result.type_id)?);
        let root_offset_bytes = u64::from(root_index) * root_size;
        if root_size == 0 || root_offset_bytes > i32::MAX as u64 {
            return Err(error(format!("root index {root_index} out of range")));
        }
        result.offset_bits = root_offset_bytes * 8;
    }
    // Like libbpf's is_flex_arr, only a zero-length array reached through a named final struct/union
    // member is flexible. This is a property of this access step, not of the array type: array elements
    // must not inherit it.
    let mut final_member = false;

    // Steps into member `index` of the struct or union `result.type_id`, whose members are `members`.
    let enter_member = |result: &mut CoreField,
                        members: &[BtfStructMember],
                        kind_flag: bool,
                        aggregate_kind: &str,
                        index: u32| {
        let Some(member) = members.get(index as usize) else {
            return Err(error(format!(
                "{aggregate_kind} member index {index} out of bounds (size {})",
                members.len()
            )));
        };
        let location = decode_btf_member_offset(member.offset_from_start_in_bits, kind_flag);
        let Some(offset_bits) = result
            .offset_bits
            .checked_add(u64::from(location.bit_offset))
        else {
            return Err(error("member offset overflow".into()));
        };
        *result = CoreField {
            type_id: member.type_id,
            offset_bits,
            bitfield_size: location.bitfield_size,
        };
        let is_named = member.name.as_ref().is_some_and(|name| !name.is_empty());
        Ok(is_named && index as usize == members.len() - 1)
    };

    for &index in indices {
        result.type_id = strip_type_modifiers(btf_data, result.type_id)?;
        match btf_data.get_kind(result.type_id)? {
            BtfKind::Struct {
                members, kind_flag, ..
            } => final_member = enter_member(&mut result, members, *kind_flag, "struct", index)?,
            BtfKind::Union {
                members, kind_flag, ..
            } => final_member = enter_member(&mut result, members, *kind_flag, "union", index)?,
            BtfKind::Array {
                element_type,
                count_of_elements,
                ..
            } => {
                if index >= *count_of_elements && !(final_member && *count_of_elements == 0) {
                    return Err(error(format!(
                        "array index {index} out of bounds (size {count_of_elements})"
                    )));
                }
                let element_size = u64::from(btf_data.get_size(*element_type)?);
                // The product of two 32-bit numbers fits; its size in bits may not.
                let Some(offset_bits) = (u64::from(index) * element_size)
                    .checked_mul(8)
                    .and_then(|bits| result.offset_bits.checked_add(bits))
                else {
                    return Err(error("array offset overflow".into()));
                };
                result = CoreField {
                    type_id: *element_type,
                    offset_bits,
                    bitfield_size: 0,
                };
                final_member = false;
            }
            _ => {
                return Err(UnmarshalError(
                    "CO-RE: indexing into non-aggregate type".into(),
                ));
            }
        }
    }

    result.type_id = strip_type_modifiers(btf_data, result.type_id)?;
    Ok(result)
}

/// The width of a field, from 1 to 64 bits.
fn core_field_bit_width(btf_data: &BtfTypeData, field: &CoreField) -> Result<u32, UnmarshalError> {
    let width = if field.bitfield_size != 0 {
        u64::from(field.bitfield_size)
    } else {
        match btf_data.get_kind(field.type_id)? {
            BtfKind::Int {
                field_width_in_bits,
                ..
            } if *field_width_in_bits != 0 => u64::from(*field_width_in_bits),
            _ => u64::from(btf_data.get_size(field.type_id)?) * 8,
        }
    };
    if width == 0 || width > 64 {
        return Err(field_too_wide());
    }
    Ok(width as u32)
}

fn field_too_wide() -> UnmarshalError {
    UnmarshalError("CO-RE field bit width exceeds 64 bits".into())
}

struct CoreFieldStorage {
    byte_offset: u64,
    byte_size: u64,
}

/// The memory a field is loaded from. A bitfield is not addressed at the byte holding its first bit: as in
/// libbpf's bpf_core_calc_field_relo(), it is read through the smallest naturally aligned unit, no smaller
/// than its declared type, that covers all of its bits. FIELD_BYTE_OFFSET, FIELD_BYTE_SIZE and
/// FIELD_LSHIFT_U64 must all describe that same unit, or the analyzed constants differ from the ones a
/// CO-RE loader patches in.
fn core_field_storage(
    btf_data: &BtfTypeData,
    field: &CoreField,
) -> Result<CoreFieldStorage, UnmarshalError> {
    let first_byte = field.offset_bits / 8;
    let mut byte_size = u64::from(btf_data.get_size(field.type_id)?);
    if field.bitfield_size == 0 {
        return Ok(CoreFieldStorage {
            byte_offset: first_byte,
            byte_size,
        });
    }
    if byte_size == 0 {
        return Err(UnmarshalError("CO-RE bitfield has zero-sized type".into()));
    }
    loop {
        let byte_offset = first_byte / byte_size * byte_size;
        // The bits of the unit up to the end of the field.
        let end_in_unit = field.offset_bits - byte_offset * 8 + u64::from(field.bitfield_size);
        if end_in_unit <= byte_size * 8 {
            return Ok(CoreFieldStorage {
                byte_offset,
                byte_size,
            });
        }
        if byte_size >= 8 {
            return Err(UnmarshalError(
                "CO-RE bitfield cannot be read with a 64-bit load".into(),
            ));
        }
        byte_size *= 2;
    }
}

/// The value that a field relocation of kind `kind` patches in.
fn core_field_value(
    btf_data: &BtfTypeData,
    field: &CoreField,
    kind: u32,
) -> Result<i64, UnmarshalError> {
    Ok(match kind {
        core_relo_kind::FIELD_BYTE_OFFSET => {
            narrow(core_field_storage(btf_data, field)?.byte_offset)?
        }
        core_relo_kind::FIELD_BYTE_SIZE => narrow(core_field_storage(btf_data, field)?.byte_size)?,
        core_relo_kind::FIELD_SIGNED => match btf_data.get_kind(field.type_id)? {
            BtfKind::Int { is_signed, .. }
            | BtfKind::Enum { is_signed, .. }
            | BtfKind::Enum64 { is_signed, .. } => i64::from(*is_signed),
            _ => 0,
        },
        core_relo_kind::FIELD_LSHIFT_U64 => {
            let bit_width = u64::from(core_field_bit_width(btf_data, field)?);
            let storage = core_field_storage(btf_data, field)?;
            let bit_offset_in_storage = field.offset_bits - storage.byte_offset * 8;
            let end = bit_offset_in_storage + bit_width;
            if end > 64 {
                return Err(field_too_wide());
            }
            64 - end as i64
        }
        core_relo_kind::FIELD_RSHIFT_U64 => 64 - i64::from(core_field_bit_width(btf_data, field)?),
        _ => unreachable!("not a field relocation that depends on the field: {kind}"),
    })
}

/// The value that an enumerator relocation of kind `kind` patches in.
fn core_enumerator_value(
    btf_data: &BtfTypeData,
    type_id: u32,
    access_string: &str,
    kind: u32,
) -> Result<i32, UnmarshalError> {
    let index = *parse_core_access_string(access_string)?
        .last()
        .ok_or_else(|| UnmarshalError("CO-RE enum relocation missing enum value index".into()))?
        as usize;
    let (enum_kind, value) = match btf_data.get_kind(strip_type_modifiers(btf_data, type_id)?)? {
        BtfKind::Enum { members, .. } => ("enum", members.get(index).map(|m| u64::from(m.value))),
        BtfKind::Enum64 { members, .. } => ("enum64", members.get(index).map(|m| m.value)),
        _ => {
            return Err(UnmarshalError(
                "CO-RE enum relocation target is not enum/enum64".into(),
            ));
        }
    };
    let value = value
        .ok_or_else(|| UnmarshalError(format!("CO-RE {enum_kind} member index out of bounds")))?;
    if kind == core_relo_kind::ENUMVAL_EXISTS {
        Ok(1)
    } else {
        narrow(value)
    }
}

// ── Patching ────────────────────────────────────────────────────────

/// Check whether a CO-RE field byte offset relocation should patch
/// the instruction's `offset` field (for LDX/ST/STX with MEM/MEMSX/ATOMIC mode).
fn core_field_offset_uses_offset_field(inst: &EbpfInst) -> bool {
    matches!(
        inst.opcode & INST_CLS_MASK,
        INST_CLS_LDX | INST_CLS_ST | INST_CLS_STX
    ) && matches!(
        inst.opcode & INST_MODE_MASK,
        INST_MODE_MEM | INST_MODE_MEMSX | INST_MODE_ATOMIC
    )
}

/// Index of the instruction of `prog` that `reloc` patches. An error if it is not one that a loader would
/// patch, or not as the file holds it: `section_code` is the code of the program's section, before any
/// relocation.
fn core_relocation_target(
    prog: &RawProgram,
    reloc: &BpfCoreRelo,
    section_code: &[EbpfInst],
) -> Result<usize, UnmarshalError> {
    let byte_offset = reloc
        .insn_off
        .checked_sub(prog.insn_off)
        .ok_or_else(|| UnmarshalError("CO-RE relocation offset before program start".into()))?
        as usize;
    if !byte_offset.is_multiple_of(size_of::<EbpfInst>()) {
        return Err(UnmarshalError(
            "CO-RE relocation offset is not instruction-aligned".into(),
        ));
    }
    let inst_idx = byte_offset / size_of::<EbpfInst>();
    let inst = prog
        .prog
        .get(inst_idx)
        .ok_or_else(|| UnmarshalError("CO-RE relocation offset out of bounds".into()))?;
    let reject = |why: &str| {
        Err(UnmarshalError(format!(
            "CO-RE relocation at offset {} targets {why}",
            reloc.insn_off
        )))
    };

    // LDDW is a two-slot instruction: slot 0 (opcode 0x18) carries the lo32 immediate, slot 1 (opcode 0x00)
    // carries the hi32 immediate. A CO-RE relocation that targets the continuation slot would silently
    // corrupt the hi32 bits instead of patching the intended instruction field.
    if inst.opcode == LDDW_CONTINUATION_OPCODE
        && inst_idx > 0
        && prog.prog[inst_idx - 1].opcode == INST_OP_LDDW_IMM
    {
        return reject("LDDW continuation slot");
    }

    // The loader's own rewrites are done by now, and their soundness was argued for the code they left: a
    // known extern's load is folded into a constant, and jump targets were collected to decide that. A CO-RE
    // relocation applied on top of a rewritten instruction would patch something other than what the file
    // relocates.
    let slots = if inst.opcode == INST_OP_LDDW_IMM {
        2
    } else {
        1
    };
    let Some(patched) = prog.prog.get(inst_idx..inst_idx + slots) else {
        return reject("incomplete LDDW");
    };
    let section_idx = reloc.insn_off as usize / size_of::<EbpfInst>();
    if section_code.get(section_idx..section_idx + slots) != Some(patched) {
        return reject("an instruction that another relocation rewrote");
    }

    // Only the instructions that libbpf's bpf_core_patch_insn() patches are patched here; it fails the load
    // for any other. In particular no jump or call is patched: their targets decide which code is checked at
    // all.
    match inst.opcode & INST_CLS_MASK {
        INST_CLS_ALU | INST_CLS_ALU64 => {
            if inst.opcode & INST_SRC_REG != 0 {
                return reject("an ALU instruction without an immediate operand");
            }
        }
        INST_CLS_LDX | INST_CLS_ST | INST_CLS_STX => {
            // libbpf patches the offset field of these, whatever the relocation kind. Only a field's byte
            // offset belongs there, so any other kind is rejected instead of being written to imm.
            if reloc.kind != core_relo_kind::FIELD_BYTE_OFFSET
                || !core_field_offset_uses_offset_field(inst)
            {
                return reject("a load or store with a relocation other than a field byte offset");
            }
        }
        INST_CLS_LD => {
            let is_plain = match patched {
                [lo_inst, hi_inst] => {
                    lo_inst.src_raw() == 0
                        && lo_inst.offset == 0
                        && *hi_inst == EbpfInst::new(LDDW_CONTINUATION_OPCODE, 0, 0, 0, hi_inst.imm)
                }
                _ => false,
            };
            if !is_plain {
                return reject("a load that is not a plain LDDW");
            }
        }
        _ => return reject("an instruction that cannot be relocated"),
    }
    Ok(inst_idx)
}

/// Apply a single CO-RE relocation to a program.
fn apply_core_relocation(
    prog: &mut RawProgram,
    btf_data: &BtfTypeData,
    reloc: &BpfCoreRelo,
    access_string: &str,
    section_code: &[EbpfInst],
) -> Result<(), UnmarshalError> {
    let inst_idx = core_relocation_target(prog, reloc, section_code)?;
    prog.core_relocation_count += 1;

    let imm: i32 = match reloc.kind {
        core_relo_kind::FIELD_BYTE_OFFSET
        | core_relo_kind::FIELD_BYTE_SIZE
        | core_relo_kind::FIELD_SIGNED
        | core_relo_kind::FIELD_LSHIFT_U64
        | core_relo_kind::FIELD_RSHIFT_U64 => {
            let field = resolve_core_field(btf_data, reloc.type_id, access_string)?;
            let value = core_field_value(btf_data, &field, reloc.kind)?;
            let inst = &mut prog.prog[inst_idx];
            if core_field_offset_uses_offset_field(inst) {
                inst.offset = i16::try_from(value).map_err(|_| {
                    UnmarshalError(
                        "CO-RE field offset does not fit instruction offset field".into(),
                    )
                })?;
                return Ok(());
            }
            narrow(value)?
        }
        // A type-id relocation asks for the id of the named type itself, modifiers included: libbpf writes
        // relo->type_id unchanged for TYPE_ID_LOCAL (and the id of the matching target type for
        // TYPE_ID_TARGET, which without target BTF is the local id as well). Stripping typedef/const/... here
        // would make a typedef compare equal to its underlying type and decide branches differently from the
        // loaded program.
        core_relo_kind::TYPE_ID_LOCAL | core_relo_kind::TYPE_ID_TARGET => {
            // Reject ids that do not exist in the local BTF.
            btf_data.get_kind(reloc.type_id)?;
            narrow(reloc.type_id)?
        }
        // Prevail is a static verifier without target-kernel BTF, so existence/match predicates are resolved
        // against local BTF only and therefore fold to true.
        core_relo_kind::FIELD_EXISTS
        | core_relo_kind::TYPE_EXISTS
        | core_relo_kind::TYPE_MATCHES => 1,
        core_relo_kind::TYPE_SIZE => {
            narrow(btf_data.get_size(strip_type_modifiers(btf_data, reloc.type_id)?)?)?
        }
        core_relo_kind::ENUMVAL_EXISTS | core_relo_kind::ENUMVAL_VALUE => {
            core_enumerator_value(btf_data, reloc.type_id, access_string, reloc.kind)?
        }
        kind => {
            return Err(UnmarshalError(format!(
                "Unsupported CO-RE relocation kind: {kind}"
            )));
        }
    };
    prog.prog[inst_idx].imm = imm;
    // libbpf's bpf_core_patch_insn() writes the new value over the whole 64-bit immediate of an LDDW, so the
    // continuation slot must not keep the hi32 bits the object shipped.
    if prog.prog[inst_idx].opcode == INST_OP_LDDW_IMM {
        prog.prog[inst_idx + 1].imm = if imm < 0 { -1 } else { 0 };
    }
    Ok(())
}

/// Whether the instruction at section byte offset `insn_off` lies in `prog`.
fn program_covers(prog: &RawProgram, insn_off: u32) -> bool {
    let start = u64::from(prog.insn_off);
    let end = start + (prog.prog.len() * size_of::<EbpfInst>()) as u64;
    (start..end).contains(&u64::from(insn_off))
}

/// Applies the CO-RE relocations of the `.BTF.ext` core_relo subsection to `programs`, which are not linked
/// yet. They are resolved against the local BTF, the contents `btf` of the .BTF section.
pub(super) fn process_core_relocations(
    elf: &Elf<'_>,
    btf: &[u8],
    programs: &mut [RawProgram],
) -> Result<(), UnmarshalError> {
    let btf_data = BtfTypeData::new(btf)?;
    let Some(ext) = elf.section_by_name(".BTF.ext").and_then(|s| s.data) else {
        return Ok(());
    };

    let header: BtfExtPreamble = read_at(ext, 0, "BTF.ext header")?;
    if header.magic != BTF_HEADER_MAGIC || header.version != BTF_HEADER_VERSION {
        return Err(UnmarshalError("Invalid .BTF.ext header".into()));
    }
    let hdr_len = header.hdr_len as usize;
    if hdr_len < size_of::<BtfExtPreamble>() || hdr_len > ext.len() {
        return Err(UnmarshalError("Invalid .BTF.ext header length".into()));
    }
    // Older BTF.ext headers might not include core_relo fields.
    if hdr_len < BTF_EXT_CORE_RELO_LEN_OFFSET + size_of::<u32>() {
        return Ok(());
    }
    let core_relo_off: u32 = read_at(ext, BTF_EXT_CORE_RELO_OFF_OFFSET, "BTF.ext core_relo_off")?;
    let core_relo_len: u32 = read_at(ext, BTF_EXT_CORE_RELO_LEN_OFFSET, "BTF.ext core_relo_len")?;

    let what = "BTF.ext core_relo subsection";
    let start = checked_end(hdr_len, core_relo_off as usize, ext.len(), what)?;
    let end = checked_end(start, core_relo_len as usize, ext.len(), what)?;
    if start == end {
        return Ok(());
    }

    if end - start < size_of::<u32>() {
        return Err(UnmarshalError(
            "BTF.ext core_relo subsection truncated".into(),
        ));
    }
    let rec_size: u32 = read_at(ext, start, "BTF.ext core_relo record size")?;
    let rec_size = rec_size as usize;
    if rec_size < size_of::<BpfCoreRelo>() {
        return Err(UnmarshalError(
            "Invalid CO-RE relocation record size".into(),
        ));
    }

    let strings = btf_string_table(btf)?;
    let mut progs_by_section: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, prog) in programs.iter().enumerate() {
        progs_by_section
            .entry(prog.section_name.clone())
            .or_default()
            .push(idx);
    }

    let mut offset = start + size_of::<u32>();
    while offset < end {
        let section: BtfExtInfoSec = read_at(ext, offset, "CO-RE section info")?;
        offset += size_of::<BtfExtInfoSec>();
        let num_info = section.num_info as usize;
        let records_end = num_info
            .checked_mul(rec_size)
            .and_then(|size| offset.checked_add(size))
            .filter(|&records_end| records_end <= end)
            .ok_or_else(|| UnmarshalError("CO-RE section records out of bounds".into()))?;
        let section_name = btf_string_at(strings, section.sec_name_off, "CO-RE section name")?;

        let Some(prog_indices) = progs_by_section.get(section_name) else {
            offset = records_end;
            continue;
        };

        // Executable sections have distinct names (`ProgramReader::read_unlinked_programs`), so this is the
        // code the records refer to.
        let section_code = match elf
            .executable_sections()
            .find(|(elf_section, _)| elf_section.name == section_name)
        {
            Some((_, code)) => bytes_to_instructions(code)?,
            None => Vec::new(),
        };

        for record in 0..num_info {
            let reloc: BpfCoreRelo = read_at(ext, offset + record * rec_size, "CO-RE relocation")?;
            let access_string =
                btf_string_at(strings, reloc.access_str_off, "CO-RE access string")?;

            // This runs before linking, when the programs of a section do not overlap; linking then copies the
            // patched code into the callers. Every program that covers the instruction is patched nonetheless, so
            // that no copy would keep its placeholder if they did.
            let mut applied = false;
            for &index in prog_indices {
                if program_covers(&programs[index], reloc.insn_off) {
                    apply_core_relocation(
                        &mut programs[index],
                        &btf_data,
                        &reloc,
                        access_string,
                        &section_code,
                    )?;
                    applied = true;
                }
            }
            if !applied {
                return Err(UnmarshalError(format!(
                    "Failed to find program for CO-RE relocation at instruction offset {} in section \
                     {section_name}",
                    reloc.insn_off
                )));
            }
        }
        offset = records_end;
    }
    Ok(())
}
