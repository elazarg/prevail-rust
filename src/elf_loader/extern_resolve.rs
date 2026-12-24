// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Resolution of references to extern symbols.
//!
//! Ports `src/io/elf_extern_resolve.cpp`.

use std::collections::BTreeSet;

use super::UnmarshalError;
use super::elf_reader::validate_lddw_pair;
use crate::platform::KsymBtfId;
use crate::spec::vm_isa::{
    EbpfInst, INST_ALU_OP_MOV, INST_CALL, INST_CALL_BTF_HELPER, INST_CALL_LOCAL, INST_CLS_ALU,
    INST_CLS_ALU64, INST_CLS_JMP, INST_CLS_JMP32, INST_CLS_LDX, INST_CLS_MASK, INST_EXIT,
    INST_MODE_MASK, INST_MODE_MEM, INST_MODE_MEMSX, INST_OP_CALL, INST_OP_JA32, INST_OP_LDDW_IMM,
    INST_SIZE_B, INST_SIZE_DW, INST_SIZE_H, INST_SIZE_MASK, INST_SIZE_W, INST_SRC_IMM,
};

/// Resolve well-known Linux extern symbols to their compile-time values.
pub(super) fn resolve_known_linux_extern_symbol(symbol_name: &str) -> Option<u64> {
    match symbol_name {
        "LINUX_KERNEL_VERSION" => Some((6 << 16) | (6 << 8)), // 6.6.0
        "LINUX_HAS_SYSCALL_WRAPPER" => Some(1),
        "LINUX_HAS_BPF_COOKIE" => Some(1),
        "CONFIG_HZ" => Some(250),
        "CONFIG_BPF_SYSCALL" => Some(1),
        // The first character ('l' of "localhost"), matching common kconfig usage, where the program
        // probes CONFIG_DEFAULT_HOSTNAME[0] to check that it is not empty.
        "CONFIG_DEFAULT_HOSTNAME" => Some(u64::from(b'l')),
        _ => None,
    }
}

/// Indices of the instructions that some jump or local call in the program lands on. An error if a
/// jump leaves the program.
pub(super) fn collect_jump_targets(
    instructions: &[EbpfInst],
) -> Result<BTreeSet<usize>, UnmarshalError> {
    let mut targets = BTreeSet::new();
    for (pc, inst) in instructions.iter().enumerate() {
        if !matches!(inst.opcode & INST_CLS_MASK, INST_CLS_JMP | INST_CLS_JMP32) {
            continue;
        }
        let op = (inst.opcode >> 4) & 0xf;
        if op == INST_EXIT || (op == INST_CALL && inst.src_raw() != INST_CALL_LOCAL) {
            continue;
        }
        let offset = if op == INST_CALL || inst.opcode == INST_OP_JA32 {
            i64::from(inst.imm)
        } else {
            i64::from(inst.offset)
        };
        match usize::try_from(pc as i64 + 1 + offset) {
            Ok(target) if target < instructions.len() => {
                targets.insert(target);
            }
            // Local calls leaving the program are resolved later; a jump leaving it would land in a
            // subprogram appended after this one, past any rewrite done for that program.
            _ if op != INST_CALL => {
                return Err(UnmarshalError("Jump target out of program bounds".into()));
            }
            _ => {}
        }
    }
    Ok(targets)
}

/// Indices in the section of the instructions that the imm of some local call in it designates. Only a
/// call without a relocation entry can land inside another function, and it lands on this index. Calls
/// with an entry are included all the same: an index too many only prevents a fold, whereas one too
/// few makes the fold unsound.
pub(super) fn collect_local_call_targets(section_instructions: &[EbpfInst]) -> BTreeSet<usize> {
    section_instructions
        .iter()
        .enumerate()
        .filter(|(_, inst)| inst.opcode == INST_OP_CALL && inst.src_raw() == INST_CALL_LOCAL)
        .filter_map(|(pc, inst)| usize::try_from(pc as i64 + 1 + i64::from(inst.imm)).ok())
        .filter(|&target| target < section_instructions.len())
        .collect()
}

/// The memory access width (in bytes) of a load or store opcode.
fn opcode_to_width(opcode: u8) -> u32 {
    match opcode & INST_SIZE_MASK {
        INST_SIZE_B => 1,
        INST_SIZE_H => 2,
        INST_SIZE_W => 4,
        INST_SIZE_DW => 8,
        _ => unreachable!("the size of an opcode has two bits"),
    }
}

/// Rewrite an LDDW + LDX sequence that loads a known extern constant: the LDX, which dereferences the
/// address at offset 0, becomes a move of the constant. Returns false, and changes nothing, where the
/// sequence is another one or cannot be folded.
pub(super) fn rewrite_extern_constant_load(
    instructions: &mut [EbpfInst],
    location: usize,
    value: u64,
    jump_targets: &BTreeSet<usize>,
) -> Result<bool, UnmarshalError> {
    if instructions.len() <= location + 2 {
        return Ok(false);
    }

    validate_lddw_pair(instructions, location, "external symbol")?;
    let address_register = instructions[location].dst_raw();
    let load_inst = &mut instructions[location + 2];
    if (load_inst.opcode & INST_CLS_MASK) != INST_CLS_LDX {
        return Ok(false);
    }
    let mode = load_inst.opcode & INST_MODE_MASK;
    if mode != INST_MODE_MEM && mode != INST_MODE_MEMSX {
        return Ok(false);
    }
    if load_inst.src_raw() != address_register || load_inst.offset != 0 {
        return Ok(false);
    }
    // The load reads the extern only when it is reached through the LDDW; on a path that jumps to the
    // load (or into the LDDW's second slot) the base register holds something else, so the caller falls
    // back to the LDDW+LDX sequence, which keeps such a path unsafe.
    if jump_targets.contains(&(location + 1)) || jump_targets.contains(&(location + 2)) {
        return Ok(false);
    }

    let width = opcode_to_width(load_inst.opcode);
    let unused_bits = 64 - width * 8;
    let shifted = value << unused_bits;
    let narrowed_value = if mode == INST_MODE_MEMSX {
        ((shifted as i64) >> unused_bits) as u64
    } else {
        shifted >> unused_bits
    };

    // BPF MOV imm has a 32-bit immediate field that is sign-extended to 64 bits by the runtime. Bail
    // out if the value cannot survive the int32 → int64 sign-extension round-trip; the caller will fall
    // back to the original LDDW+LDX instruction sequence.
    let truncated = narrowed_value as i32;
    if i64::from(truncated) as u64 != narrowed_value {
        return Ok(false);
    }

    // Use mov-imm to materialize the resolved constant in the destination register of the load.
    load_inst.opcode = if width == 8 || mode == INST_MODE_MEMSX {
        INST_CLS_ALU64 | INST_ALU_OP_MOV | INST_SRC_IMM
    } else {
        INST_CLS_ALU | INST_ALU_OP_MOV | INST_SRC_IMM
    };
    load_inst.set_src(0);
    load_inst.offset = 0;
    load_inst.imm = truncated;

    // The LDDW stays: it overwrites its destination register with the address of the extern, and later
    // accesses through that register must be checked against that address, not against the register's
    // previous value. Its immediate is a placeholder, as for every other extern address (see
    // `ProgramReader::try_reloc`).
    instructions[location].imm = 0;
    instructions[location + 1].imm = 0;
    Ok(true)
}

/// Rewrite the LDDW that loads the address of an extern to load zero.
pub(super) fn rewrite_extern_address_load_to_zero(
    instructions: &mut [EbpfInst],
    location: usize,
) -> Result<bool, UnmarshalError> {
    if location + 1 >= instructions.len() || instructions[location].opcode != INST_OP_LDDW_IMM {
        return Ok(false);
    }
    validate_lddw_pair(instructions, location, "external symbol")?;
    instructions[location].imm = 0;
    instructions[location + 1].imm = 0;
    Ok(true)
}

/// Rewrite a local call against a kfunc's symbol to a call by the BTF id it was resolved to.
pub(super) fn rewrite_extern_kfunc_call(inst: &mut EbpfInst, resolved: &KsymBtfId) -> bool {
    if inst.opcode != INST_OP_CALL || inst.src_raw() != INST_CALL_LOCAL || inst.dst_raw() != 0 {
        return false;
    }
    if inst.offset != 0 {
        return false;
    }
    if resolved.btf_id <= 0 || resolved.module < 0 {
        return false;
    }

    inst.set_src(INST_CALL_BTF_HELPER);
    inst.offset = resolved.module;
    inst.imm = resolved.btf_id;
    true
}
