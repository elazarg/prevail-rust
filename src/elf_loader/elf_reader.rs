// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Reading the programs of an ELF object: splitting its sections into functions, applying the
//! relocations, and linking each program with the functions it calls.
//!
//! Ports the program-level part of `src/io/elf_reader.cpp`.

use std::collections::{BTreeMap, BTreeSet};

use object::elf;

use super::elf_file::{ENDIAN, Elf, Section, SymbolDetails};
use super::extern_resolve::{
    collect_jump_targets, collect_local_call_targets, resolve_known_linux_extern_symbol,
    rewrite_extern_address_load_to_zero, rewrite_extern_constant_load, rewrite_extern_kfunc_call,
};
use super::map_parser::{ElfGlobalData, update_line_info};
use super::{UnmarshalError, core_reloc, narrow};
use crate::btf::type_data::BtfTypeData;
use crate::btf::{BtfKind, BtfKindIndex};
use crate::platform::{EbpfPlatform, KsymBtfId};
use crate::spec::config::EbpfVerifierOptions;
use crate::spec::type_descriptors::{ProgramInfo, RawProgram};
use crate::spec::vm_isa::{
    EbpfInst, INST_CALL, INST_CALL_LOCAL, INST_CALL_STATIC_HELPER, INST_CLS_JMP, INST_CLS_JMP32,
    INST_CLS_LD, INST_CLS_MASK, INST_EXIT, INST_JA, INST_LD_MODE_IMM, INST_LD_MODE_MAP_BY_IDX,
    INST_LD_MODE_MAP_FD, INST_LD_MODE_MAP_VALUE, INST_LD_MODE_MAP_VALUE_BY_IDX, INST_OP_CALL,
    INST_OP_JA32, INST_OP_LDDW_IMM,
};

const INST_SIZE: u64 = size_of::<EbpfInst>() as u64;

const R_BPF_NONE: u32 = 0;
const R_BPF_64_64: u32 = 1;
const R_BPF_64_32: u32 = 10;

/// Opcode of the second slot of a two-slot LDDW instruction.
pub(super) const LDDW_CONTINUATION_OPCODE: u8 = 0x00;

/// Read a byte slice as instructions, whose fields are little-endian.
pub(super) fn bytes_to_instructions(data: &[u8]) -> Result<Vec<EbpfInst>, UnmarshalError> {
    let (instructions, rest) = data.as_chunks::<{ size_of::<EbpfInst>() }>();
    if !rest.is_empty() {
        return Err(UnmarshalError(
            "Section size is not a multiple of instruction size".into(),
        ));
    }
    Ok(instructions
        .iter()
        .map(|&[opcode, dst_src, o0, o1, i0, i1, i2, i3]| EbpfInst {
            opcode,
            dst_src,
            offset: i16::from_le_bytes([o0, o1]),
            imm: i32::from_le_bytes([i0, i1, i2, i3]),
        })
        .collect())
}

pub(super) fn validate_lddw_pair(
    instructions: &[EbpfInst],
    location: usize,
    context: &str,
) -> Result<(), UnmarshalError> {
    let [lo_inst, hi_inst, ..] = &instructions[location..] else {
        return Err(UnmarshalError(format!(
            "Invalid relocation: {context} reference at instruction boundary"
        )));
    };
    if lo_inst.opcode != INST_OP_LDDW_IMM {
        return Err(UnmarshalError(format!(
            "Invalid relocation: expected LDDW first slot (opcode 0x18) for {context}, \
             found opcode {:#04x}",
            lo_inst.opcode
        )));
    }
    if hi_inst.opcode != LDDW_CONTINUATION_OPCODE {
        return Err(UnmarshalError(format!(
            "Invalid relocation: expected LDDW second slot (opcode 0x00) for {context}, \
             found opcode {:#04x}",
            hi_inst.opcode
        )));
    }
    Ok(())
}

// ── Functions of a section ──────────────────────────────────────────

/// The named STT_FUNC symbols of one section, as indices into the symbol table.
#[derive(Default)]
struct SectionFunctionSymbols {
    /// Offset in the section -> the first and the last symbol at that offset, in symbol table order.
    by_offset: BTreeMap<u64, (usize, usize)>,
    /// The first symbol whose offset is not a multiple of the instruction size.
    misaligned: Option<usize>,
}

/// Named STT_FUNC symbols by section index. The symbol table is walked once per load to build this:
/// the number of programs, local calls and symbols, and the length of each symbol name, are all chosen
/// by the file, so looking a function up must not rescan the table.
pub(super) struct FunctionSymbols(BTreeMap<usize, SectionFunctionSymbols>);

/// The program that starts at some offset of a section, as the symbol table describes it.
pub(super) struct ProgramExtent {
    /// Of the FUNC symbol at the start, or of the section where there is none.
    pub name: String,
    /// The bytes of the program.
    pub size: u64,
    /// The bytes that follow the program and belong to no function: from the end that its symbol
    /// declares to the next FUNC symbol of the section, or to the end of the section. They are no
    /// program.
    pub unowned: u64,
}

impl FunctionSymbols {
    pub fn collect(elf: &Elf<'_>) -> Self {
        let mut by_section: BTreeMap<usize, SectionFunctionSymbols> = BTreeMap::new();
        for (index, symbol) in elf.symbols.iter().enumerate() {
            if symbol.sym_type != elf::STT_FUNC || symbol.name.is_empty() {
                continue;
            }
            let section_symbols = by_section.entry(symbol.section_index).or_default();
            section_symbols
                .by_offset
                .entry(symbol.value)
                .and_modify(|(_, last)| *last = index)
                .or_insert((index, index));
            if !symbol.value.is_multiple_of(INST_SIZE) {
                section_symbols.misaligned.get_or_insert(index);
            }
        }
        Self(by_section)
    }

    pub fn program_extent(
        &self,
        elf: &Elf<'_>,
        section: &Section<'_>,
        start: u64,
    ) -> Result<ProgramExtent, UnmarshalError> {
        let mut extent = ProgramExtent {
            name: section.name.to_string(),
            size: section.size - start,
            unowned: 0,
        };
        let Some(section_symbols) = self.0.get(&section.index) else {
            return Ok(extent);
        };
        if let Some(misaligned) = section_symbols.misaligned {
            let symbol = elf.symbol(misaligned)?;
            return Err(UnmarshalError(format!(
                "Non-instruction-aligned FUNC symbol '{}' at offset {} in section {}",
                symbol.name, symbol.value, section.name
            )));
        }
        // The last symbol at `start` names the program, and the next function in the section ends it.
        let mut declared_size = 0;
        if let Some(&(_, last)) = section_symbols.by_offset.get(&start) {
            let symbol = elf.symbol(last)?;
            extent.name = symbol.name.to_string();
            declared_size = symbol.size;
        }
        if let Some((&next, _)) = section_symbols
            .by_offset
            .range(start + 1..section.size)
            .next()
        {
            extent.size = next - start;
        }
        // A symbol that declares a size ends its function there, as for a loader that goes by the symbol
        // table (libbpf takes st_size bytes and no more). What follows, up to the next function, belongs
        // to no function. Were it taken along, a function that runs off its end would be verified with
        // that code behind it, and its subprograms linked behind that, while such a loader links them
        // directly behind the function. A symbol of size zero declares nothing (hand-written assembly
        // without .size).
        if !declared_size.is_multiple_of(INST_SIZE) {
            return Err(UnmarshalError(format!(
                "FUNC symbol '{}' in section {} has a size that is not a whole number of instructions",
                extent.name, section.name
            )));
        }
        if declared_size != 0 && declared_size < extent.size {
            extent.unowned = extent.size - declared_size;
            extent.size = declared_size;
        }
        Ok(extent)
    }

    /// The name of the first function symbol at `offset` of a section.
    fn name_at(&self, elf: &Elf<'_>, section_index: usize, offset: u64) -> Option<String> {
        let (first, _) = self.0.get(&section_index)?.by_offset.get(&offset)?;
        Some(elf.symbols[*first].name.to_string())
    }

    /// The name of the function whose code holds `offset` of `section`: its FUNC symbol, or the section
    /// name for code before the first FUNC symbol of the section. None for code behind the end that a
    /// FUNC symbol declares, which belongs to no function (see `ProgramExtent::unowned`).
    fn containing<'a>(
        &self,
        elf: &'a Elf<'_>,
        section: &'a Section<'_>,
        offset: u64,
    ) -> Option<&'a str> {
        let Some((&start, &(_, last))) = self
            .0
            .get(&section.index)
            .and_then(|symbols| symbols.by_offset.range(..=offset).next_back())
        else {
            return Some(&section.name);
        };
        // The last symbol at an offset names the program there, and its size ends it, as in
        // `program_extent`.
        let symbol = &elf.symbols[last];
        (symbol.size == 0 || offset - start < symbol.size).then_some(symbol.name)
    }
}

/// The index of the first lddw of `instructions`, as they are in the file, that is already marked as a
/// map load: its src is the fd of a map, or an index into a table of map fds (`INST_LD_MODE_MAP_FD`,
/// `_MAP_VALUE`, `_MAP_BY_IDX`, `_MAP_VALUE_BY_IDX`).
///
/// A compiler leaves src 0 and a relocation against the map's symbol, and whoever loads the object
/// writes src and the fd. An lddw that carries them in the file names an fd, or an fd table entry, of
/// the process that will load the program. The object cannot know either, and this reader cannot know
/// which map it will be: the fds it gives the object's maps are mock ones. Read as one of those, the
/// number would pick the map the access is checked against, by its position among the object's maps.
fn find_literal_map_load(instructions: &[EbpfInst]) -> Option<usize> {
    let mut pc = 0;
    while let Some(inst) = instructions.get(pc) {
        if inst.opcode == INST_OP_LDDW_IMM {
            if matches!(
                inst.src_raw(),
                INST_LD_MODE_MAP_FD
                    | INST_LD_MODE_MAP_VALUE
                    | INST_LD_MODE_MAP_BY_IDX
                    | INST_LD_MODE_MAP_VALUE_BY_IDX
            ) {
                return Some(pc);
            }
            // The second slot of the lddw holds the upper half of its immediate, not an instruction.
            pc += 1;
        }
        pc += 1;
    }
    None
}

/// A place where control leaves a function's instructions other than by exit or by a call: a jump to an
/// instruction outside them, or an instruction that continues past the last of them.
struct ControlFlowEscape {
    /// Index of the escaping instruction in the function.
    pc: usize,
    /// Index, relative to the start of the function, where control would continue.
    target: i64,
    /// A jump, rather than the fall-through of the last instruction.
    is_jump: bool,
}

/// The first escape of control from `instructions`, the code of one function. Calls are not escapes,
/// since a callee returns to the instruction after the call.
fn find_control_flow_escape(instructions: &[EbpfInst]) -> Option<ControlFlowEscape> {
    let mut pc = 0;
    while let Some(inst) = instructions.get(pc) {
        let next = pc
            + if inst.opcode == INST_OP_LDDW_IMM {
                2
            } else {
                1
            };
        if next > instructions.len() {
            // An lddw without its second slot is not a control-flow question; unmarshal rejects it.
            break;
        }
        let mut falls_through = true;
        if matches!(inst.opcode & INST_CLS_MASK, INST_CLS_JMP | INST_CLS_JMP32) {
            let op = (inst.opcode >> 4) & 0xf;
            if op == INST_EXIT {
                falls_through = false;
            } else if op != INST_CALL {
                let offset = if inst.opcode == INST_OP_JA32 {
                    i64::from(inst.imm)
                } else {
                    i64::from(inst.offset)
                };
                let target = pc as i64 + 1 + offset;
                if target < 0 || target >= instructions.len() as i64 {
                    return Some(ControlFlowEscape {
                        pc,
                        target,
                        is_jump: true,
                    });
                }
                falls_through = op != INST_JA;
            }
        }
        if falls_through && next >= instructions.len() {
            return Some(ControlFlowEscape {
                pc,
                target: next as i64,
                is_jump: false,
            });
        }
        pc = next;
    }
    None
}

// ── Relocation entries ──────────────────────────────────────────────

struct RelocationEntry {
    offset: u64,
    symbol_index: usize,
    reloc_type: u32,
    /// The r_addend of an SHT_RELA entry. SHT_REL entries have no addend field; theirs is carried in the
    /// relocated instruction, so an absent addend is not the same as an explicit 0.
    explicit_addend: Option<i64>,
}

/// The entries of the relocation section `table`, which applies to the section named `section_name`.
fn read_relocation_entries(
    elf: &Elf<'_>,
    table: &Section<'_>,
    section_name: &str,
) -> Result<Vec<RelocationEntry>, UnmarshalError> {
    use object::read::ReadRef;
    fn entries<'data, T: object::pod::Pod>(table: &Section<'data>) -> Option<&'data [T]> {
        let data = table.data?;
        let entry_size = size_of::<T>();
        if table.entry_size != entry_size as u64 || !data.len().is_multiple_of(entry_size) {
            return None;
        }
        data.read_slice_at(0, data.len() / entry_size).ok()
    }
    // A relocation's r_info holds the symbol index above the type.
    let split_info = |info: u64| ((info >> 32) as usize, info as u32);
    let malformed = || UnmarshalError(format!("Malformed relocation section {section_name}"));

    let result = if table.sh_type == elf::SHT_RELA {
        entries::<elf::Rela64<object::LittleEndian>>(table)
            .ok_or_else(malformed)?
            .iter()
            .map(|entry| {
                let (symbol_index, reloc_type) = split_info(entry.r_info.get(ENDIAN));
                RelocationEntry {
                    offset: entry.r_offset.get(ENDIAN),
                    symbol_index,
                    reloc_type,
                    explicit_addend: Some(entry.r_addend.get(ENDIAN)),
                }
            })
            .collect()
    } else {
        entries::<elf::Rel64<object::LittleEndian>>(table)
            .ok_or_else(malformed)?
            .iter()
            .map(|entry| {
                let (symbol_index, reloc_type) = split_info(entry.r_info.get(ENDIAN));
                RelocationEntry {
                    offset: entry.r_offset.get(ENDIAN),
                    symbol_index,
                    reloc_type,
                    explicit_addend: None,
                }
            })
            .collect()
    };
    // Symbol indices in the table refer to the section sh_link names, which must be the symbol table.
    if elf
        .sections
        .get(table.link)
        .is_none_or(|section| section.sh_type != elf::SHT_SYMTAB)
    {
        return Err(UnmarshalError(format!(
            "Relocation section {section_name} is not linked to the symbol table"
        )));
    }
    Ok(result)
}

/// The relocation table of each section, by the index of the section it applies to (its sh_info).
fn collect_relocation_sections(elf: &Elf<'_>) -> Result<BTreeMap<usize, usize>, UnmarshalError> {
    let mut relocation_sections = BTreeMap::new();
    for section in &elf.sections {
        // A relocation table applies to the section its sh_info names, whatever either is called.
        if !matches!(section.sh_type, elf::SHT_REL | elf::SHT_RELA) {
            continue;
        }
        let target = section.info as usize;
        if relocation_sections.insert(target, section.index).is_some() {
            let target_name = elf
                .sections
                .get(target)
                .map_or_else(|| target.to_string(), |section| section.name.to_string());
            return Err(UnmarshalError(format!(
                "Multiple relocation sections for section {target_name}"
            )));
        }
    }
    Ok(relocation_sections)
}

/// Asks the platform what the kernel functions that the object declares in its .ksyms section are.
fn resolve_ksym_functions(
    elf: &Elf<'_>,
    platform: &dyn EbpfPlatform,
) -> Result<BTreeMap<String, Option<KsymBtfId>>, UnmarshalError> {
    let mut resolved = BTreeMap::new();
    let Some(btf) = elf.section_by_name(".BTF").and_then(|section| section.data) else {
        return Ok(resolved);
    };
    let btf_data = BtfTypeData::new(btf)?;
    let ksyms_id = btf_data.get_id(".ksyms");
    if ksyms_id == 0 {
        return Ok(resolved);
    }
    let ksyms = btf_data.get_data_section(ksyms_id).map_err(|e| {
        e.context(&format!(
            "Unsupported or invalid BTF .ksyms section (id {ksyms_id})"
        ))
    })?;
    let BtfKind::DataSection { members, .. } = ksyms else {
        unreachable!("get_data_section returns a data section")
    };
    for member in members {
        if btf_data.get_kind_index(member.type_id)? != BtfKindIndex::Function {
            continue;
        }
        if let BtfKind::Function { name, .. } = btf_data.get_kind(member.type_id)?
            && !name.is_empty()
            && !resolved.contains_key(name)
        {
            resolved.insert(name.clone(), platform.resolve_ksym_btf_id(name));
        }
    }
    Ok(resolved)
}

// ── Diagnostics ─────────────────────────────────────────────────────

/// Names longer than this are abbreviated in diagnostics.
const MAX_REPORTED_NAME_LENGTH: usize = 128;

/// At most this many unresolved relocations are reported for one section; the rest are only counted.
const MAX_REPORTED_UNRESOLVED_RELOCATIONS: usize = 16;

/// `text`, cut to at most `max_length` bytes and marked as cut where it is longer.
pub(super) fn truncate(text: &str, max_length: usize) -> String {
    if text.len() <= max_length {
        return text.to_string();
    }
    let mut end = max_length;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

fn abbreviate_name(name: &str) -> String {
    truncate(name, MAX_REPORTED_NAME_LENGTH)
}

/// Why the programs of a section cannot be loaded, and what to print about it.
#[derive(Default)]
pub(super) struct SectionError {
    pub reason: String,
    pub diagnostics: Vec<String>,
}

/// A relocation entry that `try_reloc` could not apply. It holds indices rather than text, so that its
/// size does not depend on the length of the names the file supplies; the message is built only to
/// report it.
struct UnresolvedRelocation {
    /// Index in `raw_programs` of the program holding the relocated instruction.
    prog_index: usize,
    /// Instruction index within that program.
    location: usize,
    symbol_index: usize,
}

// ── ProgramReader ───────────────────────────────────────────────────

/// A position in an ELF object: a section and a byte offset in that section.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SectionOffset {
    section_index: usize,
    offset: u64,
}

struct FunctionRelocation {
    prog_index: usize,
    /// Instruction index of the call in the program.
    source_offset: usize,
    /// Whether a relocation entry names the callee, rather than the imm of the call.
    has_relocation_entry: bool,
    /// Where the call lands. This identifies the callee; `target_function_name` is only for diagnostics
    /// (ELF symbol names need not be unique).
    target: SectionOffset,
    target_function_name: String,
    /// Index into `raw_programs` of the program whose code holds `target`, once every program has been
    /// read, and the instruction index of `target` within that program: 0 unless the call lands on code
    /// that no FUNC symbol starts.
    resolved: Option<(usize, usize)>,
}

/// What the relocations of the program being read leave to be recorded in its `ProgramInfo`.
#[derive(Default)]
struct CurrentProgram {
    /// Only negative IDs are platform-internal builtins needing the gate; positive IDs are standard BPF
    /// helpers handled via normal prototype lookup.
    builtin_offsets: BTreeSet<usize>,
    /// The lddw instructions that load the address of an extern the loader cannot resolve.
    extern_address_offsets: BTreeSet<usize>,
    /// The lddw instructions that load the address of a function.
    func_address_offsets: BTreeSet<usize>,
    jump_targets: BTreeSet<usize>,
}

pub(super) struct ProgramReader<'a> {
    path: &'a str,
    options: &'a EbpfVerifierOptions,
    platform: &'a dyn EbpfPlatform,
    elf: &'a Elf<'a>,
    global: &'a ElfGlobalData,
    function_symbols: FunctionSymbols,
    function_relocations: Vec<FunctionRelocation>,
    /// `(prog_index, source_offset)` of every entry in `function_relocations`.
    function_relocation_index: BTreeSet<(usize, usize)>,
    /// Maps the position where each program starts to its index in `raw_programs`.
    raw_program_index: BTreeMap<SectionOffset, usize>,
    ksym_functions: BTreeMap<String, Option<KsymBtfId>>,
    unresolved_relocations: Vec<UnresolvedRelocation>,
    /// Indices in `raw_programs` of the programs holding an entry of `unresolved_relocations`.
    programs_with_unresolved_relocations: BTreeSet<usize>,
    /// Programs whose own code cannot be loaded, by index in `raw_programs`, with the first reason:
    /// control flow that leaves the code other than by exit or a call, or a map load that names an fd of
    /// the loading process. Neither such a program nor a caller of it is returned; the rest of the object
    /// is.
    unloadable_programs: BTreeMap<usize, String>,
    current: CurrentProgram,

    pub raw_programs: Vec<RawProgram>,
    /// Filled by `read_all_programs`: the sections whose programs failed to load, and why.
    pub section_errors: BTreeMap<String, SectionError>,
}

impl<'a> ProgramReader<'a> {
    pub fn new(
        path: &'a str,
        options: &'a EbpfVerifierOptions,
        platform: &'a dyn EbpfPlatform,
        elf: &'a Elf<'a>,
        global: &'a ElfGlobalData,
    ) -> Self {
        Self {
            path,
            options,
            platform,
            elf,
            global,
            function_symbols: FunctionSymbols::collect(elf),
            function_relocations: Vec::new(),
            function_relocation_index: BTreeSet::new(),
            raw_program_index: BTreeMap::new(),
            ksym_functions: BTreeMap::new(),
            unresolved_relocations: Vec::new(),
            programs_with_unresolved_relocations: BTreeSet::new(),
            unloadable_programs: BTreeMap::new(),
            current: CurrentProgram::default(),
            raw_programs: Vec::new(),
            section_errors: BTreeMap::new(),
        }
    }

    // ── Local calls ─────────────────────────────────────────────────

    fn record_function_relocation(&mut self, reloc: FunctionRelocation) {
        self.function_relocation_index
            .insert((reloc.prog_index, reloc.source_offset));
        self.function_relocations.push(reloc);
    }

    /// Scan a program for local calls that no relocation entry resolved and that leave the program, and
    /// record a function relocation for each.
    fn enqueue_synthetic_local_calls(
        &mut self,
        instructions: &[EbpfInst],
        section: &Section<'_>,
        program_offset: u64,
    ) -> Result<(), UnmarshalError> {
        let prog_index = self.raw_programs.len();
        let section_insn_count = (section.size / INST_SIZE) as i64;
        let program_start = (program_offset / INST_SIZE) as i64;
        let program = program_start..program_start + instructions.len() as i64;

        for (loc, inst) in instructions.iter().enumerate() {
            if !(inst.opcode == INST_OP_CALL && inst.src_raw() == INST_CALL_LOCAL) {
                continue;
            }
            if self.function_relocation_index.contains(&(prog_index, loc)) {
                continue;
            }
            let target = program_start + loc as i64 + 1 + i64::from(inst.imm);
            if program.contains(&target) {
                continue;
            }
            if target < 0 || target >= section_insn_count {
                return Err(UnmarshalError(
                    "Local call target out of section bounds".into(),
                ));
            }

            // The target need not start a FUNC symbol: a call into the code of a function lands in that
            // function, which `resolve_function_relocation_targets` finds by position.
            let target_offset = target as u64 * INST_SIZE;
            let target_function_name = self
                .function_symbols
                .containing(self.elf, section, target_offset)
                .unwrap_or(&section.name)
                .to_string();
            self.record_function_relocation(FunctionRelocation {
                prog_index,
                source_offset: loc,
                has_relocation_entry: false,
                target: SectionOffset {
                    section_index: section.index,
                    offset: target_offset,
                },
                target_function_name,
                resolved: None,
            });
        }
        Ok(())
    }

    /// The function relocations of a program. They are matched to their owning program by index, not by
    /// name: `source_offset` is an instruction index into `raw_programs[prog_index]`, and applying it to
    /// a different program that merely shares the function name (ELF symbol names need not be unique) can
    /// index that program's instructions out of bounds. Relies on the order that
    /// `resolve_function_relocation_targets` establishes.
    fn function_relocations_of(&self, prog_index: usize) -> &[FunctionRelocation] {
        let relocations = &self.function_relocations;
        let start = relocations.partition_point(|reloc| reloc.prog_index < prog_index);
        let end = relocations.partition_point(|reloc| reloc.prog_index <= prog_index);
        &relocations[start..end]
    }

    fn resolve_function_relocation_targets(&mut self) -> Result<(), UnmarshalError> {
        self.function_relocations
            .sort_by_key(|reloc| reloc.prog_index); // Stable.
        for reloc in &mut self.function_relocations {
            if reloc.target.section_index >= self.elf.sections.len() {
                return Err(UnmarshalError("Invalid section index".into()));
            }
            // The callee is the program whose code holds the position the relocation designates, not the
            // first program that happens to share its section name and function name. A relocation entry
            // names its callee by a symbol, so it must designate where a program starts; only a call
            // without one (`enqueue_synthetic_local_calls`) may land on code no FUNC symbol starts.
            let Some((start, &prog_index)) =
                self.raw_program_index.range(..=reloc.target).next_back()
            else {
                continue;
            };
            if start.section_index != reloc.target.section_index {
                continue;
            }
            let entry = (reloc.target.offset - start.offset) / INST_SIZE;
            if entry < self.raw_programs[prog_index].prog.len() as u64
                && (entry == 0 || !reloc.has_relocation_entry)
            {
                reloc.resolved = Some((prog_index, entry as usize));
            }
        }
        Ok(())
    }

    /// Link `prog`, a copy of `raw_programs[prog_index]`, against `raw_programs`, which stay unlinked:
    /// every function in the transitive call graph of `prog` is appended exactly once, however many
    /// callers share it, so the linked program is never larger than all programs together. (Appending
    /// each callee together with its own, already appended, callees duplicates a shared callee at every
    /// call level, which is exponential in the number of functions.)
    ///
    /// `Ok(Some(reason))` if the program cannot be linked; an error if the whole object is refused.
    fn append_subprograms(
        &self,
        prog: &mut RawProgram,
        prog_index: usize,
    ) -> Result<Option<String>, UnmarshalError> {
        #[derive(Clone, Copy, PartialEq)]
        enum Visit {
            Unvisited,
            InProgress,
            Done,
        }
        // Depth-first walk of the call graph, with an explicit stack rather than recursion: the call
        // depth is only bounded later, by the CFG builder.
        let mut visit = vec![Visit::Unvisited; self.raw_programs.len()];
        let mut path = vec![(prog_index, self.function_relocations_of(prog_index))];
        let mut postorder = Vec::new();
        visit[prog_index] = Visit::InProgress;
        while let Some((caller, pending)) = path.last_mut() {
            // Last call first, so that the reversed postorder below keeps siblings in call order.
            let Some((reloc, earlier)) = pending.split_last() else {
                visit[*caller] = Visit::Done;
                postorder.push(*caller);
                path.pop();
                continue;
            };
            *pending = earlier;
            let Some((callee, _)) = reloc.resolved else {
                return Ok(Some(format!(
                    "Subprogram not found: {}",
                    reloc.target_function_name
                )));
            };
            if callee == *caller {
                return Err(UnmarshalError("Recursive subprogram call".into()));
            }
            match visit[callee] {
                Visit::InProgress => {
                    return Err(UnmarshalError(
                        "Mutual recursion in subprogram calls".into(),
                    ));
                }
                Visit::Done => {}
                Visit::Unvisited => {
                    // Its own section reports the relocations themselves; a caller must not take in its
                    // unrelocated code.
                    if self.programs_with_unresolved_relocations.contains(&callee) {
                        return Ok(Some(format!(
                            "Unresolved symbols found in subprogram {}",
                            abbreviate_name(&self.raw_programs[callee].function_name)
                        )));
                    }
                    if let Some(reason) = self.unloadable_programs.get(&callee) {
                        return Ok(Some(reason.clone()));
                    }
                    visit[callee] = Visit::InProgress;
                    path.push((callee, self.function_relocations_of(callee)));
                }
            }
        }

        // Place the callees in reversed postorder, which puts every caller before all of its callees. The
        // CFG builder relies on that: it inlines call sites in instruction order and has to clone a callee
        // before the calls in the callee's own body are expanded in place.
        let mut subprogram_offsets = vec![0; self.raw_programs.len()];
        for &sub_index in postorder.iter().rev().skip(1) {
            let sub = &self.raw_programs[sub_index];
            let base = prog.prog.len();
            subprogram_offsets[sub_index] = base;

            prog.prog.extend_from_slice(&sub.prog);
            let moved = |offsets: &BTreeSet<usize>| -> Vec<usize> {
                offsets.iter().map(|offset| base + offset).collect()
            };
            let info = &mut prog.info;
            if self.options.verbosity_opts.print_line_info {
                info.line_info.extend(
                    sub.info
                        .line_info
                        .iter()
                        .map(|(offset, line)| (base + offset, line.clone())),
                );
            }
            info.builtin_call_offsets
                .extend(moved(&sub.info.builtin_call_offsets));
            info.extern_address_offsets
                .extend(moved(&sub.info.extern_address_offsets));
            info.func_address_offsets
                .extend(moved(&sub.info.func_address_offsets));
        }

        // Patch every relocated call, in `prog` itself and in each placed callee.
        for &caller in &postorder {
            for reloc in self.function_relocations_of(caller) {
                let (callee, entry) = reloc.resolved.expect("the walk above resolved every call");
                let source_offset = subprogram_offsets[caller] + reloc.source_offset;
                let target_offset = subprogram_offsets[callee] + entry;
                prog.prog[source_offset].imm =
                    narrow(target_offset as i64 - source_offset as i64 - 1)?;
            }
        }
        Ok(None)
    }

    // ── Single relocation ───────────────────────────────────────────

    /// The fd of the map that a symbol of a map section names.
    fn relocate_map(&self, symbol_name: &str, symbol_index: usize) -> Result<i32, UnmarshalError> {
        // Resolve by the identity of the relocation's symbol, not by its name: another symbol may share
        // the name while designating a different map, so the name only serves the error message.
        let index =
            *self.global.map_offsets.get(&symbol_index).ok_or_else(|| {
                UnmarshalError(format!("Map descriptor not found: {symbol_name}"))
            })?;
        Ok(self.global.map_descriptors[index].original_fd)
    }

    /// Makes an lddw against a symbol of a global variable section load the address of the variable.
    /// Resolves the section by its index, not by its name: ELF section names need not be unique either.
    fn relocate_global_variable(
        &self,
        symbol: &SymbolDetails<'_>,
        instructions: &mut [EbpfInst],
        location: usize,
        explicit_addend: Option<i64>,
        context: &str,
    ) -> Result<(), UnmarshalError> {
        validate_lddw_pair(instructions, location, context)?;
        // R_BPF_64_64 resolves to S + A for every symbol type, not only for section symbols. eBPF objects
        // usually carry SHT_REL entries, which have no addend field: A is then the immediate the lddw
        // already holds (libbpf: insn[1].imm = insn[0].imm + sym_off).
        let addend = explicit_addend.unwrap_or(i64::from(instructions[location].imm));
        let descriptor = self.global.variable_section_indices[&symbol.section_index];
        instructions[location + 1].imm = narrow((symbol.value as i64).wrapping_add(addend))?;
        instructions[location].set_src(INST_LD_MODE_MAP_VALUE);
        instructions[location].imm = self.global.map_descriptors[descriptor].original_fd;
        Ok(())
    }

    /// Whether `symbol` is a weak kernel function that the platform reports absent, whose address is
    /// then 0.
    fn is_absent_weak_kfunc(&self, symbol: &SymbolDetails<'_>) -> bool {
        symbol.bind == elf::STB_WEAK
            && self
                .ksym_functions
                .get(symbol.name)
                .is_some_and(Option::is_none)
    }

    /// Applies one relocation to `instructions[location]`. `Ok(false)` if it cannot be resolved.
    fn try_reloc(
        &mut self,
        symbol: &SymbolDetails<'_>,
        symbol_index: usize,
        instructions: &mut [EbpfInst],
        location: usize,
        explicit_addend: Option<i64>,
    ) -> Result<bool, UnmarshalError> {
        let is_undefined = symbol.section_index == usize::from(elf::SHN_UNDEF);
        if is_undefined {
            // The loader that resolves the extern writes its address into the lddw, so the zero written
            // here is a placeholder, and the lddw is marked as loading an unknown number. Only a weak
            // kernel function that the platform reports absent has the address 0, as libbpf gives it.
            if let Some(value) = resolve_known_linux_extern_symbol(symbol.name)
                && rewrite_extern_constant_load(
                    instructions,
                    location,
                    value,
                    &self.current.jump_targets,
                )?
            {
                self.current.extern_address_offsets.insert(location);
                return Ok(true);
            }
            if rewrite_extern_address_load_to_zero(instructions, location)? {
                if !self.is_absent_weak_kfunc(symbol) {
                    self.current.extern_address_offsets.insert(location);
                }
                return Ok(true);
            }
        }

        // Handle local function calls - queue for post-processing.
        let inst = instructions[location];
        if inst.opcode == INST_OP_CALL && inst.src_raw() == INST_CALL_LOCAL {
            if is_undefined {
                return self.relocate_extern_call(symbol, &mut instructions[location], location);
            }

            // The relocation designates the callee by position, S + A: the symbol's value plus the
            // addend, which a REL entry carries in the call's imm (clang encodes it as (imm + 1) * 8
            // bytes).
            let target_addend =
                explicit_addend.unwrap_or((i64::from(inst.imm) + 1) * INST_SIZE as i64);
            let target_offset = symbol
                .value
                .checked_add_signed(target_addend)
                .filter(|offset| offset.is_multiple_of(INST_SIZE))
                .ok_or_else(|| UnmarshalError("Invalid section-local call target offset".into()))?;

            let mut target_function_name = symbol.name.to_string();
            if target_function_name.is_empty() && symbol.sym_type == elf::STT_SECTION {
                target_function_name = self
                    .function_symbols
                    .name_at(self.elf, symbol.section_index, target_offset)
                    .unwrap_or_default();
            }

            let prog_index = self.raw_programs.len();
            if target_function_name.is_empty()
                || self
                    .function_relocation_index
                    .contains(&(prog_index, location))
            {
                return Ok(false);
            }
            self.record_function_relocation(FunctionRelocation {
                prog_index,
                source_offset: location,
                has_relocation_entry: true,
                target: SectionOffset {
                    section_index: symbol.section_index,
                    offset: target_offset,
                },
                target_function_name,
                resolved: None,
            });
            return Ok(true);
        }

        let is_variable = self
            .global
            .variable_section_indices
            .contains_key(&symbol.section_index);
        // Handle empty symbol names for global variable sections
        if symbol.name.is_empty() {
            if is_variable {
                self.relocate_global_variable(
                    symbol,
                    instructions,
                    location,
                    explicit_addend,
                    "global variable",
                )?;
                return Ok(true);
            }
            // The address of code, as when a program takes the address of a static function to pass it as
            // a callback. The loader that resolves it writes a function's address into the lddw, so the
            // immediate the file holds, usually 0, is a placeholder: analyzing it as that number would
            // make a test of the address against null prune the branch that runs, and would let the
            // address leave the program as a number. The lddw is marked as loading a function pointer
            // instead: not null, and not a number. Which function it points to is deliberately not
            // resolved. The body of a callback is not analyzed, so a pointer with a known target would let
            // a helper run code that was never checked, where one with an unknown target fails the helper's
            // callback check.
            if self
                .elf
                .sections
                .get(symbol.section_index)
                .is_some_and(Section::is_executable)
                && inst.opcode == INST_OP_LDDW_IMM
                && inst.src_raw() == INST_LD_MODE_IMM
            {
                validate_lddw_pair(instructions, location, "code address")?;
                instructions[location].imm = 0;
                instructions[location + 1].imm = 0;
                self.current.func_address_offsets.insert(location);
                return Ok(true);
            }
            // Any other section symbol, such as a static map referenced through its map section, names
            // data this loader cannot resolve, and leaving the placeholder in place would analyze it as a
            // constant.
            return Ok(false);
        }

        if (inst.opcode & INST_CLS_MASK) != INST_CLS_LD {
            return Ok(false);
        }

        if self
            .global
            .map_section_indices
            .contains(&symbol.section_index)
        {
            let fd = self.relocate_map(symbol.name, symbol_index)?;
            instructions[location].set_src(INST_LD_MODE_MAP_FD);
            instructions[location].imm = fd;
            return Ok(true);
        }

        if is_variable {
            let context = format!("global variable '{}'", symbol.name);
            self.relocate_global_variable(
                symbol,
                instructions,
                location,
                explicit_addend,
                &context,
            )?;
            return Ok(true);
        }

        if symbol.name.starts_with("__config_") {
            instructions[location].imm = 0;
            return Ok(true);
        }

        Ok(false)
    }

    /// Applies a relocation of a local call against an undefined symbol: a kernel function that the
    /// object declares, or a builtin such as memset that the compiler left as a call.
    fn relocate_extern_call(
        &mut self,
        symbol: &SymbolDetails<'_>,
        inst: &mut EbpfInst,
        location: usize,
    ) -> Result<bool, UnmarshalError> {
        match self.ksym_functions.get(symbol.name) {
            Some(Some(resolved)) => {
                if !rewrite_extern_kfunc_call(inst, resolved) {
                    return Err(UnmarshalError(format!(
                        "Invalid kfunc call rewrite for symbol {}: \
                         instruction encoding or resolver output is invalid",
                        symbol.name
                    )));
                }
                return Ok(true);
            }
            Some(None) if symbol.bind != elf::STB_WEAK => return Ok(false),
            _ => {}
        }
        let Some(builtin_id) = self.platform.resolve_builtin_call(symbol.name) else {
            return Ok(false);
        };
        inst.set_src(INST_CALL_STATIC_HELPER);
        inst.imm = builtin_id;
        if builtin_id < 0 {
            self.current.builtin_offsets.insert(location);
        }
        Ok(true)
    }

    // ── Process all relocations for a program ───────────────────────

    /// Applies those of `entries`, the relocations of the section, that fall in the program at
    /// `program_offset`.
    fn process_relocations(
        &mut self,
        instructions: &mut [EbpfInst],
        entries: &[RelocationEntry],
        section_name: &str,
        program_offset: u64,
    ) -> Result<(), UnmarshalError> {
        let elf = self.elf;
        let program = program_offset..program_offset + instructions.len() as u64 * INST_SIZE;
        let mut relocated_slots = BTreeSet::new();
        for entry in entries {
            if !matches!(entry.reloc_type, R_BPF_NONE | R_BPF_64_64 | R_BPF_64_32) {
                return Err(UnmarshalError(format!(
                    "Unsupported relocation type {} in section {section_name}",
                    entry.reloc_type
                )));
            }
            if entry.reloc_type == R_BPF_NONE && entry.symbol_index == 0 {
                continue;
            }
            let symbol = elf.symbols.get(entry.symbol_index).ok_or_else(|| {
                UnmarshalError(format!(
                    "Invalid relocation symbol index {} in section {section_name}",
                    entry.symbol_index
                ))
            })?;
            if !program.contains(&entry.offset) {
                continue;
            }
            let offset = entry.offset - program_offset;
            if !offset.is_multiple_of(INST_SIZE) {
                return Err(UnmarshalError("Unaligned relocation offset".into()));
            }
            let loc = (offset / INST_SIZE) as usize;

            // An entry is resolved against the instruction as the file stores it: a SHT_REL entry keeps its
            // addend in the immediate, which applying a relocation overwrites (in an lddw, with a map fd).
            // So each instruction is relocated at most once: a second entry would take what the first one
            // stored as its addend, one for the second slot of a relocated lddw would replace the offset
            // computed for it, and one for an extern's lddw would retarget a load whose value is already
            // folded.
            let slots = if instructions[loc].opcode == INST_OP_LDDW_IMM {
                2
            } else {
                1
            };
            for slot in loc..loc + slots {
                if !relocated_slots.insert(slot) {
                    return Err(UnmarshalError(format!(
                        "Multiple relocations in section {section_name} at location {slot}"
                    )));
                }
            }

            if !self.try_reloc(
                symbol,
                entry.symbol_index,
                instructions,
                loc,
                entry.explicit_addend,
            )? {
                // The index that the program gets when read_programs appends it.
                let prog_index = self.raw_programs.len();
                self.unresolved_relocations.push(UnresolvedRelocation {
                    prog_index,
                    location: loc,
                    symbol_index: entry.symbol_index,
                });
                self.programs_with_unresolved_relocations.insert(prog_index);
            }
        }
        Ok(())
    }

    // ── Diagnostics ─────────────────────────────────────────────────

    fn describe_control_flow_escape(
        &self,
        section: &Section<'_>,
        program_offset: u64,
        program_name: &str,
        escape: &ControlFlowEscape,
    ) -> String {
        let target = (program_offset / INST_SIZE) as i64 + escape.target;
        let destination = if target < 0 || target >= (section.size / INST_SIZE) as i64 {
            "out of the section".to_string()
        } else {
            self.function_symbols
                .containing(self.elf, section, target as u64 * INST_SIZE)
                .map_or_else(
                    || "into code of no function".to_string(),
                    |function| format!("into function {}", abbreviate_name(function)),
                )
        };
        format!(
            "Function {} in section {} {} {destination} at instruction {}",
            abbreviate_name(program_name),
            abbreviate_name(&section.name),
            if escape.is_jump {
                "jumps"
            } else {
                "falls through"
            },
            escape.pc
        )
    }

    fn unresolved_relocation_message(&self, unresolved: &UnresolvedRelocation) -> String {
        let symbol_name = self.elf.symbols[unresolved.symbol_index].name;
        format!(
            "Unresolved external symbol {} in section {} at location {}",
            if symbol_name.is_empty() {
                "<anonymous>".to_string()
            } else {
                abbreviate_name(symbol_name)
            },
            abbreviate_name(&self.raw_programs[unresolved.prog_index].section_name),
            unresolved.location
        )
    }

    /// What to say about the unresolved relocations of each section. Every unresolved relocation fails the
    /// load of its section, however many there are; only the first few of each section are reported.
    fn unresolved_symbol_errors(&self) -> BTreeMap<String, SectionError> {
        let mut count_by_section: BTreeMap<&str, usize> = BTreeMap::new();
        let mut errors: BTreeMap<String, SectionError> = BTreeMap::new();
        for unresolved in &self.unresolved_relocations {
            let section = &self.raw_programs[unresolved.prog_index].section_name;
            let count = count_by_section.entry(section).or_default();
            *count += 1;
            if *count <= MAX_REPORTED_UNRESOLVED_RELOCATIONS {
                errors
                    .entry(section.clone())
                    .or_insert_with(|| SectionError {
                        reason: "Unresolved symbols found.".into(),
                        diagnostics: Vec::new(),
                    })
                    .diagnostics
                    .push(self.unresolved_relocation_message(unresolved));
            }
        }
        for (section, count) in count_by_section {
            if count > MAX_REPORTED_UNRESOLVED_RELOCATIONS {
                errors
                    .get_mut(section)
                    .expect("the first unresolved relocation is reported")
                    .diagnostics
                    .push(format!(
                        "... and {} more unresolved symbols",
                        count - MAX_REPORTED_UNRESOLVED_RELOCATIONS
                    ));
            }
        }
        errors
    }

    // ── Main read loop ──────────────────────────────────────────────

    /// Reads the function at `offset` of a section into `raw_programs`, relocated but not linked, and
    /// returns the offset where the next one starts.
    fn read_program(
        &mut self,
        section: &Section<'_>,
        code: &[u8],
        offset: u64,
        relocations: &[RelocationEntry],
        local_call_targets: &BTreeSet<usize>,
        section_info: &ProgramInfo,
    ) -> Result<u64, UnmarshalError> {
        self.current = CurrentProgram::default();
        let prog_index = self.raw_programs.len();
        // A program is the code from its FUNC symbol to the end that the symbol declares, or else to the
        // next one, so that the programs of a section do not overlap. Control may leave it only by exit or
        // by a call: a callee is appended to the program on linking, and other code it would run into is
        // not. Code that belongs to no function is skipped: nothing can reach it.
        let extent = self
            .function_symbols
            .program_extent(self.elf, section, offset)?;
        let end = offset + extent.size;
        let mut instructions = bytes_to_instructions(&code[offset as usize..end as usize])?;
        if let Some(escape) = find_control_flow_escape(&instructions) {
            let reason = self.describe_control_flow_escape(section, offset, &extent.name, &escape);
            self.unloadable_programs.insert(prog_index, reason);
        } else {
            self.current.jump_targets = collect_jump_targets(&instructions)?;
            // A local call from another function may enter this one anywhere (`FunctionRelocation::resolved`),
            // so what it lands on is as much a jump target as the target of a jump in this program.
            let start = (offset / INST_SIZE) as usize;
            self.current.jump_targets.extend(
                local_call_targets
                    .range(start..start + instructions.len())
                    .map(|target| target - start),
            );
        }
        // Before relocations are applied: after them, a map load that this reader bound to a map of the
        // object looks the same as one the file came with.
        if let Some(pc) = find_literal_map_load(&instructions) {
            self.unloadable_programs
                .entry(prog_index)
                .or_insert_with(|| {
                    format!(
                        "Function {} in section {} loads a map by a literal fd or index at instruction \
                         {pc}: it names a map of the loading process, not one of this object",
                        abbreviate_name(&extent.name),
                        abbreviate_name(&section.name)
                    )
                });
        }
        self.process_relocations(&mut instructions, relocations, &section.name, offset)?;
        self.enqueue_synthetic_local_calls(&instructions, section, offset)?;

        let current = std::mem::take(&mut self.current);
        self.raw_program_index.insert(
            SectionOffset {
                section_index: section.index,
                offset,
            },
            prog_index,
        );
        self.raw_programs.push(RawProgram {
            filename: self.path.to_string(),
            section_name: section.name.to_string(),
            insn_off: narrow(offset)?,
            function_name: extent.name,
            prog: instructions,
            info: ProgramInfo {
                builtin_call_offsets: current.builtin_offsets,
                extern_address_offsets: current.extern_address_offsets,
                func_address_offsets: current.func_address_offsets,
                ..section_info.clone()
            },
            core_relocation_count: 0,
        });
        Ok(end + extent.unowned)
    }

    /// Reads every function of the object into `raw_programs`, relocated but not linked.
    fn read_unlinked_programs(&mut self) -> Result<(), UnmarshalError> {
        let elf = self.elf;
        self.ksym_functions = resolve_ksym_functions(elf, self.platform)?;
        let relocation_sections = collect_relocation_sections(elf)?;

        // .BTF.ext attributes CO-RE relocations and line info to a section by name alone, so two program
        // sections sharing a name cannot be told apart there.
        let mut section_names = BTreeSet::new();
        for (section, code) in elf.executable_sections() {
            if !section_names.insert(&*section.name) {
                return Err(UnmarshalError(format!(
                    "Duplicate executable section name {}",
                    abbreviate_name(&section.name)
                )));
            }
            let section_info = ProgramInfo {
                map_descriptors: self.global.map_descriptors.clone(),
                program_type: self.platform.get_program_type(&section.name, self.path),
                supported_conformance_groups: self.platform.supported_conformance_groups(),
                runs_ctx_access_as_written: self.platform.runs_ctx_access_as_written(),
                ..Default::default()
            };
            // Collected over the whole section before any program is rewritten, as the caller may follow
            // its callee.
            let local_call_targets = collect_local_call_targets(&bytes_to_instructions(code)?);
            let relocations = match relocation_sections.get(&section.index) {
                Some(&index) => read_relocation_entries(elf, &elf.sections[index], &section.name)?,
                None => Vec::new(),
            };
            let mut offset = 0;
            while offset < section.size {
                offset = self.read_program(
                    section,
                    code,
                    offset,
                    &relocations,
                    &local_call_targets,
                    &section_info,
                )?;
            }
        }
        Ok(())
    }

    fn apply_core_relocations(&mut self) -> Result<(), UnmarshalError> {
        let Some(btf) = self.elf.section_by_name(".BTF").and_then(|s| s.data) else {
            return Ok(());
        };
        core_reloc::process_core_relocations(self.elf, btf, &mut self.raw_programs)
            .map_err(|e| e.context("Unsupported or invalid CO-RE/BTF relocation data"))
    }

    fn update_line_info(&mut self) -> Result<(), UnmarshalError> {
        let contents = |name| self.elf.section_by_name(name).and_then(|s| s.data);
        if self.options.verbosity_opts.print_line_info
            && let (Some(btf), Some(btf_ext)) = (contents(".BTF"), contents(".BTF.ext"))
        {
            update_line_info(&mut self.raw_programs, btf, btf_ext)
                .map_err(|e| e.context("Unsupported or invalid BTF line info"))?;
        }
        Ok(())
    }

    /// Replaces `raw_programs` by the linked programs of the sections that `keep` selects. Only those are
    /// linked: linking copies every callee into each of its callers, so it costs more than all the
    /// unlinked programs together. A program that cannot be linked is left out, and reported to `on_error`
    /// with its section.
    fn link_programs(
        &mut self,
        keep: impl Fn(&str) -> bool,
        mut on_error: impl FnMut(&str, String) -> Result<(), UnmarshalError>,
    ) -> Result<(), UnmarshalError> {
        self.resolve_function_relocation_targets()?;
        let mut linked_programs = Vec::new();
        for (index, unlinked) in self.raw_programs.iter().enumerate() {
            if !keep(&unlinked.section_name) {
                continue;
            }
            let mut program = unlinked.clone();
            let error = match self.unloadable_programs.get(&index) {
                Some(reason) => Some(reason.clone()),
                None => self.append_subprograms(&mut program, index)?,
            };
            match error {
                Some(reason) => on_error(&program.section_name, reason)?,
                None => linked_programs.push(program),
            }
        }
        self.raw_programs = linked_programs;
        Ok(())
    }

    /// Reads every executable section and keeps the programs of `desired_section` (all of them when it is
    /// empty); an error that would fail the load of that section is returned.
    pub fn read_programs(&mut self, desired_section: &str) -> Result<(), UnmarshalError> {
        let keep = |section: &str| desired_section.is_empty() || section == desired_section;
        self.read_unlinked_programs()?;
        self.apply_core_relocations()?;
        let mut unresolved = self.unresolved_symbol_errors();
        unresolved.retain(|section, _| keep(section));
        for message in unresolved.values().flat_map(|error| &error.diagnostics) {
            eprintln!("{message}");
        }
        if !unresolved.is_empty() {
            return Err(UnmarshalError("Unresolved symbols found.".into()));
        }
        self.update_line_info()?;
        // The programs kept are returned, so each must be fully linked.
        self.link_programs(keep, |_, reason| Err(UnmarshalError(reason)))?;
        if self.raw_programs.is_empty() {
            return Err(UnmarshalError(
                if desired_section.is_empty() {
                    "No executable sections"
                } else {
                    "Section not found"
                }
                .into(),
            ));
        }
        Ok(())
    }

    /// Like `read_programs` for each section in turn, but in a single pass: keeps the programs of every
    /// section, and records the errors local to one section in `section_errors` instead of returning them.
    /// Errors that fail the whole file are still returned.
    pub fn read_all_programs(&mut self) -> Result<(), UnmarshalError> {
        self.read_unlinked_programs()?;
        self.apply_core_relocations()?;
        self.section_errors = self.unresolved_symbol_errors();
        self.update_line_info()?;
        let mut section_errors = std::mem::take(&mut self.section_errors);
        let linked = self.link_programs(
            |_| true,
            |section, reason| {
                section_errors
                    .entry(section.to_string())
                    .or_insert(SectionError {
                        reason,
                        diagnostics: Vec::new(),
                    });
                Ok(())
            },
        );
        self.section_errors = section_errors;
        linked
    }
}
