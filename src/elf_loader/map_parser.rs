// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Reading the maps and the global variables that an ELF object defines, and its line information.
//!
//! Ports `src/io/elf_map_parser.cpp`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use object::elf;

use super::elf_file::{Elf, Section, SymbolDetails};
use super::{UnmarshalError, narrow};
use crate::btf::type_data::BtfTypeData;
use crate::btf::{BtfKind, BtfKindIndex};
use crate::platform::EbpfPlatform;
use crate::spec::config::EbpfVerifierOptions;
use crate::spec::type_descriptors::{
    BtfLineInfo, EbpfMapAccess, EbpfMapDescriptor, NO_INNER_MAP_FD, RawProgram,
    mock_map_fds_by_type,
};
use crate::spec::vm_isa::EbpfInst;

/// Symbol table index of a map symbol -> index of its descriptor in `ElfGlobalData::map_descriptors`.
/// Keyed by the identity of the symbol a relocation refers to, not by its name: ELF symbol names need
/// not be unique.
type MapOffsets = BTreeMap<usize, usize>;

/// What the programs of an object share: its maps and its global variables.
#[derive(Default)]
pub(super) struct ElfGlobalData {
    pub map_section_indices: BTreeSet<usize>,
    pub map_descriptors: Arc<Vec<EbpfMapDescriptor>>,
    pub map_offsets: MapOffsets,
    /// Global variable section index -> index of its implicit descriptor in `map_descriptors` (keyed by
    /// section index for the same reason: section names need not be unique either).
    pub variable_section_indices: BTreeMap<usize, usize>,
}

/// Map type recorded for the implicit single-entry map that backs a global variable section
/// (.data/.rodata/.bss). Loaders create these as array maps (BPF_MAP_TYPE_ARRAY), and the descriptor
/// must say so: type 0 means "unknown", which exempts the map from the helpers' map-type restrictions.
const GLOBAL_VARIABLE_MAP_TYPE: u32 = 2;

pub(super) fn is_map_section(name: &str) -> bool {
    name == "maps" || name == ".maps" || name.starts_with("maps/") || name.starts_with(".maps/")
}

pub(super) fn is_global_section(name: &str) -> bool {
    name == ".data"
        || name == ".rodata"
        || name == ".bss"
        || name.starts_with(".data.")
        || name.starts_with(".rodata.")
        || name.starts_with(".bss.")
}

/// What the map_flags of a map definition (BPF_F_RDONLY_PROG, BPF_F_WRONLY_PROG) let the program do
/// with its values.
pub(crate) fn map_flags_to_program_access(map_flags: u32) -> Result<EbpfMapAccess, UnmarshalError> {
    const RDONLY_PROG: u32 = 1 << 7; // BPF_F_RDONLY_PROG
    const WRONLY_PROG: u32 = 1 << 8; // BPF_F_WRONLY_PROG
    match map_flags & (RDONLY_PROG | WRONLY_PROG) {
        0 => Ok(EbpfMapAccess::ReadWrite),
        RDONLY_PROG => Ok(EbpfMapAccess::ReadOnly),
        WRONLY_PROG => Ok(EbpfMapAccess::WriteOnly),
        _ => Err(UnmarshalError(
            "map is both read-only and write-only for the program".into(),
        )),
    }
}

/// Loaders create the map behind .rodata and .rodata.* read-only for the program (BPF_F_RDONLY_PROG).
fn global_section_access(name: &str) -> EbpfMapAccess {
    if name == ".rodata" || name.starts_with(".rodata.") {
        EbpfMapAccess::ReadOnly
    } else {
        EbpfMapAccess::ReadWrite
    }
}

/// The value of the map_flags member of a BTF-defined map, which the parsed definition does not hold.
/// `__uint(map_flags, v)` declares it as `int (*map_flags)[v]`.
fn btf_map_flags(btf_data: &BtfTypeData, map_struct_id: u32) -> Result<u32, UnmarshalError> {
    if let BtfKind::Struct { members, .. } = btf_data.get_struct(map_struct_id)? {
        for member in members {
            if member.name.as_deref() == Some("map_flags") {
                let array_id = btf_data.dereference_pointer(member.type_id)?;
                if let BtfKind::Array {
                    count_of_elements, ..
                } = btf_data.get_array(array_id)?
                {
                    return Ok(*count_of_elements);
                }
            }
        }
    }
    Ok(0)
}

/// Add implicit map descriptors for global variable sections.
fn add_global_variable_maps(
    elf: &Elf<'_>,
    map_descriptors: &mut Vec<EbpfMapDescriptor>,
) -> Result<BTreeMap<usize, usize>, UnmarshalError> {
    let mut variable_section_indices = BTreeMap::new();
    for section in &elf.sections {
        if !is_global_section(&section.name)
            || !matches!(section.sh_type, elf::SHT_NOBITS | elf::SHT_PROGBITS)
            || section.size == 0
        {
            continue;
        }
        variable_section_indices.insert(section.index, map_descriptors.len());
        map_descriptors.push(EbpfMapDescriptor {
            original_fd: narrow(map_descriptors.len() + 1)?,
            map_type: GLOBAL_VARIABLE_MAP_TYPE,
            key_size: size_of::<u32>() as u32,
            value_size: narrow(section.size)?,
            max_entries: 1,
            inner_map_fd: NO_INNER_MAP_FD,
            name: section.name.to_string(),
            is_inner_map_template: false,
            program_access: global_section_access(&section.name),
        });
    }
    Ok(variable_section_indices)
}

/// Bind the symbols of the BTF-defined map section to the map descriptors parsed from BTF.
///
/// BTF identifies a map by name, whereas a relocation identifies it by symbol, and a loader binds that
/// symbol by its offset in the section. Neither BTF map names nor ELF symbol names need be unique, so a
/// symbol is bound only when its name designates exactly one descriptor and exactly one offset, and no
/// other map name shares that offset. An unbound symbol makes a relocation against it fail instead of
/// verifying against one of the candidates.
fn bind_btf_map_symbols(
    map_descriptors: &[EbpfMapDescriptor],
    maps_section_index: usize,
    elf: &Elf<'_>,
) -> MapOffsets {
    // Descriptor index by map name; None when several descriptors share the name.
    let mut descriptor_by_name: BTreeMap<&str, Option<usize>> = BTreeMap::new();
    for (i, desc) in map_descriptors.iter().enumerate() {
        descriptor_by_name
            .entry(&desc.name)
            .and_modify(|index| *index = None)
            .or_insert(Some(i));
    }

    let map_symbols: Vec<(usize, &SymbolDetails<'_>)> = elf
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, symbol)| {
            symbol.section_index == maps_section_index
                && !symbol.name.is_empty()
                && descriptor_by_name.contains_key(symbol.name)
        })
        .collect();
    let mut offsets_of_name: BTreeMap<&str, BTreeSet<u64>> = BTreeMap::new();
    let mut names_at_offset: BTreeMap<u64, BTreeSet<&str>> = BTreeMap::new();
    for (_, symbol) in &map_symbols {
        offsets_of_name
            .entry(symbol.name)
            .or_default()
            .insert(symbol.value);
        names_at_offset
            .entry(symbol.value)
            .or_default()
            .insert(symbol.name);
    }

    map_symbols
        .iter()
        .filter(|(_, symbol)| {
            offsets_of_name[symbol.name].len() == 1 && names_at_offset[&symbol.value].len() == 1
        })
        .filter_map(|(index, symbol)| Some((*index, descriptor_by_name[symbol.name]?)))
        .collect()
}

/// The maps that the .maps DATASEC of the BTF defines. `original_fd` and `inner_map_fd` hold BTF type
/// ids, to be replaced by `assign_pseudo_fds`.
fn read_btf_maps(btf_data: &BtfTypeData) -> Result<Vec<EbpfMapDescriptor>, UnmarshalError> {
    let mut map_descriptors = Vec::new();
    for map in crate::btf::map::parse_btf_map_section(btf_data)? {
        // The BTF module, like libbtf, also synthesizes one definition per .bss/.data/.rodata DATASEC
        // (marked by using the DATASEC itself as type_id), sized from BTF alone. Those sections are
        // described from the ELF section headers by `add_global_variable_maps`; publishing this copy
        // too would let a by-index map load bound global data by whatever size the BTF claims.
        if btf_data.get_kind_index(map.type_id)? == BtfKindIndex::DataSection {
            continue;
        }
        map_descriptors.push(EbpfMapDescriptor {
            original_fd: narrow(map.type_id)?,
            map_type: map.map_type,
            key_size: map.key_size,
            value_size: map.value_size,
            max_entries: map.max_entries,
            inner_map_fd: if map.inner_map_type_id == 0 {
                NO_INNER_MAP_FD
            } else {
                narrow(map.inner_map_type_id)?
            },
            name: map.name,
            is_inner_map_template: false,
            program_access: map_flags_to_program_access(btf_map_flags(btf_data, map.type_id)?)?,
        });
    }
    Ok(map_descriptors)
}

/// Replace the BTF type ids in the descriptors by pseudo file descriptors. Every descriptor gets its
/// own, so several maps declared with one type (e.g. `outer_map_t a, b;`) stay distinct maps in the
/// analysis. An inner map is the first one declared with the type that the outer map names.
fn assign_pseudo_fds(map_descriptors: &mut [EbpfMapDescriptor]) -> Result<(), UnmarshalError> {
    let map_types: Vec<u32> = map_descriptors.iter().map(|desc| desc.map_type).collect();
    let pseudo_fds = mock_map_fds_by_type(&map_types, 1);
    let mut type_id_to_fd: BTreeMap<i32, i32> = BTreeMap::new();
    for (desc, &fd) in map_descriptors.iter().zip(&pseudo_fds) {
        type_id_to_fd.entry(desc.original_fd).or_insert(fd);
    }
    for (desc, &fd) in map_descriptors.iter_mut().zip(&pseudo_fds) {
        desc.original_fd = fd;
        if desc.inner_map_fd != NO_INNER_MAP_FD {
            desc.inner_map_fd = *type_id_to_fd.get(&desc.inner_map_fd).ok_or_else(|| {
                UnmarshalError(format!(
                    "Unknown inner map type ID in BTF: {}",
                    desc.inner_map_fd
                ))
            })?;
        }
    }
    Ok(())
}

/// Parse BTF-defined maps from the `.BTF` section.
fn parse_btf_section(
    elf: &Elf<'_>,
    btf_section: &Section<'_>,
) -> Result<ElfGlobalData, UnmarshalError> {
    let btf_data = BtfTypeData::new(btf_section.data.unwrap_or_default())
        .map_err(|e| e.context("Unsupported or invalid BTF data"))?;
    let mut map_descriptors = read_btf_maps(&btf_data)
        .map_err(|e| e.context("Unsupported or invalid BTF map metadata"))?;
    assign_pseudo_fds(&mut map_descriptors)?;

    let mut global = ElfGlobalData::default();
    if let Some(maps_section) = elf.section_by_name(".maps") {
        global.map_section_indices.insert(maps_section.index);
        global.map_offsets = bind_btf_map_symbols(&map_descriptors, maps_section.index, elf);
    }
    global.variable_section_indices = add_global_variable_maps(elf, &mut map_descriptors)?;
    global.map_descriptors = Arc::new(map_descriptors);
    Ok(global)
}

/// The size of the records of a legacy maps section, given the symbols that define its maps.
///
/// Such a section is an array of records. Each record is one map, and one symbol at its first byte
/// gives the map its name. Nothing in the object states the record size. The loaders that read these
/// sections (iproute2, and libbpf before 1.0) divide the size of the section by the number of its map
/// symbols, and so does this function.
///
/// The platform derives the layout of a record from its size, and the layout decides what the fields
/// mean (which word names an inner map, for one). So the size returned here must be the one the loader
/// will compute, and the function refuses a section about which loaders could disagree:
///  - Every symbol is a global symbol of type OBJECT or NOTYPE. iproute2 counts only those, so with any
///    other symbol in the section it would divide by a smaller number and read longer records.
///  - There is exactly one symbol at the start of each record. Then the symbols, not just their number,
///    say where the records are.
///  - A symbol that states a size states the record size. Compilers give every map symbol the size of
///    its struct, though old ones leave it 0.
fn legacy_map_record_size(
    section_name: &str,
    section_size: usize,
    map_symbols: &[(usize, &SymbolDetails<'_>)],
) -> Result<usize, UnmarshalError> {
    let malformed = |why: String| {
        Err(UnmarshalError(format!(
            "Malformed legacy maps section {section_name}: {why}"
        )))
    };
    for (_, symbol) in map_symbols {
        if symbol.bind != elf::STB_GLOBAL
            || !matches!(symbol.sym_type, elf::STT_OBJECT | elf::STT_NOTYPE)
        {
            return malformed(format!("symbol '{}' is not a global object", symbol.name));
        }
    }

    let map_count = map_symbols.len();
    if section_size == 0 || !section_size.is_multiple_of(map_count) {
        return malformed(format!(
            "{section_size} bytes do not divide into the records of {map_count} map symbols"
        ));
    }
    let record_size = section_size / map_count;
    // A record has at least type, key_size, value_size and max_entries, and is made of 32-bit words.
    if record_size < 4 * size_of::<u32>() || !record_size.is_multiple_of(size_of::<u32>()) {
        return malformed(format!("a record of {record_size} bytes is not a map"));
    }

    let mut has_symbol = vec![false; map_count];
    for (_, symbol) in map_symbols {
        if symbol.size != 0 && symbol.size != record_size as u64 {
            return malformed(format!(
                "map symbols disagree on the record size ({} has {} bytes, the records have \
                 {record_size})",
                symbol.name, symbol.size
            ));
        }
        if !symbol.value.is_multiple_of(record_size as u64) || symbol.value >= section_size as u64 {
            return malformed(format!(
                "symbol '{}' is not at the start of a record of {record_size} bytes",
                symbol.name
            ));
        }
        let record = symbol.value as usize / record_size;
        if std::mem::replace(&mut has_symbol[record], true) {
            return malformed(format!(
                "symbol '{}' shares its record with another symbol",
                symbol.name
            ));
        }
    }
    // As many symbols as records, each at a record of its own: every record has one.
    Ok(record_size)
}

/// Parse legacy map sections ("maps", "maps/*").
fn parse_map_sections(
    elf: &Elf<'_>,
    platform: &mut dyn EbpfPlatform,
    options: &EbpfVerifierOptions,
) -> Result<ElfGlobalData, UnmarshalError> {
    let mut global = ElfGlobalData::default();
    let mut map_descriptors: Vec<EbpfMapDescriptor> = Vec::new();
    // The descriptor that each map symbol names.
    let mut named: Vec<(usize, usize)> = Vec::new();

    // The symbols that define the maps of each section: all its symbols but the section symbol.
    let mut symbols_of_section: BTreeMap<usize, Vec<(usize, &SymbolDetails<'_>)>> = BTreeMap::new();
    for (index, symbol) in elf.symbols.iter().enumerate() {
        if symbol.sym_type != elf::STT_SECTION {
            symbols_of_section
                .entry(symbol.section_index)
                .or_default()
                .push((index, symbol));
        }
    }

    for section in elf.sections.iter().filter(|s| is_map_section(&s.name)) {
        global.map_section_indices.insert(section.index);
        let Some(map_symbols) = symbols_of_section.get(&section.index) else {
            continue;
        };
        let data = section.data.ok_or_else(|| {
            UnmarshalError(format!("Malformed legacy maps section: {}", section.name))
        })?;

        let record_size = legacy_map_record_size(&section.name, data.len(), map_symbols)?;
        let base_index = map_descriptors.len();
        // The records fill the section exactly, so the platform reads no byte outside it.
        platform.parse_maps_section(
            &mut map_descriptors,
            data,
            record_size,
            map_symbols.len(),
            options,
        )?;
        for (index, symbol) in map_symbols {
            if !symbol.name.is_empty() {
                named.push((*index, base_index + symbol.value as usize / record_size));
            }
        }
    }

    platform.resolve_inner_map_references(&mut map_descriptors)?;

    for (symbol_index, descriptor_index) in named {
        let name = elf.symbols[symbol_index].name;
        let desc = map_descriptors.get_mut(descriptor_index).ok_or_else(|| {
            UnmarshalError(format!("Legacy map symbol index out of range for: {name}"))
        })?;
        desc.name = name.to_string();
        global.map_offsets.insert(symbol_index, descriptor_index);
    }

    global.variable_section_indices = add_global_variable_maps(elf, &mut map_descriptors)?;
    global.map_descriptors = Arc::new(map_descriptors);
    Ok(global)
}

fn create_global_variable_maps(elf: &Elf<'_>) -> Result<ElfGlobalData, UnmarshalError> {
    let mut map_descriptors = Vec::new();
    let variable_section_indices = add_global_variable_maps(elf, &mut map_descriptors)?;
    Ok(ElfGlobalData {
        map_descriptors: Arc::new(map_descriptors),
        variable_section_indices,
        ..Default::default()
    })
}

pub(super) fn extract_global_data(
    elf: &Elf<'_>,
    platform: &mut dyn EbpfPlatform,
    options: &EbpfVerifierOptions,
) -> Result<ElfGlobalData, UnmarshalError> {
    let btf_section = elf.section_by_name(".BTF");
    let mut global = match btf_section {
        // BTF-defined maps are described only by the .BTF section; the bytes of .maps are the (normally
        // zero-initialized) storage of the map variables, not bpf_map_def records. If the BTF map
        // definitions can't be decoded there is no trustworthy descriptor to verify against, so the
        // error must reach the caller rather than falling back to reading the object-controlled .maps
        // bytes as legacy records.
        Some(btf) if elf.section_by_name(".maps").is_some() => parse_btf_section(elf, btf)?,
        _ if elf.sections.iter().any(|s| is_map_section(&s.name)) => {
            parse_map_sections(elf, platform, options)?
        }
        Some(btf) => parse_btf_section(elf, btf)?,
        None => create_global_variable_maps(elf)?,
    };

    // Mark descriptors that serve only as inner map templates. At runtime the actual inner map can be
    // any map with matching structure, not necessarily the template defined in the ELF.
    let inner_map_fds: BTreeSet<i32> = global
        .map_descriptors
        .iter()
        .map(|desc| desc.inner_map_fd)
        .filter(|&fd| fd != NO_INNER_MAP_FD)
        .collect();
    for desc in Arc::make_mut(&mut global.map_descriptors) {
        if inner_map_fds.contains(&desc.original_fd) {
            desc.is_inner_map_template = true;
        }
    }
    Ok(global)
}

/// Update line info for all programs from BTF/BTF.ext data.
pub(super) fn update_line_info(
    raw_programs: &mut [RawProgram],
    btf_data: &[u8],
    btf_ext_data: &[u8],
) -> Result<(), UnmarshalError> {
    let records = crate::btf::parse::parse_line_information(btf_data, btf_ext_data)?;
    let mut programs_by_section: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, program) in raw_programs.iter().enumerate() {
        programs_by_section
            .entry(program.section_name.clone())
            .or_default()
            .push(index);
    }

    for record in &records {
        for &index in programs_by_section
            .get(&record.section)
            .into_iter()
            .flatten()
        {
            let program = &mut raw_programs[index];
            let Some(byte_offset) = record.instruction_offset.checked_sub(program.insn_off) else {
                continue;
            };
            let inst_index = byte_offset as usize / size_of::<EbpfInst>();
            if inst_index < program.prog.len() {
                program.info.line_info.insert(
                    inst_index,
                    BtfLineInfo {
                        file_name: record.file_name.clone(),
                        source_line: record.source.clone(),
                        line_number: record.line_number,
                        column_number: record.column_number,
                    },
                );
            }
        }
    }

    // Fill forward: for each instruction without line info, copy from the last known entry
    for program in raw_programs.iter_mut() {
        let mut last: Option<BtfLineInfo> = None;
        for i in 0..program.prog.len() {
            if let Some(info) = program.info.line_info.get(&i) {
                if info.line_number != 0 {
                    last = Some(info.clone());
                }
            } else if let Some(last_info) = &last {
                program.info.line_info.insert(i, last_info.clone());
            }
        }
    }
    Ok(())
}
