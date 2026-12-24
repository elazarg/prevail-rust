// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Reading and validating the metadata of an ELF object: its section headers, section names and
//! symbol table.
//!
//! Ports the file-level part of `src/io/elf_reader.cpp` (`load_elf()`,
//! `read_and_validate_symbol_section()` and what they use of ELFIO).

use std::borrow::Cow;

use object::LittleEndian;
use object::elf;
use object::read::ReadRef;

use super::UnmarshalError;

type FileHeader = elf::FileHeader64<LittleEndian>;
type SectionHeader = elf::SectionHeader64<LittleEndian>;
type Symbol = elf::Sym64<LittleEndian>;

pub(super) const ENDIAN: LittleEndian = LittleEndian;

/// No name of a section or of a symbol may be longer than this.
///
/// A name is stored in the file once, in a string table, and any number of section headers, symbols
/// and relocation entries may designate it. The loader copies it for many of them: per program, per
/// map symbol, per relocation that is applied. With names of any length, a file of N entries that
/// share one name of length L costs N x L, which grows as the square of the file size. With names of
/// at most this length the cost grows with N.
///
/// The limit is generous: it is PATH_MAX, since a section name may hold a path (uprobe sections do).
/// The longest name among the sample objects has 52 bytes.
pub(super) const MAX_ELF_NAME_LENGTH: usize = 4096;

pub(super) struct Section<'data> {
    pub index: usize,
    pub name: Cow<'data, str>,
    pub sh_type: u32,
    pub flags: u64,
    pub size: u64,
    pub link: usize,
    pub info: u32,
    pub entry_size: u64,
    /// `None` for a section that occupies no bytes of the file (`SHT_NULL`, `SHT_NOBITS`).
    pub data: Option<&'data [u8]>,
}

impl Section<'_> {
    pub fn is_executable(&self) -> bool {
        self.flags & u64::from(elf::SHF_EXECINSTR) != 0
    }
}

pub(super) struct SymbolDetails<'data> {
    pub name: &'data str,
    pub value: u64,
    pub size: u64,
    pub bind: u8,
    pub sym_type: u8,
    pub section_index: usize,
}

/// An ELF object whose headers, names and section ranges have been checked.
pub(super) struct Elf<'data> {
    /// Every section header, by index: that of the null section comes first.
    pub sections: Vec<Section<'data>>,
    pub symbols: Vec<SymbolDetails<'data>>,
}

/// The name at `offset` of a string table. Empty where the table holds no name there: the offset is
/// out of the table, or no null byte ends the name.
fn name_at(strings: &[u8], offset: u32) -> &[u8] {
    let tail = strings.get(offset as usize..).unwrap_or_default();
    match tail.iter().position(|&byte| byte == 0) {
        Some(length) => &tail[..length],
        None => &[],
    }
}

/// Whether the name at `offset` of a string table is longer than `MAX_ELF_NAME_LENGTH`. The name ends
/// at the next null byte. One that runs to the end of the table without a null byte counts by the
/// bytes it has: it is read as no name, but looking for its end costs its length on every read.
fn is_overlong_name(strings: &[u8], offset: u32) -> bool {
    strings
        .get(offset as usize..)
        .and_then(|tail| tail.get(..=MAX_ELF_NAME_LENGTH))
        .is_some_and(|head| !head.contains(&0))
}

/// The bytes that hold the names of the sections: the contents of the section `e_shstrndx`
/// designates. Empty where there are none: the index names no section, or a section without
/// contents, or one whose range does not lie within the file.
fn section_name_table<'data>(
    data: &'data [u8],
    header: &FileHeader,
    section_headers: &[SectionHeader],
) -> &'data [u8] {
    let index = header.e_shstrndx.get(ENDIAN);
    if index == elf::SHN_UNDEF {
        return &[];
    }
    section_headers
        .get(usize::from(index))
        .and_then(|section| section_contents(data, section))
        .unwrap_or_default()
}

fn occupies_file(header: &SectionHeader) -> bool {
    !matches!(header.sh_type.get(ENDIAN), elf::SHT_NULL | elf::SHT_NOBITS)
}

/// The bytes of the file that a section header names, or `None` if they do not lie within the file.
fn file_range<'data>(data: &'data [u8], header: &SectionHeader) -> Option<&'data [u8]> {
    let offset = header.sh_offset.get(ENDIAN);
    data.read_bytes_at(offset, header.sh_size.get(ENDIAN)).ok()
}

/// The contents of a section, or `None` if it has none or its range does not lie within the file.
fn section_contents<'data>(data: &'data [u8], header: &SectionHeader) -> Option<&'data [u8]> {
    if occupies_file(header) {
        file_range(data, header)
    } else {
        None
    }
}

/// The section header table. Checks its extent and the names it refers to, and bounds what the
/// sections hold together, before anything is read from them.
fn read_section_headers<'data>(
    data: &'data [u8],
    path: &str,
    header: &FileHeader,
) -> Result<&'data [SectionHeader], UnmarshalError> {
    // Relocatable BPF objects have no program headers, and segments are never consulted.
    if header.e_phnum.get(ENDIAN) != 0 {
        return Err(UnmarshalError(format!(
            "ELF file {path} has program headers: expected a relocatable object"
        )));
    }
    let table_offset = header.e_shoff.get(ENDIAN);
    // The extended section count, kept in the header of the null section when e_shnum is zero, is not
    // supported: such an object is read as one without sections.
    let count = usize::from(header.e_shnum.get(ENDIAN));
    if count == 0 {
        return Ok(&[]);
    }
    if usize::from(header.e_shentsize.get(ENDIAN)) != size_of::<SectionHeader>() {
        return Err(UnmarshalError(format!(
            "ELF section header table in {path} has invalid entry size"
        )));
    }
    let section_headers = data
        .read_slice_at::<SectionHeader>(table_offset, count)
        .map_err(|()| {
            UnmarshalError(format!(
                "ELF section header table in {path} is out of bounds"
            ))
        })?;

    // Sections of a well-formed object do not share file bytes, so together they cannot exceed the
    // file size. Without this, the sections of an object could all cover the same bytes, and reading
    // each of them would cost (number of sections) x (file size).
    let section_names = section_name_table(data, header, section_headers);
    let mut remaining = data.len() as u64;
    for section in section_headers {
        if is_overlong_name(section_names, section.sh_name.get(ENDIAN)) {
            return Err(UnmarshalError(format!(
                "ELF file {path} has a section name longer than {MAX_ELF_NAME_LENGTH} bytes"
            )));
        }
        if occupies_file(section) {
            remaining = remaining
                .checked_sub(section.sh_size.get(ENDIAN))
                .ok_or_else(|| {
                    UnmarshalError(format!("ELF sections in {path} exceed the file size"))
                })?;
        }
    }
    Ok(section_headers)
}

/// Checks the sections that the loader finds by their name: .BTF, .BTF.ext and .maps. Every use of
/// `Elf::section_by_name` has one of these names, and relies on this check.
///
/// ELF does not require section names to be unique, and a lookup by name has to pick one section.
/// Loaders pick differently: some take the first section of that name, and libbpf walks the section
/// table and keeps the last. The sizes of the maps come from .BTF, and the CO-RE records that rewrite
/// instructions from .BTF.ext. With two such sections, the program verified here and the program a
/// loader runs could be given different maps or different instructions. So an object that repeats one
/// of the names is refused, and each lookup has one answer whatever a loader's rule is.
///
/// libbpf also refuses an object whose .BTF or .BTF.ext is not SHT_PROGBITS, and so does this
/// function. (It skips sections of some other types before it looks at their names, so a section of
/// such a type is not the BTF it reads.) The loader uses .maps only for its index, to tell which
/// symbols are maps.
fn validate_sections_found_by_name(
    sections: &[Section<'_>],
    path: &str,
) -> Result<(), UnmarshalError> {
    for (name, must_be_progbits) in [(".BTF", true), (".BTF.ext", true), (".maps", false)] {
        let mut named = sections.iter().filter(|section| section.name == name);
        let Some(section) = named.next() else {
            continue;
        };
        if must_be_progbits && section.sh_type != elf::SHT_PROGBITS {
            return Err(UnmarshalError(format!(
                "Section {name} of ELF file {path} is not of type SHT_PROGBITS"
            )));
        }
        if named.next().is_some() {
            return Err(UnmarshalError(format!(
                "ELF file {path} has more than one section named {name}"
            )));
        }
    }
    Ok(())
}

/// Reads the symbol table: the section of type SHT_SYMTAB, whatever its name. A relocatable object has
/// exactly one.
fn read_symbols<'data>(
    sections: &[Section<'data>],
    path: &str,
) -> Result<Vec<SymbolDetails<'data>>, UnmarshalError> {
    let mut tables = sections.iter().filter(|s| s.sh_type == elf::SHT_SYMTAB);
    let table = tables
        .next()
        .ok_or_else(|| UnmarshalError(format!("No symbol section found in ELF file {path}")))?;
    if tables.next().is_some() {
        return Err(UnmarshalError(format!(
            "Multiple symbol sections found in ELF file {path}"
        )));
    }
    let entry_size = size_of::<Symbol>();
    let raw_symbols = table
        .data
        .filter(|data| {
            table.entry_size == entry_size as u64 && data.len().is_multiple_of(entry_size)
        })
        .and_then(|data| {
            data.read_slice_at::<Symbol>(0, data.len() / entry_size)
                .ok()
        })
        .ok_or_else(|| UnmarshalError(format!("Invalid symbol section in ELF file {path}")))?;
    let names = sections
        .get(table.link)
        .and_then(|section| section.data)
        .ok_or_else(|| {
            UnmarshalError(format!(
                "Invalid symbol string table link in ELF file {path}"
            ))
        })?;

    let mut symbols = Vec::with_capacity(raw_symbols.len());
    for (index, symbol) in raw_symbols.iter().enumerate() {
        let name_offset = symbol.st_name.get(ENDIAN);
        if is_overlong_name(names, name_offset) {
            return Err(UnmarshalError(format!(
                "ELF file {path} has a symbol name longer than {MAX_ELF_NAME_LENGTH} bytes"
            )));
        }
        // Names are compared, so a lossy conversion could equate two different ones.
        let name = std::str::from_utf8(name_at(names, name_offset))
            .map_err(|e| UnmarshalError(format!("Non-UTF8 symbol name at index {index}: {e}")))?;
        symbols.push(SymbolDetails {
            name,
            value: symbol.st_value.get(ENDIAN),
            size: symbol.st_size.get(ENDIAN),
            bind: symbol.st_info >> 4,
            sym_type: symbol.st_info & 0xf,
            section_index: usize::from(symbol.st_shndx.get(ENDIAN)),
        });
    }
    Ok(symbols)
}

impl<'data> Elf<'data> {
    pub fn load(data: &'data [u8], path: &str) -> Result<Self, UnmarshalError> {
        let header = data
            .read_at::<FileHeader>(0)
            .ok()
            .filter(|header| header.e_ident.magic == elf::ELFMAG)
            .ok_or_else(|| UnmarshalError(format!("Can't process ELF file {path}")))?;
        if header.e_ident.class != elf::ELFCLASS64 {
            return Err(UnmarshalError(format!(
                "Unsupported ELF class in file {path}: expected a 64-bit object"
            )));
        }
        // Instructions, legacy map records and BTF are read as little-endian, so an object of the
        // other byte order would be decoded, and verified, as a different program than the one it
        // encodes.
        if header.e_ident.data != elf::ELFDATA2LSB {
            return Err(UnmarshalError(format!(
                "Unsupported ELF byte order in file {path}: expected little-endian"
            )));
        }
        let section_headers = read_section_headers(data, path, header)?;
        if !matches!(header.e_machine.get(ENDIAN), elf::EM_BPF | elf::EM_NONE) {
            return Err(UnmarshalError(format!(
                "Unsupported ELF machine in file {path}: expected EM_BPF"
            )));
        }

        let section_names = section_name_table(data, header, section_headers);
        let mut sections = Vec::with_capacity(section_headers.len());
        for (index, section) in section_headers.iter().enumerate() {
            let name = String::from_utf8_lossy(name_at(section_names, section.sh_name.get(ENDIAN)));
            // A null section has no contents, but its header must not name bytes outside the file either.
            if section.sh_type.get(ENDIAN) != elf::SHT_NOBITS && file_range(data, section).is_none()
            {
                return Err(UnmarshalError(format!(
                    "ELF section '{name}' has out-of-bounds file range"
                )));
            }
            sections.push(Section {
                index,
                name,
                sh_type: section.sh_type.get(ENDIAN),
                flags: section.sh_flags.get(ENDIAN),
                size: section.sh_size.get(ENDIAN),
                link: section.sh_link.get(ENDIAN) as usize,
                info: section.sh_info.get(ENDIAN),
                entry_size: section.sh_entsize.get(ENDIAN),
                data: section_contents(data, section),
            });
        }
        validate_sections_found_by_name(&sections, path)?;
        // The names of the other sections are compared only with ASCII ones, which a lossy conversion
        // does not yield for a different name. Those of the sections that hold code also select the
        // CO-RE records and the line information of the section.
        if let Some(section) = sections.iter().find(|section| {
            section.is_executable() && section.name.contains(char::REPLACEMENT_CHARACTER)
        }) {
            return Err(UnmarshalError(format!(
                "Unsupported name of executable section {} in ELF file {path}: expected UTF-8",
                section.index
            )));
        }
        let symbols = read_symbols(&sections, path)?;
        Ok(Self { sections, symbols })
    }

    /// The section named `name`. Only for the names that `validate_sections_found_by_name` checks:
    /// any other name may belong to several sections.
    pub fn section_by_name(&self, name: &str) -> Option<&Section<'data>> {
        self.sections.iter().find(|section| section.name == name)
    }

    pub fn symbol(&self, index: usize) -> Result<&SymbolDetails<'data>, UnmarshalError> {
        self.symbols.get(index).ok_or_else(|| {
            UnmarshalError(format!("Invalid symbol index in ELF symbol table: {index}"))
        })
    }

    /// The sections that hold code, with their code.
    pub fn executable_sections(
        &self,
    ) -> impl Iterator<Item = (&Section<'data>, &'data [u8])> + use<'_, 'data> {
        self.sections.iter().filter_map(|section| {
            let code = section.data?;
            (section.is_executable() && !code.is_empty()).then_some((section, code))
        })
    }
}
