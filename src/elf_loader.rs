// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! ELF file parser for BPF programs.
//!
//! Ports `src/io/elf_loader.cpp`, and in its submodules the rest of `src/io`. Uses the `object` crate
//! for the layout of the ELF structures instead of ELFIO.

use std::collections::BTreeMap;
use std::fmt;

use crate::platform::EbpfPlatform;
use crate::spec::config::EbpfVerifierOptions;
use crate::spec::type_descriptors::RawProgram;

mod core_reloc;
mod elf_file;
mod elf_reader;
mod extern_resolve;
mod map_parser;
#[cfg(test)]
mod tests;

use elf_file::Elf;
use elf_reader::{FunctionSymbols, ProgramReader, SectionError, truncate};
use map_parser::extract_global_data;
pub(crate) use map_parser::map_flags_to_program_access;

// ── Error type ──────────────────────────────────────────────────────

/// Error returned when ELF unmarshalling fails.
#[derive(Debug)]
pub struct UnmarshalError(pub String);

impl fmt::Display for UnmarshalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnmarshalError {}

impl UnmarshalError {
    /// The same error, with what was being read stated in front of it.
    fn context(self, what: &str) -> Self {
        Self(format!("{what}: {}", self.0))
    }
}

/// Converts a number that the file states, or an error if the type that has to hold it cannot.
fn narrow<From: Copy + fmt::Display, To: TryFrom<From>>(value: From) -> Result<To, UnmarshalError> {
    To::try_from(value).map_err(|_| {
        UnmarshalError(format!(
            "Unsupported or invalid ELF/BTF data: {value} is out of range"
        ))
    })
}

// ── ElfObject ───────────────────────────────────────────────────────

/// Information about a program discovered in an ELF file.
///
/// Mirrors C++ `ElfProgramInfo` from `elf_loader.hpp`.
pub struct ElfProgramInfo {
    pub section_name: String,
    pub function_name: String,
    pub section_offset: u32,
    pub reject_load: bool,
    pub reject_load_reason: String,
}

/// What reading the file gave for one of its sections.
///
/// Mirrors C++ `SectionCacheEntry`.
#[derive(Default)]
struct SectionCacheEntry {
    /// Whether the section was requested, and its diagnostics printed.
    loaded: bool,
    error: Option<String>,
    diagnostics: Vec<String>,
    programs: Vec<RawProgram>,
}

/// ELF object that supports listing programs even when some sections fail to load.
///
/// Mirrors C++ `ElfObject` from `elf_loader.hpp`.  Separates program discovery
/// (enumerating section/function names from the symbol table) from full loading
/// (BTF, relocations, subprogram linking), so that `list_programs` can report
/// per-section errors without aborting.
pub struct ElfObject {
    data: Vec<u8>,
    path: String,
    options: EbpfVerifierOptions,

    catalog_loaded: bool,
    sections_read: bool,
    programs: Vec<ElfProgramInfo>,
    section_order: Vec<String>,
    section_program_indices: BTreeMap<String, Vec<usize>>,
    section_cache: BTreeMap<String, SectionCacheEntry>,
}

/// At most this much of a load error is kept.
const MAX_LOAD_ERROR_LENGTH: usize = 1024;

/// The text of a load error, cut to `MAX_LOAD_ERROR_LENGTH`.
///
/// A load error can quote text of any length from the file: the name of a symbol, a CO-RE access string.
/// It is kept once for each section it applies to and once more for each program of that section
/// (`ElfProgramInfo::reject_load_reason`), so kept whole, it would let a file cost the number of its
/// programs times the length of one string. Cut, what the object holds grows with the number of programs.
fn bounded_load_error(text: &str) -> String {
    truncate(text, MAX_LOAD_ERROR_LENGTH)
}

impl ElfObject {
    /// Create a new `ElfObject` by reading the file into memory.
    pub fn new(path: &str, options: EbpfVerifierOptions) -> Result<Self, UnmarshalError> {
        let data =
            std::fs::read(path).map_err(|e| UnmarshalError(format!("{e} opening {path}")))?;
        Ok(Self::from_bytes(data, path, options))
    }

    /// Create a new `ElfObject` from the contents of a file. `path` only serves the platform and messages.
    pub fn from_bytes(data: Vec<u8>, path: &str, options: EbpfVerifierOptions) -> Self {
        Self {
            data,
            path: path.to_string(),
            options,
            catalog_loaded: false,
            sections_read: false,
            programs: Vec::new(),
            section_order: Vec::new(),
            section_program_indices: BTreeMap::new(),
            section_cache: BTreeMap::new(),
        }
    }

    /// Discover all programs from the ELF symbol table without full loading.
    ///
    /// Catalogs `(section_name, function_name, section_offset)` from executable
    /// sections.  Does not process BTF or relocations.
    fn discover_programs(&mut self) -> Result<(), UnmarshalError> {
        if self.catalog_loaded {
            return Ok(());
        }
        let elf = Elf::load(&self.data, &self.path)?;
        let function_symbols = FunctionSymbols::collect(&elf);
        let mut programs = Vec::new();
        for (section, _) in elf.executable_sections() {
            let mut offset = 0;
            while offset < section.size {
                let extent = function_symbols.program_extent(&elf, section, offset)?;
                programs.push(ElfProgramInfo {
                    section_name: section.name.to_string(),
                    function_name: extent.name,
                    section_offset: narrow(offset)?,
                    reject_load: false,
                    reject_load_reason: String::new(),
                });
                offset += extent.size + extent.unowned;
            }
        }
        if programs.is_empty() {
            return Err(UnmarshalError("No executable sections".into()));
        }

        for (index, program) in programs.iter().enumerate() {
            let section_name = &program.section_name;
            if !self.section_cache.contains_key(section_name) {
                self.section_order.push(section_name.clone());
                self.section_cache
                    .insert(section_name.clone(), SectionCacheEntry::default());
            }
            self.section_program_indices
                .entry(section_name.clone())
                .or_default()
                .push(index);
        }
        self.programs = programs;
        self.catalog_loaded = true;
        Ok(())
    }

    /// Fill the cache entry of every section. Programs may call into other sections, so loading one section
    /// means reading the whole file: that is done once per object rather than once per section.
    fn read_sections(&mut self, platform: &mut dyn EbpfPlatform) {
        if self.sections_read {
            return;
        }
        self.sections_read = true;

        let mut section_errors: BTreeMap<String, SectionError> = BTreeMap::new();
        let mut programs = Vec::new();
        let mut read = || -> Result<(), UnmarshalError> {
            let elf = Elf::load(&self.data, &self.path)?;
            let global = extract_global_data(&elf, platform, &self.options)?;
            let mut reader = ProgramReader::new(&self.path, &self.options, platform, &elf, &global);
            let result = reader.read_all_programs();
            section_errors = reader.section_errors;
            programs = reader.raw_programs;
            result
        };
        let file_error = read().err().map(|e| bounded_load_error(&e.0));

        for (section_name, entry) in &mut self.section_cache {
            if let Some(error) = section_errors.get(section_name) {
                entry.error = Some(bounded_load_error(&error.reason));
                entry.diagnostics = error
                    .diagnostics
                    .iter()
                    .map(|message| bounded_load_error(message))
                    .collect();
            } else {
                entry.error = file_error.clone();
            }
        }
        for program in programs {
            if let Some(entry) = self.section_cache.get_mut(&program.section_name)
                && entry.error.is_none()
            {
                entry.programs.push(program);
            }
        }
    }

    /// Load a single section, printing its diagnostics and marking its programs invalid on error.
    fn load_section(
        &mut self,
        section_name: &str,
        platform: &mut dyn EbpfPlatform,
    ) -> Result<&SectionCacheEntry, UnmarshalError> {
        if !self.section_cache.contains_key(section_name) {
            return Err(UnmarshalError("Section not found".into()));
        }
        self.read_sections(platform);
        let entry = self
            .section_cache
            .get_mut(section_name)
            .expect("the section is in the cache");
        if !std::mem::replace(&mut entry.loaded, true) {
            for message in &entry.diagnostics {
                eprintln!("{message}");
            }
            if let Some(reason) = &entry.error {
                for &index in &self.section_program_indices[section_name] {
                    self.programs[index].reject_load = true;
                    self.programs[index].reject_load_reason = reason.clone();
                }
            }
        }
        Ok(entry)
    }

    /// List all programs in the ELF file, loading each section to check validity.
    ///
    /// Mirrors C++ `ElfObject::list_programs()`.
    pub fn list_programs(
        &mut self,
        platform: &mut dyn EbpfPlatform,
    ) -> Result<&[ElfProgramInfo], UnmarshalError> {
        self.discover_programs()?;
        for section_name in self.section_order.clone() {
            self.load_section(&section_name, platform)?;
        }
        Ok(&self.programs)
    }

    /// Load and return programs matching the given section and program name.
    ///
    /// Mirrors C++ `ElfObject::get_programs()`. An empty `desired_section` or `desired_program` matches any;
    /// a program that is named must be found exactly once.
    pub fn get_programs(
        &mut self,
        desired_section: &str,
        desired_program: &str,
        platform: &mut dyn EbpfPlatform,
    ) -> Result<Vec<RawProgram>, UnmarshalError> {
        self.discover_programs()?;
        let is_desired =
            |name: &str| -> bool { desired_program.is_empty() || name == desired_program };

        if !desired_section.is_empty() {
            let entry = self.load_section(desired_section, platform)?;
            if let Some(error) = &entry.error {
                return Err(UnmarshalError(error.clone()));
            }
            let mut selected = entry.programs.clone();
            selected.retain(|program| is_desired(&program.function_name));
            return match selected.len() {
                0 => Err(UnmarshalError(format!(
                    "Program not found in section '{desired_section}': {desired_program}"
                ))),
                2.. if !desired_program.is_empty() => Err(UnmarshalError(format!(
                    "Program name is ambiguous in section '{desired_section}': {desired_program}"
                ))),
                _ => Ok(selected),
            };
        }

        // A section that failed to load is never skipped silently: it fails a request for every program, and a
        // request for a program it holds.
        let mut selected = Vec::new();
        for section_name in self.section_order.clone() {
            let entry = self.load_section(&section_name, platform)?;
            if let Some(error) = &entry.error {
                let error =
                    UnmarshalError(format!("Section '{section_name}' failed to load: {error}"));
                if self.section_program_indices[&section_name]
                    .iter()
                    .any(|&index| is_desired(&self.programs[index].function_name))
                {
                    return Err(error);
                }
                continue;
            }
            selected.extend(
                entry
                    .programs
                    .iter()
                    .filter(|program| is_desired(&program.function_name))
                    .cloned(),
            );
        }
        if !desired_program.is_empty() {
            if selected.is_empty() {
                return Err(UnmarshalError(format!(
                    "Program not found: {desired_program}"
                )));
            }
            if selected.len() > 1 {
                return Err(UnmarshalError(format!(
                    "Program name is ambiguous across sections: {desired_program}; please specify a \
                     section"
                )));
            }
        }
        Ok(selected)
    }
}

// ── Public API ──────────────────────────────────────────────────────

/// Parse an ELF file from bytes and return the BPF programs it contains.
///
/// Only the programs of `desired_section` are returned, unless it is empty. If one of them is named
/// `desired_program`, it is returned alone; otherwise, as in C++ `read_elf()`, all of them are.
/// `ElfObject::get_programs` is the stricter entry point.
pub fn read_elf(
    data: &[u8],
    path: &str,
    desired_section: &str,
    desired_program: &str,
    options: &EbpfVerifierOptions,
    platform: &mut dyn EbpfPlatform,
) -> Result<Vec<RawProgram>, UnmarshalError> {
    let elf = Elf::load(data, path)?;
    let global = extract_global_data(&elf, platform, options)?;
    let mut reader = ProgramReader::new(path, options, platform, &elf, &global);
    reader.read_programs(desired_section)?;

    if !desired_program.is_empty()
        && let Some(pos) = reader
            .raw_programs
            .iter()
            .position(|p| p.function_name == desired_program)
    {
        return Ok(vec![reader.raw_programs.swap_remove(pos)]);
    }
    Ok(reader.raw_programs)
}

/// Parse an ELF file from disk.
pub fn read_elf_file(
    path: &str,
    desired_section: &str,
    desired_program: &str,
    options: &EbpfVerifierOptions,
    platform: &mut dyn EbpfPlatform,
) -> Result<Vec<RawProgram>, UnmarshalError> {
    let data = std::fs::read(path).map_err(|e| UnmarshalError(format!("{e} opening {path}")))?;
    read_elf(
        &data,
        path,
        desired_section,
        desired_program,
        options,
        platform,
    )
}
