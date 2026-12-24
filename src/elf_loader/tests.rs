// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

use super::elf_reader::{LDDW_CONTINUATION_OPCODE, bytes_to_instructions, validate_lddw_pair};
use super::map_parser::{is_global_section, is_map_section};
use super::*;
use object::elf;

use crate::ir::syntax::Reg;
use crate::linux::linux_platform::LinuxPlatform;
use crate::spec::type_descriptors::{
    EbpfMapAccess, EbpfMapDescriptor, EbpfMapType, EbpfMapValueType, EbpfProgramType,
    NO_INNER_MAP_FD,
};
use crate::spec::vm_isa::{
    EbpfInst, INST_ALU_OP_MOV, INST_CALL_LOCAL, INST_CLS_ALU64, INST_CLS_LDX,
    INST_LD_MODE_MAP_BY_IDX, INST_LD_MODE_MAP_FD, INST_LD_MODE_MAP_VALUE,
    INST_LD_MODE_MAP_VALUE_BY_IDX, INST_MODE_MEM, INST_OP_CALL, INST_OP_EXIT, INST_OP_JA16,
    INST_OP_JA32, INST_OP_LDDW_IMM, INST_SRC_REG,
};

#[test]
fn is_map_section_basic() {
    assert!(is_map_section("maps"));
    assert!(is_map_section("maps/my_map"));
    assert!(is_map_section(".maps"));
    assert!(is_map_section(".maps/inner"));
    assert!(!is_map_section("map"));
    assert!(!is_map_section(""));
}

#[test]
fn is_global_section_basic() {
    assert!(is_global_section(".data"));
    assert!(is_global_section(".rodata"));
    assert!(is_global_section(".bss"));
    assert!(is_global_section(".data.my_var"));
    assert!(is_global_section(".rodata.config"));
    assert!(is_global_section(".bss.zeros"));
    assert!(!is_global_section(".text"));
    assert!(!is_global_section(""));
}

#[test]
fn bytes_to_instructions_basic() {
    // Exit instruction: opcode=0x95
    let bytes = [0x95u8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let insts = bytes_to_instructions(&bytes).unwrap();
    assert_eq!(insts.len(), 1);
    assert_eq!(insts[0].opcode, 0x95);
    assert_eq!(insts[0].dst(), Reg { v: 0 });
    assert_eq!(insts[0].src(), Reg { v: 0 });
    assert_eq!(insts[0].offset, 0);
    assert_eq!(insts[0].imm, 0);
}

#[test]
fn bytes_to_instructions_rejects_unaligned() {
    let bytes = [0u8; 7];
    assert!(bytes_to_instructions(&bytes).is_err());
}

#[test]
fn validate_lddw_pair_ok() {
    let insts = vec![
        EbpfInst::new(INST_OP_LDDW_IMM, 0, 0, 0, 42),
        EbpfInst::new(LDDW_CONTINUATION_OPCODE, 0, 0, 0, 0),
    ];
    assert!(validate_lddw_pair(&insts, 0, "test").is_ok());
}

#[test]
fn validate_lddw_pair_boundary() {
    let insts = vec![EbpfInst::new(INST_OP_LDDW_IMM, 0, 0, 0, 42)];
    assert!(validate_lddw_pair(&insts, 0, "test").is_err());
}

#[test]
fn validate_lddw_pair_wrong_opcode() {
    let insts = vec![
        EbpfInst::new(0x04, 0, 0, 0, 42),
        EbpfInst::new(LDDW_CONTINUATION_OPCODE, 0, 0, 0, 0),
    ];
    assert!(validate_lddw_pair(&insts, 0, "test").is_err());
}

/// A minimal test platform that accepts all sections and provides no maps.
struct TestPlatform;

impl EbpfPlatform for TestPlatform {
    fn get_program_type(&self, _section: &str, _path: &str) -> EbpfProgramType {
        EbpfProgramType::default()
    }
    fn get_helper_prototype(&self, _n: i32) -> &crate::linux::spec_prototypes::HelperPrototype {
        unimplemented!("test platform does not support helpers")
    }
    fn is_helper_usable(&self, _n: i32) -> bool {
        false
    }
    fn map_record_size(&self) -> usize {
        0
    }
    fn parse_maps_section(
        &mut self,
        _descriptors: &mut Vec<EbpfMapDescriptor>,
        _data: &[u8],
        _record_size: usize,
        _count: usize,
        _options: &EbpfVerifierOptions,
    ) -> Result<(), UnmarshalError> {
        Ok(())
    }
    fn resolve_inner_map_references(
        &self,
        _descriptors: &mut Vec<EbpfMapDescriptor>,
    ) -> Result<(), UnmarshalError> {
        Ok(())
    }
    fn get_map_descriptor(&self, _map_fd: i32) -> Option<&EbpfMapDescriptor> {
        None
    }
    fn get_map_type(&self, _platform_specific_type: u32) -> EbpfMapType {
        EbpfMapType {
            platform_specific_type: 0,
            name: String::new(),
            is_array: false,
            value_type: EbpfMapValueType::Any,
            ..Default::default()
        }
    }
    fn supported_conformance_groups(&self) -> u32 {
        0
    }
}

fn default_options() -> EbpfVerifierOptions {
    EbpfVerifierOptions {
        must_have_exit: true,
        mock_map_fds: true,
        verbosity_opts: crate::spec::config::VerbosityOptions {
            simplify: true,
            ..crate::spec::config::VerbosityOptions::default()
        },
        ..Default::default()
    }
}

#[test]
fn read_elf_rejects_garbage() {
    let mut platform = TestPlatform;
    let options = default_options();
    let result = read_elf(b"not an elf", "test.o", "", "", &options, &mut platform);
    assert!(result.is_err());
}

/// A header whose section table offset/count point past the end of the file
/// must be rejected gracefully rather than triggering an out-of-bounds read
/// or panic when the section headers are walked.
#[test]
fn read_elf_rejects_out_of_range_section_table() {
    // Minimal 64-byte ELF64 header (little-endian) with valid magic but a
    // section header table that lies entirely beyond the 64-byte buffer.
    let mut header = vec![0u8; 64];
    header[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    header[4] = 2; // EI_CLASS = ELFCLASS64
    header[5] = 1; // EI_DATA = ELFDATA2LSB
    header[6] = 1; // EI_VERSION
    header[16..18].copy_from_slice(&1u16.to_le_bytes()); // e_type = ET_REL
    header[18..20].copy_from_slice(&247u16.to_le_bytes()); // e_machine = EM_BPF
    header[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    header[40..48].copy_from_slice(&0xffff_ffffu64.to_le_bytes()); // e_shoff (out of range)
    header[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    header[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    header[60..62].copy_from_slice(&5u16.to_le_bytes()); // e_shnum

    let mut platform = TestPlatform;
    let options = default_options();
    let result = read_elf(&header, "oob.o", "", "", &options, &mut platform);
    assert!(
        result.is_err(),
        "out-of-range section table must be rejected"
    );
}

#[test]
fn load_simple_elf_from_samples() {
    let path = "tests/upstream/ebpf-samples/build/byteswap.o";
    let Ok(data) = std::fs::read(path) else {
        eprintln!("Skipping test: {path} not found");
        return;
    };
    let mut platform = TestPlatform;
    let options = default_options();
    let programs = read_elf(&data, path, "", "", &options, &mut platform).unwrap();
    assert!(!programs.is_empty(), "Expected at least one program");
    for prog in &programs {
        assert!(!prog.prog.is_empty(), "Program should have instructions");
        assert!(
            !prog.function_name.is_empty(),
            "Program should have a function name"
        );
    }
}

#[test]
fn load_elf_with_section_filter() {
    let path = "tests/upstream/ebpf-samples/build/byteswap.o";
    let Ok(data) = std::fs::read(path) else {
        eprintln!("Skipping test: {path} not found");
        return;
    };
    let mut platform = TestPlatform;
    let options = default_options();

    let all_programs = read_elf(&data, path, "", "", &options, &mut platform).unwrap();
    assert!(!all_programs.is_empty());

    let sec_name = &all_programs[0].section_name;
    let filtered = read_elf(&data, path, sec_name, "", &options, &mut platform).unwrap();
    for prog in &filtered {
        assert_eq!(&prog.section_name, sec_name);
    }
}

#[test]
fn load_elf_nonexistent_section_fails() {
    let path = "tests/upstream/ebpf-samples/build/byteswap.o";
    let Ok(data) = std::fs::read(path) else {
        eprintln!("Skipping test: {path} not found");
        return;
    };
    let mut platform = TestPlatform;
    let options = default_options();
    let result = read_elf(
        &data,
        path,
        "nonexistent_section",
        "",
        &options,
        &mut platform,
    );
    assert!(result.is_err());
}

#[test]
fn read_elf_file_nonexistent_path() {
    let mut platform = TestPlatform;
    let options = default_options();
    let result = read_elf_file("/nonexistent/path.o", "", "", &options, &mut platform);
    assert!(result.is_err());
}

#[test]
fn ebpf_inst_set_src() {
    let mut inst = EbpfInst::new(0x18, 1, 0, 0, 0);
    assert_eq!(inst.src(), Reg { v: 0 });
    inst.set_src(2);
    assert_eq!(inst.src(), Reg { v: 2 });
    assert_eq!(inst.dst(), Reg { v: 1 });
}

#[test]
fn ebpf_inst_set_dst() {
    let mut inst = EbpfInst::new(0x18, 1, 5, 0, 0);
    assert_eq!(inst.dst(), Reg { v: 1 });
    inst.set_dst(3);
    assert_eq!(inst.dst(), Reg { v: 3 });
    assert_eq!(inst.src(), Reg { v: 5 });
}

#[test]
fn load_btf_maps_elf() {
    // twomaps_btf.o uses BTF-defined maps (has .maps section with BTF metadata)
    let path = "tests/upstream/ebpf-samples/build/twomaps_btf.o";
    let Ok(data) = std::fs::read(path) else {
        eprintln!("Skipping test: {path} not found");
        return;
    };
    let mut platform = TestPlatform;
    let options = default_options();
    let programs = read_elf(&data, path, "", "", &options, &mut platform).unwrap();
    assert!(!programs.is_empty(), "Expected at least one program");

    // twomaps_btf.o should have two BTF-defined maps
    let map_count = programs[0].info.map_descriptors.len();
    assert!(
        map_count >= 2,
        "Expected at least 2 map descriptors from BTF, got {map_count}"
    );

    // Verify map descriptors have valid FDs (not zero)
    for desc in programs[0].info.map_descriptors.iter() {
        assert!(
            desc.original_fd > 0,
            "Map FD should be positive, got {}",
            desc.original_fd
        );
    }
}

#[test]
fn load_elf_with_line_info() {
    let path = "tests/upstream/ebpf-samples/build/byteswap.o";
    let Ok(data) = std::fs::read(path) else {
        eprintln!("Skipping test: {path} not found");
        return;
    };
    let mut platform = TestPlatform;
    let mut options = default_options();
    options.verbosity_opts.print_line_info = true;

    let programs = read_elf(&data, path, "", "", &options, &mut platform).unwrap();
    assert!(!programs.is_empty());

    // At least one program should have line info populated
    let has_line_info = programs.iter().any(|p| !p.info.line_info.is_empty());
    assert!(
        has_line_info,
        "Expected line info to be populated when print_line_info is true"
    );

    // Line info should have valid file names
    for prog in &programs {
        for info in prog.info.line_info.values() {
            assert!(
                !info.file_name.is_empty(),
                "Line info should have a file name"
            );
        }
    }
}

#[test]
fn load_elf_without_line_info() {
    let path = "tests/upstream/ebpf-samples/build/byteswap.o";
    let Ok(data) = std::fs::read(path) else {
        eprintln!("Skipping test: {path} not found");
        return;
    };
    let mut platform = TestPlatform;
    let options = default_options(); // print_line_info = false

    let programs = read_elf(&data, path, "", "", &options, &mut platform).unwrap();
    assert!(!programs.is_empty());

    // Line info should NOT be populated when print_line_info is false
    for prog in &programs {
        assert!(
            prog.info.line_info.is_empty(),
            "Line info should be empty when print_line_info is false"
        );
    }
}

#[test]
fn load_map_in_map_btf() {
    let path = "tests/upstream/ebpf-samples/build/map_in_map.o";
    let Ok(data) = std::fs::read(path) else {
        eprintln!("Skipping test: {path} not found");
        return;
    };
    let mut platform = TestPlatform;
    let options = default_options();
    let programs = read_elf(&data, path, "", "", &options, &mut platform).unwrap();
    assert!(!programs.is_empty(), "Expected at least one program");

    // map_in_map.o should have map descriptors with inner maps
    let has_inner_map = programs[0]
        .info
        .map_descriptors
        .iter()
        .any(|d| d.inner_map_fd != NO_INNER_MAP_FD);
    assert!(
        has_inner_map,
        "Expected at least one map with inner_map_fd set"
    );
}

fn build_elf_with_func_symbol(symbol_offset: u64) -> Vec<u8> {
    use object::write::{Object, StandardSection, Symbol, SymbolSection};
    use object::{BinaryFormat, Endianness, SymbolFlags, SymbolKind, SymbolScope, elf::EM_BPF};

    // Use X86_64 only to satisfy object's writer; we patch the e_machine field
    // to EM_BPF below.
    let mut obj = Object::new(
        BinaryFormat::Elf,
        object::Architecture::X86_64,
        Endianness::Little,
    );
    obj.set_mangling(object::write::Mangling::None);
    let text_id = obj.section_id(StandardSection::Text);
    // 32 BPF "exit" instructions (256 bytes) — large enough that an unaligned
    // FUNC symbol would otherwise expose the out-of-bounds hazard.
    let mut text_data = Vec::new();
    for _ in 0..32 {
        text_data.extend_from_slice(&[0x95, 0, 0, 0, 0, 0, 0, 0]);
    }
    obj.set_section_data(text_id, text_data, 8);
    obj.add_symbol(Symbol {
        name: b"prog_at_offset".to_vec(),
        value: symbol_offset,
        size: 8,
        kind: SymbolKind::Text,
        scope: SymbolScope::Linkage,
        weak: false,
        section: SymbolSection::Section(text_id),
        flags: SymbolFlags::None,
    });

    let mut bytes = obj.write().unwrap();
    // object's high-level builder writes e_machine = EM_NONE for Architecture::Unknown.
    // Patch to EM_BPF so the BPF code path in read_elf picks it up. ELF64 e_machine
    // is at file offset 0x12.
    bytes[0x12..0x14].copy_from_slice(&(EM_BPF).to_le_bytes());
    bytes
}

#[test]
fn read_elf_rejects_non_aligned_func_symbol() {
    // Symbol at offset 7 (not a multiple of 8) — should be rejected before
    // it can cause a non-aligned program boundary.
    let data = build_elf_with_func_symbol(7);
    let mut platform = TestPlatform;
    let options = default_options();
    let err = read_elf(&data, "synthetic.o", "", "", &options, &mut platform).unwrap_err();
    assert!(
        err.to_string()
            .contains("Non-instruction-aligned FUNC symbol"),
        "unexpected error: {err}"
    );
}

#[test]
fn read_elf_accepts_aligned_func_symbol() {
    // Symbol at offset 8 — aligned. Should parse successfully.
    let data = build_elf_with_func_symbol(8);
    let mut platform = TestPlatform;
    let options = default_options();
    let programs = read_elf(&data, "synthetic.o", "", "", &options, &mut platform).unwrap();
    assert!(!programs.is_empty());
}

// ── Synthetic objects ───────────────────────────────────────────────

const INSN: u64 = size_of::<EbpfInst>() as u64;
const R_BPF_64_64: u32 = 1;
const R_BPF_64_32: u32 = 10;
const MOV64_IMM: u8 = INST_CLS_ALU64 | INST_ALU_OP_MOV;
const LDX_W: u8 = INST_CLS_LDX | INST_MODE_MEM;

const EXIT: EbpfInst = EbpfInst::new(INST_OP_EXIT, 0, 0, 0, 0);
const MOV_R0_0: EbpfInst = EbpfInst::new(MOV64_IMM, 0, 0, 0, 0);
const ZERO: EbpfInst = EbpfInst::new(0, 0, 0, 0, 0);
/// A local call as a compiler emits it: the relocation names the callee.
const CALL_SUB: EbpfInst = call_local(-1);

const fn call_local(imm: i32) -> EbpfInst {
    EbpfInst::new(INST_OP_CALL, 0, INST_CALL_LOCAL, 0, imm)
}

struct TestSection {
    name: String,
    is_code: bool,
    data: Vec<u8>,
    /// Entries of the section's SHT_REL section: instruction, index into `TestElf::symbols`, type.
    relocations: Vec<(u64, usize, u32)>,
}

struct TestSymbol {
    name: String,
    /// `None` for an undefined symbol.
    section: Option<usize>,
    value: u64,
    size: u64,
    sym_type: u8,
}

/// A relocatable 64-bit little-endian object, written byte by byte so that a test controls all of it.
#[derive(Default)]
struct TestElf {
    sections: Vec<TestSection>,
    symbols: Vec<TestSymbol>,
}

impl TestElf {
    fn data(mut self, name: &str, data: Vec<u8>) -> Self {
        self.sections.push(TestSection {
            name: name.into(),
            is_code: false,
            data,
            relocations: Vec::new(),
        });
        self
    }

    fn code(mut self, name: &str, insts: &[EbpfInst], relocations: &[(u64, usize, u32)]) -> Self {
        let mut data = Vec::new();
        for inst in insts {
            data.push(inst.opcode);
            data.push(inst.src_raw() << 4 | inst.dst_raw());
            data.extend(inst.offset.to_le_bytes());
            data.extend(inst.imm.to_le_bytes());
        }
        self.sections.push(TestSection {
            name: name.into(),
            is_code: true,
            data,
            relocations: relocations.to_vec(),
        });
        self
    }

    fn symbol(
        mut self,
        name: &str,
        section: Option<usize>,
        value: u64,
        size: u64,
        sym_type: u8,
    ) -> Self {
        self.symbols.push(TestSymbol {
            name: name.into(),
            section,
            value,
            size,
            sym_type,
        });
        self
    }

    /// A function of `len` instructions that starts at instruction `start`.
    fn func(self, name: &str, section: usize, start: u64, len: u64) -> Self {
        self.symbol(name, Some(section), start * INSN, len * INSN, elf::STT_FUNC)
    }

    fn object(self, name: &str, section: usize, value: u64, size: u64) -> Self {
        self.symbol(name, Some(section), value, size, elf::STT_OBJECT)
    }

    fn undefined(self, name: &str) -> Self {
        self.symbol(name, None, 0, 0, elf::STT_NOTYPE)
    }

    fn build(&self) -> Vec<u8> {
        struct Header {
            name: String,
            sh_type: u32,
            flags: u64,
            link: u32,
            info: u32,
            entry_size: u64,
            data: Vec<u8>,
        }
        let count = self.sections.len() as u32;
        let (symtab, strtab) = (count + 1, count + 2);
        let mut headers = Vec::new();
        for section in &self.sections {
            headers.push(Header {
                name: section.name.clone(),
                sh_type: elf::SHT_PROGBITS,
                flags: if section.is_code {
                    u64::from(elf::SHF_ALLOC | elf::SHF_EXECINSTR)
                } else {
                    u64::from(elf::SHF_ALLOC)
                },
                link: 0,
                info: 0,
                entry_size: 0,
                data: section.data.clone(),
            });
        }

        let mut names = vec![0];
        let mut symbols = vec![0; 24];
        for symbol in &self.symbols {
            symbols.extend((names.len() as u32).to_le_bytes());
            names.extend(symbol.name.bytes());
            names.push(0);
            symbols.push(elf::STB_GLOBAL << 4 | symbol.sym_type);
            symbols.push(0);
            symbols.extend((symbol.section.map_or(0, |s| s + 1) as u16).to_le_bytes());
            symbols.extend(symbol.value.to_le_bytes());
            symbols.extend(symbol.size.to_le_bytes());
        }
        headers.push(Header {
            name: ".symtab".into(),
            sh_type: elf::SHT_SYMTAB,
            flags: 0,
            link: strtab,
            info: 1,
            entry_size: 24,
            data: symbols,
        });
        headers.push(Header {
            name: ".strtab".into(),
            sh_type: elf::SHT_STRTAB,
            flags: 0,
            link: 0,
            info: 0,
            entry_size: 0,
            data: names,
        });
        for (index, section) in self.sections.iter().enumerate() {
            if section.relocations.is_empty() {
                continue;
            }
            let mut data = Vec::new();
            for &(instruction, symbol, rel_type) in &section.relocations {
                data.extend((instruction * INSN).to_le_bytes());
                data.extend(((symbol as u64 + 1) << 32 | u64::from(rel_type)).to_le_bytes());
            }
            headers.push(Header {
                name: format!(".rel{}", section.name),
                sh_type: elf::SHT_REL,
                flags: 0,
                link: symtab,
                info: index as u32 + 1,
                entry_size: 16,
                data,
            });
        }

        let mut section_names = vec![0];
        let mut table = vec![0; 64];
        let mut contents = Vec::new();
        headers.push(Header {
            name: ".shstrtab".into(),
            sh_type: elf::SHT_STRTAB,
            flags: 0,
            link: 0,
            info: 0,
            entry_size: 0,
            data: Vec::new(),
        });
        let last = headers.len() - 1;
        for (index, header) in headers.iter().enumerate() {
            let name_offset = section_names.len() as u32;
            section_names.extend(header.name.bytes());
            section_names.push(0);
            let data = if index == last {
                &section_names
            } else {
                &header.data
            };
            table.extend(name_offset.to_le_bytes());
            table.extend(header.sh_type.to_le_bytes());
            table.extend(header.flags.to_le_bytes());
            table.extend(0u64.to_le_bytes());
            table.extend((64 + contents.len() as u64).to_le_bytes());
            table.extend((data.len() as u64).to_le_bytes());
            table.extend(header.link.to_le_bytes());
            table.extend(header.info.to_le_bytes());
            table.extend(8u64.to_le_bytes());
            table.extend(header.entry_size.to_le_bytes());
            contents.extend(data);
            contents.resize(contents.len().next_multiple_of(8), 0);
        }

        let mut out = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        out.extend(elf::ET_REL.to_le_bytes());
        out.extend(elf::EM_BPF.to_le_bytes());
        out.extend(1u32.to_le_bytes());
        out.extend([0; 16]);
        out.extend((64 + contents.len() as u64).to_le_bytes());
        out.extend([0; 4]);
        for half in [64, 0, 0, 64, headers.len() as u16 + 1, headers.len() as u16] {
            out.extend(half.to_le_bytes());
        }
        out.extend(contents);
        out.extend(table);
        out
    }

    fn read(&self, section: &str) -> Result<Vec<RawProgram>, UnmarshalError> {
        read_bytes(&self.build(), section)
    }

    #[track_caller]
    fn load(&self, section: &str) -> Vec<RawProgram> {
        self.read(section).unwrap_or_else(|e| panic!("{e}"))
    }

    #[track_caller]
    fn rejects(&self, section: &str, why: &str) {
        assert_rejected(self.read(section), why);
    }
}

fn read_bytes(data: &[u8], section: &str) -> Result<Vec<RawProgram>, UnmarshalError> {
    read_elf(
        data,
        "memory",
        section,
        "",
        &EbpfVerifierOptions::default(),
        &mut LinuxPlatform::new(),
    )
}

#[track_caller]
fn assert_rejected(result: Result<Vec<RawProgram>, UnmarshalError>, why: &str) {
    match result {
        Ok(_) => panic!("loaded, expected an error containing '{why}'"),
        Err(e) => assert!(e.0.contains(why), "'{e}' does not contain '{why}'"),
    }
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

// ── File structure ──────────────────────────────────────────────────

fn minimal() -> TestElf {
    TestElf::default()
        .code("xdp", &[MOV_R0_0, EXIT], &[])
        .func("prog", 0, 0, 2)
}

#[test]
fn file_header_is_checked() {
    let good = minimal().build();
    assert_eq!(read_bytes(&good, "xdp").unwrap()[0].prog, [MOV_R0_0, EXIT]);

    let patched = |offset: usize, bytes: &[u8]| {
        let mut data = good.clone();
        data[offset..offset + bytes.len()].copy_from_slice(bytes);
        read_bytes(&data, "xdp")
    };
    assert_rejected(patched(4, &[1]), "expected a 64-bit object");
    assert_rejected(patched(5, &[2]), "expected little-endian");
    assert_rejected(patched(0x12, &62u16.to_le_bytes()), "expected EM_BPF");
    assert_rejected(patched(0x38, &1u16.to_le_bytes()), "has program headers");
    assert_rejected(patched(0x3a, &32u16.to_le_bytes()), "invalid entry size");
    assert_rejected(patched(0x3c, &0x7fffu16.to_le_bytes()), "out of bounds");
    assert_rejected(patched(0x28, &u64::MAX.to_le_bytes()), "out of bounds");
}

/// Offset in the file of field `field` of the header of section `index` (0 is the null section).
fn section_field(data: &[u8], index: usize, field: usize) -> usize {
    let table = u64::from_le_bytes(data[0x28..0x30].try_into().unwrap());
    table as usize + 64 * index + field
}

#[test]
fn sections_must_lie_within_the_file() {
    let good = minimal().build();
    let patched = |section: usize, field: usize, value: u64| {
        let mut data = good.clone();
        let at = section_field(&data, section, field);
        data[at..at + 8].copy_from_slice(&value.to_le_bytes());
        read_bytes(&data, "xdp")
    };
    // sh_offset of the null section and of the code, and sh_size of the code.
    assert_rejected(patched(0, 0x18, 1 << 40), "out-of-bounds file range");
    assert_rejected(patched(1, 0x18, 1 << 40), "out-of-bounds file range");
    assert_rejected(patched(1, 0x20, 1 << 40), "exceed the file size");
    // Every section fits, but together they are larger than the file.
    assert_rejected(
        patched(1, 0x20, good.len() as u64 - 64),
        "exceed the file size",
    );
}

#[test]
fn names_are_bounded_and_unambiguous() {
    let named = |name: &str| {
        TestElf::default()
            .code("xdp", &[MOV_R0_0, EXIT], &[])
            .func(name, 0, 0, 2)
    };
    named(&"x".repeat(4096)).load("xdp");
    named(&"x".repeat(4097)).rejects("xdp", "symbol name longer than 4096 bytes");

    for name in [".BTF", ".BTF.ext", ".maps"] {
        minimal()
            .data(name, vec![0; 8])
            .data(name, vec![0; 8])
            .rejects("xdp", &format!("more than one section named {name}"));
    }

    // CO-RE records and line information name the section they apply to.
    let twice = |second: &str| {
        minimal()
            .code(second, &[MOV_R0_0, EXIT], &[])
            .func("second", 1, 0, 2)
    };
    twice("xdp").rejects("xdp", "Duplicate executable section name xdp");
    twice("xdp").rejects("", "Duplicate executable section name xdp");
    assert_eq!(twice("socket").load("xdp").len(), 1);
}

/// Names are compared, and a lossy conversion could equate two different ones.
#[test]
fn names_that_are_not_utf8_are_refused_only_where_they_matter() {
    let rename = |from: &[u8], to: &[u8]| {
        let mut data = minimal().data("other", vec![0; 8]).build();
        let at = data.windows(from.len()).position(|w| w == from).unwrap();
        data[at..at + to.len()].copy_from_slice(to);
        read_bytes(&data, "")
    };
    assert_rejected(rename(b"prog\0", b"pr\xffg"), "Non-UTF8 symbol name");
    assert_rejected(rename(b"xdp\0", b"x\xffp"), "expected UTF-8");
    assert_eq!(rename(b"other\0", b"ot\xffer").unwrap().len(), 1);
}

// ── Functions, calls and control flow ───────────────────────────────

/// A program ends at the next function, and linking appends one copy of each callee.
#[test]
fn program_does_not_extend_past_the_next_function() {
    let elf = TestElf::default()
        .code(
            ".text",
            &[
                call_local(4), // f0 calls f2
                EXIT,
                MOV_R0_0, // f1
                MOV_R0_0,
                EXIT,
                MOV_R0_0, // f2
                EXIT,
                MOV_R0_0, // f3 calls f2
                call_local(-4),
                EXIT,
            ],
            &[],
        )
        .func("f0", 0, 0, 2)
        .func("f1", 0, 2, 3)
        .func("f2", 0, 5, 2)
        .func("f3", 0, 7, 3);
    let programs = elf.load(".text");
    let code: Vec<_> = programs.iter().map(|p| p.prog.as_slice()).collect();
    assert_eq!(code[0], [call_local(1), EXIT, MOV_R0_0, EXIT]);
    assert_eq!(code[1], [MOV_R0_0, MOV_R0_0, EXIT]);
    assert_eq!(code[2], [MOV_R0_0, EXIT]);
    assert_eq!(code[3], [MOV_R0_0, call_local(1), EXIT, MOV_R0_0, EXIT]);
}

#[test]
fn control_flow_must_not_run_out_of_a_function() {
    TestElf::default()
        .code(".text", &[MOV_R0_0, MOV_R0_0, EXIT], &[])
        .func("f0", 0, 0, 1)
        .func("f1", 0, 1, 2)
        .rejects(
            ".text",
            "Function f0 in section .text falls through into function f1",
        );

    let jump = EbpfInst::new(INST_OP_JA16, 0, 0, 1, 0);
    TestElf::default()
        .code(".text", &[jump, EXIT, MOV_R0_0, EXIT], &[])
        .func("f0", 0, 0, 2)
        .func("f1", 0, 2, 2)
        .rejects(
            ".text",
            "Function f0 in section .text jumps into function f1",
        );

    // Linking places the callee behind the caller, which would run into it.
    TestElf::default()
        .code("socket", &[CALL_SUB, MOV_R0_0], &[(0, 1, R_BPF_64_32)])
        .code(".text", &[MOV_R0_0, EXIT], &[])
        .func("entry", 0, 0, 2)
        .func("sub", 1, 0, 2)
        .rejects(
            "socket",
            "Function entry in section socket falls through out of the section",
        );

    // Only a caller of the function that runs out of its code is refused.
    let elf = TestElf::default()
        .code("socket", &[CALL_SUB, EXIT], &[(0, 2, R_BPF_64_32)])
        .code("xdp", &[CALL_SUB, EXIT], &[(0, 3, R_BPF_64_32)])
        .code(".text", &[MOV_R0_0, MOV_R0_0, EXIT], &[])
        .func("entry", 0, 0, 2)
        .func("other", 1, 0, 2)
        .func("sub", 2, 0, 1)
        .func("last", 2, 1, 2);
    elf.rejects("socket", "Function sub in section .text falls through");
    assert_eq!(elf.load("xdp").len(), 1);
}

/// Code behind the end that a function's symbol declares belongs to no function.
#[test]
fn function_ends_at_the_size_of_its_symbol() {
    TestElf::default()
        .code(
            "socket",
            &[CALL_SUB, MOV_R0_0, MOV_R0_0, EXIT],
            &[(0, 1, R_BPF_64_32)],
        )
        .code(".text", &[MOV_R0_0, EXIT], &[])
        .func("entry", 0, 0, 2)
        .func("sub", 1, 0, 2)
        .rejects(
            "socket",
            "Function entry in section socket falls through into code of no function",
        );

    let programs = TestElf::default()
        .code(
            ".text",
            &[MOV_R0_0, EXIT, MOV_R0_0, MOV_R0_0, MOV_R0_0, EXIT, MOV_R0_0],
            &[],
        )
        .func("f0", 0, 0, 2)
        .func("f1", 0, 4, 2)
        .load(".text");
    let extents: Vec<_> = programs
        .iter()
        .map(|p| (p.function_name.as_str(), p.insn_off, p.prog.len()))
        .collect();
    assert_eq!(extents, [("f0", 0, 2), ("f1", 32, 2)]);

    // A symbol without a size ends at the next function.
    let programs = TestElf::default()
        .code(".text", &[MOV_R0_0, EXIT, MOV_R0_0, EXIT], &[])
        .func("f0", 0, 0, 0)
        .func("f1", 0, 2, 0)
        .load(".text");
    assert_eq!(programs[0].prog.len(), 2);
    assert_eq!(programs[1].prog.len(), 2);

    TestElf::default()
        .code(".text", &[MOV_R0_0, EXIT], &[])
        .symbol("f0", Some(0), 0, 12, elf::STT_FUNC)
        .rejects(".text", "not a whole number of instructions");
}

/// An unresolved relocation in a subprogram fails every program that it is linked into.
#[test]
fn unresolved_symbols_fail_the_callers_too() {
    let elf = TestElf::default()
        .code(
            "socket",
            &[CALL_SUB, MOV_R0_0, EXIT],
            &[(0, 1, R_BPF_64_32)],
        )
        .code(".text", &[MOV_R0_0, EXIT], &[(0, 2, R_BPF_64_32)])
        .func("entry", 0, 0, 3)
        .func("sub", 1, 0, 2)
        .undefined("unknown");
    elf.rejects(".text", "Unresolved symbols");
    elf.rejects("socket", "Unresolved symbols found in subprogram sub");
}

// ── Maps and externs ────────────────────────────────────────────────

const fn lddw(dst: u8, src: u8, imm: i32) -> EbpfInst {
    EbpfInst::new(INST_OP_LDDW_IMM, dst, src, 0, imm)
}

/// The number in a map load that no relocation resolves is an fd, or an index, of the loading process.
/// Read as one of the mock fds of this object, it would pick the map that the access is checked against.
#[test]
fn map_load_without_a_relocation_is_refused() {
    for src in [
        INST_LD_MODE_MAP_FD,
        INST_LD_MODE_MAP_VALUE,
        INST_LD_MODE_MAP_BY_IDX,
        INST_LD_MODE_MAP_VALUE_BY_IDX,
    ] {
        TestElf::default()
            .code("socket", &[MOV_R0_0, lddw(1, src, 1), ZERO, EXIT], &[])
            .func("entry", 0, 0, 4)
            .rejects(
                "socket",
                "Function entry in section socket loads a map by a literal fd or index at instruction 1",
            );
    }

    // The second slot of an lddw is not an instruction, whatever its bytes are.
    TestElf::default()
        .code(
            "socket",
            &[
                lddw(1, 0, 0),
                lddw(1, INST_LD_MODE_MAP_FD, 0),
                MOV_R0_0,
                EXIT,
            ],
            &[],
        )
        .func("entry", 0, 0, 4)
        .load("socket");
}

#[test]
fn an_lddw_is_relocated_once() {
    let elf = |relocations: &[(u64, usize, u32)]| {
        TestElf::default()
            .code("xdp", &[lddw(1, 0, 0), ZERO, MOV_R0_0, EXIT], relocations)
            .data(
                "maps",
                words(&[2, 4, 8, 1, 0, 0, 0, 2, 4, 4096, 1, 0, 0, 0]),
            )
            .func("prog", 0, 0, 4)
            .object("small", 1, 0, 28)
            .object("large", 1, 28, 28)
    };
    let program = elf(&[(0, 2, R_BPF_64_64)]).load("xdp").remove(0);
    let load = program.prog[0];
    assert_eq!(load.src_raw(), INST_LD_MODE_MAP_FD);
    let map = program
        .info
        .map_descriptors
        .iter()
        .find(|m| m.original_fd == load.imm)
        .unwrap();
    assert_eq!(map.value_size, 4096);

    assert!(
        elf(&[(0, 1, R_BPF_64_64), (0, 2, R_BPF_64_64)])
            .read("xdp")
            .is_err()
    );
}

/// Symbols that disagree on the record size leave it undetermined: a smaller one would drop the last
/// fields of every record, such as the index of the inner map.
#[test]
fn legacy_map_symbols_must_agree_on_the_record_size() {
    let elf = |last_size: u64| {
        TestElf::default()
            .code("xdp", &[MOV_R0_0, EXIT], &[])
            .data(
                "maps",
                words(&[
                    2, 4, 4096, 1, 0, 0, 0, // inner_big
                    2, 4, 8, 1, 0, 0, 0, // inner_small
                    12, 4, 4, 1, 0, 1, 0, // outer
                    1, 4, 4, 1, 0, 0, 0, // unrelated
                ]),
            )
            .func("prog", 0, 0, 2)
            .object("inner_big", 1, 0, 28)
            .object("inner_small", 1, 28, 28)
            .object("outer", 1, 56, 28)
            .object("unrelated", 1, 84, last_size)
    };
    let program = elf(28).load("xdp").remove(0);
    let maps = &program.info.map_descriptors;
    assert_eq!(maps.len(), 4);
    assert_eq!(maps[2].inner_map_fd, maps[1].original_fd);
    elf(16).rejects("xdp", "map symbols disagree on the record size");
    elf(56).rejects("xdp", "map symbols disagree on the record size");
}

#[test]
fn legacy_map_flags_give_the_access_of_the_program() {
    const RDONLY_PROG: u32 = 1 << 7;
    const WRONLY_PROG: u32 = 1 << 8;
    let access = |flags: u32| {
        TestElf::default()
            .code("xdp", &[MOV_R0_0, EXIT], &[])
            .data("maps", words(&[2, 4, 8, 1, flags, 0, 0]))
            .func("prog", 0, 0, 2)
            .object("map", 1, 0, 28)
            .read("xdp")
            .map(|programs| programs[0].info.map_descriptors[0].program_access)
    };
    assert_eq!(access(0).unwrap(), EbpfMapAccess::ReadWrite);
    assert_eq!(access(RDONLY_PROG).unwrap(), EbpfMapAccess::ReadOnly);
    assert_eq!(access(WRONLY_PROG).unwrap(), EbpfMapAccess::WriteOnly);
    let error = access(RDONLY_PROG | WRONLY_PROG).unwrap_err();
    assert!(error.0.contains("both read-only and write-only"), "{error}");
}

#[test]
fn rodata_is_read_only_for_the_program() {
    let program = TestElf::default()
        .code(
            "xdp",
            &[lddw(1, 0, 0), ZERO, lddw(2, 0, 0), ZERO, MOV_R0_0, EXIT],
            &[(0, 1, R_BPF_64_64), (2, 2, R_BPF_64_64)],
        )
        .data(".data", vec![0; 8])
        .data(".rodata.str1.1", vec![0; 8])
        .func("prog", 0, 0, 6)
        .object("d", 1, 0, 8)
        .object("r", 2, 0, 8)
        .load("xdp")
        .remove(0);
    let access = |inst: usize| {
        assert_eq!(program.prog[inst].src_raw(), INST_LD_MODE_MAP_VALUE);
        let fd = program.prog[inst].imm;
        let maps = &program.info.map_descriptors;
        maps.iter()
            .find(|m| m.original_fd == fd)
            .unwrap()
            .program_access
    };
    assert_eq!(access(0), EbpfMapAccess::ReadWrite);
    assert_eq!(access(2), EbpfMapAccess::ReadOnly);
}

/// The load of a known extern is folded into a constant only if every path reaches it through the lddw
/// of the extern's address. A local call can enter at the load, with any value in the address register.
#[test]
fn extern_load_that_another_function_calls_into_is_kept() {
    let load = EbpfInst::new(LDX_W, 0, 2, 0, 0);
    for (entry, is_folded) in [(0, true), (1, false), (2, false)] {
        let programs = TestElf::default()
            .code(
                ".text",
                &[call_local(1 + entry), EXIT, lddw(2, 0, 0), ZERO, load, EXIT],
                &[(2, 2, R_BPF_64_64)],
            )
            .func("caller", 0, 0, 2)
            .func("callee", 0, 2, 4)
            .undefined("LINUX_KERNEL_VERSION")
            .load(".text");
        // Linking puts the callee after the two instructions of the caller.
        assert_eq!(programs[0].prog[4] != load, is_folded, "entry {entry}");
        assert_eq!(programs[1].prog[2] != load, is_folded, "entry {entry}");
    }
}

// ── CO-RE ───────────────────────────────────────────────────────────

const FIELD_BYTE_OFFSET: u32 = 0;
const FIELD_BYTE_SIZE: u32 = 1;
const FIELD_LSHIFT_U64: u32 = 4;
const FIELD_RSHIFT_U64: u32 = 5;
const TYPE_ID_LOCAL: u32 = 6;

fn int_type(size: u32) -> Vec<u32> {
    vec![1, 1 << 24, size, size * 8]
}

fn array_type(element: u32, count: u32) -> Vec<u32> {
    vec![0, 3 << 24, 0, element, 1, count]
}

/// A struct whose members are given by their type and by the offset field of their btf_member.
fn struct_type(kind_flag: bool, size: u32, members: &[(u32, u32)]) -> Vec<u32> {
    let info = u32::from(kind_flag) << 31 | 4 << 24 | members.len() as u32;
    let mut out = vec![5, info, size];
    for &(type_id, offset) in members {
        out.extend([7, type_id, offset]);
    }
    out
}

/// Adds .BTF with `types`, and .BTF.ext with CO-RE relocations of section xdp. Each names an
/// instruction, the type (numbered from 1), and the kind; all have the access string `access`.
fn with_core(elf: TestElf, types: &[Vec<u32>], access: &str, relos: &[(u32, u32, u32)]) -> TestElf {
    let strings = format!("\0int\0s\0f\0xdp\0{access}\0");
    let types = words(&types.concat());
    let header = [0x0001_eb9f, 24, 0, types.len() as u32, types.len() as u32];
    let mut btf = words(&header);
    btf.extend((strings.len() as u32).to_le_bytes());
    btf.extend(types);
    btf.extend(strings.bytes());

    let mut core = vec![16, 9, relos.len() as u32];
    for &(instruction, type_id, kind) in relos {
        core.extend([instruction * INSN as u32, type_id, 13, kind]);
    }
    let mut ext = words(&[0x0001_eb9f, 32, 0, 0, 0, 0, 0, core.len() as u32 * 4]);
    ext.extend(words(&core));
    elf.data(".BTF", btf).data(".BTF.ext", ext)
}

/// A program that starts with `inst`, which a relocation of `kind` against type 2 patches.
fn core_program(inst: &[EbpfInst], types: &[Vec<u32>], access: &str, kind: u32) -> TestElf {
    let mut insts = inst.to_vec();
    insts.extend([MOV_R0_0, MOV_R0_0, EXIT]);
    let elf = TestElf::default()
        .code("xdp", &insts, &[])
        .func("prog", 0, 0, insts.len() as u64);
    with_core(elf, types, access, &[(0, 2, kind)])
}

const PLACEHOLDER: EbpfInst = EbpfInst::new(MOV64_IMM, 0, 0, 0, -1);

#[track_caller]
fn core_value(types: &[Vec<u32>], access: &str, kind: u32) -> i32 {
    core_program(&[PLACEHOLDER], types, access, kind)
        .load("xdp")
        .remove(0)
        .prog[0]
        .imm
}

/// With the kind_flag clear, all 32 bits of a member's offset field are its offset. With it set, the
/// top 8 are the size of the bitfield.
#[test]
fn core_member_offsets_follow_the_kind_flag() {
    let plain = [int_type(4), struct_type(false, 8, &[(1, 32)])];
    assert_eq!(core_value(&plain, "0:0", FIELD_BYTE_OFFSET), 4);
    let large = [int_type(4), struct_type(false, 1 << 28, &[(1, 8 << 24)])];
    assert_eq!(core_value(&large, "0:0", FIELD_BYTE_OFFSET), 1 << 24);
    // 3 bits at bit 33: in the 4-byte unit at byte 4.
    let bitfield = [int_type(4), struct_type(true, 8, &[(1, 3 << 24 | 33)])];
    assert_eq!(core_value(&bitfield, "0:0", FIELD_BYTE_OFFSET), 4);
    assert_eq!(core_value(&bitfield, "0:0", FIELD_BYTE_SIZE), 4);
    assert_eq!(core_value(&bitfield, "0:0", FIELD_LSHIFT_U64), 60);
    assert_eq!(core_value(&bitfield, "0:0", FIELD_RSHIFT_U64), 61);
}

/// A bitfield that crosses a unit of its declared type is read through a larger one, and all of its
/// relocations describe that unit.
#[test]
fn core_bitfield_crossing_its_type_uses_a_larger_unit() {
    let types = [int_type(4), struct_type(true, 16, &[(1, 8 << 24 | 28)])];
    assert_eq!(core_value(&types, "0:0", FIELD_BYTE_OFFSET), 0);
    assert_eq!(core_value(&types, "0:0", FIELD_BYTE_SIZE), 8);
    assert_eq!(core_value(&types, "0:0", FIELD_LSHIFT_U64), 28);

    let types = [int_type(4), struct_type(true, 16, &[(1, 8 << 24 | 60)])];
    core_program(&[PLACEHOLDER], &types, "0:0", FIELD_BYTE_OFFSET)
        .rejects("xdp", "cannot be read with a 64-bit load");
}

/// The first accessor indexes the root type as an array element.
#[test]
fn core_root_accessor_scales_by_the_type() {
    let types = [int_type(4), struct_type(false, 8, &[(1, 32)])];
    assert_eq!(core_value(&types, "3:0", FIELD_BYTE_OFFSET), 28);
    core_program(&[PLACEHOLDER], &types, "1073741824:0", FIELD_BYTE_OFFSET)
        .rejects("xdp", "root index 1073741824 out of range");
}

#[test]
fn core_array_index_is_bounded_unless_the_array_is_flexible() {
    let types = |count: u32, members: &[(u32, u32)]| {
        [
            int_type(4),
            struct_type(false, 8, members),
            array_type(1, count),
        ]
    };
    // A zero-length array is flexible only as the last member.
    let last = types(0, &[(1, 0), (3, 32)]);
    assert_eq!(core_value(&last, "0:1:5", FIELD_BYTE_OFFSET), 24);
    let first = types(0, &[(3, 0), (1, 32)]);
    core_program(&[PLACEHOLDER], &first, "0:0:5", FIELD_BYTE_OFFSET)
        .rejects("xdp", "array index 5 out of bounds (size 0)");
    let sized = types(4, &[(1, 0), (3, 32)]);
    core_program(&[PLACEHOLDER], &sized, "0:1:4", FIELD_BYTE_OFFSET)
        .rejects("xdp", "array index 4 out of bounds (size 4)");
    core_program(&[PLACEHOLDER], &sized, "0:2", FIELD_BYTE_OFFSET)
        .rejects("xdp", "struct member index 2 out of bounds");
}

/// A type whose size does not fit 32 bits has no usable size: 0 or a wrapped product would misplace
/// the elements of an array of it.
#[test]
fn core_rejects_an_array_type_that_is_too_large() {
    let types = [
        int_type(8),
        struct_type(false, 8, &[(4, 0)]),
        array_type(1, (1 << 29) + 1),
        array_type(3, 0),
    ];
    core_program(&[PLACEHOLDER], &types, "0:0:1", FIELD_BYTE_OFFSET)
        .rejects("xdp", "is larger than 4 GiB");
}

#[test]
fn core_patches_only_what_libbpf_patches() {
    let types = [int_type(4), struct_type(false, 8, &[(1, 32)])];
    let program = |insts: &[EbpfInst], kind: u32| core_program(insts, &types, "0:0", kind);

    let load = EbpfInst::new(LDX_W, 0, 1, 0, 0);
    let patched = program(&[load], FIELD_BYTE_OFFSET).load("xdp").remove(0);
    assert_eq!((patched.prog[0].offset, patched.prog[0].imm), (4, 0));
    assert_eq!(patched.core_relocation_count, 1);

    // The new value replaces all 64 bits of the immediate of an lddw.
    let wide = [
        lddw(1, 0, -1),
        EbpfInst::new(LDDW_CONTINUATION_OPCODE, 0, 0, 0, -1),
    ];
    let patched = program(&wide, FIELD_BYTE_OFFSET).load("xdp").remove(0);
    assert_eq!((patched.prog[0].imm, patched.prog[1].imm), (4, 0));

    for (inst, kind, why) in [
        (
            EbpfInst::new(INST_OP_JA16, 0, 0, 0, 0),
            0,
            "cannot be relocated",
        ),
        (
            EbpfInst::new(INST_OP_JA32, 0, 0, 0, 0),
            0,
            "cannot be relocated",
        ),
        (
            EbpfInst::new(INST_OP_CALL, 0, 0, 0, 1),
            0,
            "cannot be relocated",
        ),
        (EXIT, 0, "cannot be relocated"),
        (
            EbpfInst::new(MOV64_IMM | INST_SRC_REG, 0, 1, 0, 0),
            0,
            "without an immediate operand",
        ),
        (load, FIELD_BYTE_SIZE, "other than a field byte offset"),
    ] {
        program(&[inst], kind).rejects("xdp", why);
    }
    program(&[lddw(1, INST_LD_MODE_MAP_FD, 0), ZERO], 0).rejects("xdp", "not a plain LDDW");
}

/// The id is that of the named type, not of what a typedef of it stands for.
#[test]
fn core_type_id_keeps_the_named_type() {
    let typedef = vec![5, 8 << 24, 1];
    let types = [int_type(4), typedef];
    assert_eq!(core_value(&types, "0", TYPE_ID_LOCAL), 2);
}

/// The loader folds the load of a known extern into a constant. libbpf patches the load instead.
#[test]
fn core_does_not_patch_what_another_relocation_rewrote() {
    let types = [int_type(4), struct_type(false, 8, &[(1, 32)])];
    let load = EbpfInst::new(LDX_W, 0, 2, 0, 0);
    let elf = |relocations: &[(u64, usize, u32)], relos: &[(u32, u32, u32)]| {
        let elf = TestElf::default()
            .code("xdp", &[lddw(2, 0, 0), ZERO, load, EXIT], relocations)
            .func("prog", 0, 0, 4)
            .undefined("LINUX_KERNEL_VERSION");
        with_core(elf, &types, "0:0", relos)
    };
    let is_extern = [(0, 1, R_BPF_64_64)];
    let relo = [(2, 2, FIELD_BYTE_OFFSET)];
    elf(&is_extern, &relo).rejects("xdp", "an instruction that another relocation rewrote");
    assert_ne!(elf(&is_extern, &[]).load("xdp")[0].prog[2], load);
    assert_eq!(elf(&[], &relo).load("xdp")[0].prog[2].offset, 4);
}

/// Linking copies a callee into its caller, and the relocation of its code shows in both copies.
#[test]
fn core_patches_every_copy_of_an_instruction() {
    let types = [int_type(4), struct_type(false, 8, &[(1, 32)])];
    let elf = TestElf::default()
        .code("xdp", &[call_local(1), EXIT, PLACEHOLDER, EXIT], &[])
        .func("main", 0, 0, 2)
        .func("sub", 0, 2, 2);
    let programs = with_core(elf, &types, "0:0", &[(2, 2, FIELD_BYTE_OFFSET)]).load("xdp");
    assert_eq!(programs[0].prog[2].imm, 4);
    assert_eq!(programs[1].prog[0].imm, 4);
}

// ── ElfObject ───────────────────────────────────────────────────────

/// A section that fails to load fails a request for its programs or for all programs, and no other.
#[test]
fn object_reports_the_section_that_failed_to_load() {
    let data = TestElf::default()
        .code("xdp", &[MOV_R0_0, EXIT], &[])
        .code("socket", &[MOV_R0_0], &[])
        .func("good", 0, 0, 2)
        .func("bad", 1, 0, 1)
        .build();
    let object = || ElfObject::from_bytes(data.clone(), "memory", EbpfVerifierOptions::default());
    let get = |section: &str, program: &str| {
        object()
            .get_programs(section, program, &mut LinuxPlatform::new())
            .map(|programs| programs.len())
            .map_err(|e| e.0)
    };
    assert_eq!(get("xdp", ""), Ok(1));
    assert_eq!(get("", "good"), Ok(1));
    let failure = "Section 'socket' failed to load: Function bad in section socket falls through";
    assert!(get("", "").unwrap_err().starts_with(failure));
    assert!(get("", "bad").unwrap_err().starts_with(failure));
    assert_eq!(get("tc", "").unwrap_err(), "Section not found");
    assert_eq!(
        get("xdp", "bad").unwrap_err(),
        "Program not found in section 'xdp': bad"
    );
    assert_eq!(get("", "none").unwrap_err(), "Program not found: none");

    let mut object = object();
    let programs = object.list_programs(&mut LinuxPlatform::new()).unwrap();
    let listed: Vec<_> = programs
        .iter()
        .map(|p| (p.function_name.as_str(), p.reject_load))
        .collect();
    assert_eq!(listed, [("good", false), ("bad", true)]);
}

/// An error can quote text of any length from the file, and is kept once for each program.
#[test]
fn object_bounds_the_errors_it_keeps() {
    let types = [int_type(4), struct_type(false, 8, &[(1, 32)])];
    let access = "9".repeat(100_000);
    let data = core_program(&[PLACEHOLDER], &types, &access, FIELD_BYTE_OFFSET).build();
    let mut object = ElfObject::from_bytes(data, "memory", EbpfVerifierOptions::default());
    let programs = object.list_programs(&mut LinuxPlatform::new()).unwrap();
    let reason = &programs[0].reject_load_reason;
    assert!(reason.contains("Invalid CO-RE access string"), "{reason}");
    assert!(reason.len() <= MAX_LOAD_ERROR_LENGTH + "...".len());
}
