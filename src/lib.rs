// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! PREVAIL, an eBPF verifier based on abstract interpretation.
//!
//! - [`elf_loader`] reads the programs of an object file.
//! - [`verify`] verifies a program and explains the verdict.
//! - [`spec`] has the options, and the metadata of programs and maps.
//! - [`platform`] describes a runtime: its helpers, map types and program types. [`linux`] is Linux.
//! - [`ir`] has the instructions of a decoded program, and [`printing`] prints them.
//!
//! The abstract domains and the analysis itself are private: they change with every improvement of
//! the analysis. A type that a public item mentions must be public under a name of its own, which
//! `unnameable_types` checks.

#![deny(unnameable_types)]

pub mod arith;
pub(crate) mod btf;
pub mod cfg;
pub mod crab;
pub mod elf_loader;
pub(crate) mod fwd_analyzer;
pub mod ir;
pub mod linux;
pub mod platform;
pub mod printing;
pub mod result;
pub mod spec;
pub mod verify;

/// Entry points for the fuzz targets, not for use.
#[doc(hidden)]
pub mod fuzzing {
    /// Parses a `.BTF` section.
    pub fn parse_btf(data: &[u8]) {
        let _ = crate::btf::parse::parse_types(data);
    }
}
