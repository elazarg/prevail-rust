// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#![no_main]

use libfuzzer_sys::fuzz_target;
use prevail::elf_loader::read_elf;
use prevail::linux::linux_platform::LinuxPlatform;
use prevail::spec::config::EbpfVerifierOptions;
use prevail::verify::verify;

fuzz_target!(|data: &[u8]| {
    if data.len() > 512_000 {
        return;
    }

    let platform = LinuxPlatform::new();
    let opts = EbpfVerifierOptions {
        mock_map_fds: true,
        ..EbpfVerifierOptions::default()
    };

    let Ok(raw_progs) = read_elf(data, "fuzz.o", "", "", &opts, &platform) else {
        return;
    };
    for raw_prog in &raw_progs {
        let _ = verify(&raw_prog.prog, &raw_prog.info, &platform, &opts);
    }
});
