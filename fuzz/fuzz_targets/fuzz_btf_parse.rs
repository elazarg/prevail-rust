// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#![no_main]

use libfuzzer_sys::fuzz_target;
use prevail::fuzzing::parse_btf;

fuzz_target!(|data: &[u8]| {
    if data.len() > 512_000 {
        return;
    }
    parse_btf(data);
});
