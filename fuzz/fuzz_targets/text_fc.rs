// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Fuzz the text `file_contexts` parse → regex-compat → DFA-compile
//! pipeline.
//!
//! This is rsguard's counterpart to libselinux's
//! `selabel_file_text-fuzzer`. The input goes straight to
//! `LabelFile::from_bytes`; a few probe lookups then drive the compiled
//! spec tree. Parsing and compiling arbitrary bytes must surface as
//! `Err` or a clean miss — never a panic.
//!
//! Inputs that happen to start with a compiled-`.bin` magic go to the
//! v5/v6 readers instead, as they would from a file; `bin_v5` and
//! `bin_v6` cover those readers directly.

#![no_main]

use libfuzzer_sys::fuzz_target;

mod common;

fuzz_target!(|data: &[u8]| {
    common::load_and_probe(data);
});
