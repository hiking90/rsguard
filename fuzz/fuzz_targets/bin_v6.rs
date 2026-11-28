// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Fuzz the v6 (TREE_LAYOUT, big-endian) `file_contexts.bin` reader.
//!
//! Counterpart to libselinux's `selabel_file_compiled-fuzzer` for the
//! layout libselinux 3.10's `sefcontext_compile` writes. The input
//! goes through `LabelFile::from_bytes`, so the run covers the node
//! tree parse, the graft into the live spec tree, regex compilation and
//! lookups. Any input must come back as `Err` or a loaded `LabelFile`,
//! never a panic.
//!
//! The big-endian magic is prepended unless the input already starts
//! with it, so every input reaches the v6 reader and a real
//! `file_contexts.bin` can seed the corpus unchanged.

#![no_main]

use libfuzzer_sys::fuzz_target;

mod common;

fuzz_target!(|data: &[u8]| {
    common::load_and_probe(&common::with_magic(data, common::MAGIC.to_be_bytes()));
});
