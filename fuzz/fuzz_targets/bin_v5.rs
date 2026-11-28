// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Fuzz the v5 (flat, little-endian) `file_contexts.bin` reader.
//!
//! v5 is the layout libselinux 3.7 writes (Fedora 41, for one). The
//! input goes through `LabelFile::from_bytes`, so the run covers the
//! flat spec array parse, `insert_spec` with its regex translation and
//! DFA compile, and lookups. Any input must come back as `Err` or a
//! loaded `LabelFile`, never a panic.
//!
//! The little-endian magic is prepended unless the input already starts
//! with it, so every input reaches the v5 reader and a real v5
//! `file_contexts.bin` can seed the corpus unchanged.

#![no_main]

use libfuzzer_sys::fuzz_target;

mod common;

fuzz_target!(|data: &[u8]| {
    common::load_and_probe(&common::with_magic(data, common::MAGIC.to_le_bytes()));
});
