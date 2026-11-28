// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Fuzz the pure-Rust compiled-archive (`file_contexts.bin.ra`) reader.
//!
//! This is rsguard's counterpart to libselinux's
//! `selabel_file_compiled-fuzzer`. `read_archive` maps a serialized
//! regex-automata DFA archive out of an untrusted byte buffer: it walks
//! length prefixes, alignment padding, and node/offset tables where a
//! parser bug means an out-of-bounds read or a panic, not merely a
//! wrong label. The contract under test is simple — any malformed blob
//! must come back as `Err`, never crash.
//!
//! `expected = None` skips the SHA-256 stamp check so the fuzzer
//! reaches the structural parse instead of bailing at the digest gate.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = rsguard::__bench::read_archive(data, None);
    // Same bytes through the standalone DFA deserializer — the other
    // place untrusted lengths drive regex-automata's loader.
    let _ = rsguard::__bench::deserialize_dfa(data);
});
