// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Regression tests for reading compiled `file_contexts.bin` in both
//! supported layouts, focused on per-spec **file-kind** decoding (the
//! part with the most format-specific traps).
//!
//! Fixtures are **real** compiled binaries, both produced from the same
//! `tests/corpus/typed_kinds.fc` (one rule per kind marker: `--`, `-d`,
//! `-c`, `-b`, `-s`, `-p`, `-l`, plus an unmarked wildcard):
//!   * `typed_kinds.fc.bin`    — libselinux 3.10 `sefcontext_compile`,
//!     v6 TREE_LAYOUT, big-endian, `file_kind` enum byte.
//!   * `typed_kinds.v5.fc.bin` — libselinux 3.7 `sefcontext_compile`,
//!     v5 flat layout, little-endian, raw `S_IFMT` mode bits.
//!
//! Why this exists: the differential-vs-libselinux test loads the text
//! `file_contexts`, and the `.bin.ra` round-trip queries only with
//! mode 0 — so the `.bin` kind-decode path was historically unexercised.
//! These load the real `.bin`s and look up each path *with its specific
//! st_mode*, which forces correct kind discrimination, and additionally
//! assert that text / v5 / v6 loads of the same policy agree.
//!
//! Fixtures are embedded with `include_bytes!` and loaded with
//! [`LabelFile::from_bytes`], so this builds and runs on Android too.
//! One test also writes them to files to check that a file load and a
//! memory load of the same bytes agree.

#![cfg(any(target_os = "linux", target_os = "android"))]

use std::path::PathBuf;

use rsguard::LabelFile;

mod support;

/// v6 TREE_LAYOUT (libselinux 3.10), big-endian.
const TYPED_KINDS_V6_BIN: &[u8] = include_bytes!("corpus/typed_kinds.fc.bin");
/// v5 flat layout (libselinux 3.7), little-endian.
const TYPED_KINDS_V5_BIN: &[u8] = include_bytes!("corpus/typed_kinds.v5.fc.bin");
/// The text source both binaries were compiled from.
const TYPED_KINDS_FC: &[u8] = include_bytes!("corpus/typed_kinds.fc");

// st_mode type bits (octal), matching libc's S_IF* on Linux/Android.
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const S_IFCHR: u32 = 0o020000;
const S_IFBLK: u32 = 0o060000;
const S_IFIFO: u32 = 0o010000;
const S_IFLNK: u32 = 0o120000;
const S_IFSOCK: u32 = 0o140000;

/// (path, st_mode, expected type) — one entry per kind in typed_kinds.fc.
const CASES: &[(&str, u32, &str)] = &[
    ("/test/reg", S_IFREG, "reg_t"),
    ("/test/dir", S_IFDIR, "dir_t"),
    ("/test/chr", S_IFCHR, "chr_t"),
    ("/test/blk", S_IFBLK, "blk_t"),
    ("/test/sock", S_IFSOCK, "sock_t"),
    ("/test/fifo", S_IFIFO, "fifo_t"),
    ("/test/lnk", S_IFLNK, "lnk_t"),
    ("/test/any", 0, "any_t"),
];

const FIXTURES: &[(&str, &[u8])] = &[
    ("text", TYPED_KINDS_FC),
    ("v5", TYPED_KINDS_V5_BIN),
    ("v6", TYPED_KINDS_V6_BIN),
];

fn load(bytes: &[u8], tag: &str) -> LabelFile {
    LabelFile::from_bytes(bytes)
        .unwrap_or_else(|e| panic!("rsguard must load the real {tag} fixture: {e}"))
}

/// The label every case resolves to, in `CASES` order.
fn lookups(label: &LabelFile) -> Vec<Option<String>> {
    CASES
        .iter()
        .map(|&(path, mode, _)| label.lookup(path, mode).ok().map(|r| r.raw().to_owned()))
        .collect()
}

fn assert_cases(label: &LabelFile, tag: &str) {
    for &(path, mode, want) in CASES {
        let rec = label
            .lookup(path, mode)
            .unwrap_or_else(|e| panic!("[{tag}] lookup({path}, mode={mode:#o}) failed: {e}"));
        assert!(
            rec.raw().contains(want),
            "[{tag}] lookup({path}, mode={mode:#o}) = {:?}, expected type {want}",
            rec.raw()
        );
    }
}

#[test]
fn v6_bin_typed_lookups_match_libselinux_kinds() {
    assert_cases(&load(TYPED_KINDS_V6_BIN, "v6"), "v6");
}

#[test]
fn v5_bin_typed_lookups_match_libselinux_kinds() {
    assert_cases(&load(TYPED_KINDS_V5_BIN, "v5"), "v5");
}

/// The core cross-format invariant: loading the *same* policy as text,
/// as a v5 `.bin`, and as a v6 `.bin` must yield byte-identical lookups
/// for every (path, mode). This is what catches endianness, file_kind
/// numbering, and stem-reconstruction drift between the three readers.
#[test]
fn text_v5_v6_lookups_agree() {
    let text = lookups(&load(TYPED_KINDS_FC, "text"));
    for &(tag, bytes) in &FIXTURES[1..] {
        assert_eq!(text, lookups(&load(bytes, tag)), "text vs {tag} diverge");
    }
}

/// A directory under cargo's per-target temp dir, removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `open` and `from_bytes` share the format dispatch; the same bytes
/// must give the same specs either way.
#[test]
fn file_and_memory_loads_agree() {
    let scratch =
        Scratch(support::target_tmpdir().join(format!("bin_file_kind-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&scratch.0);
    std::fs::create_dir_all(&scratch.0).expect("create scratch dir");

    for &(tag, bytes) in FIXTURES {
        let path = scratch.0.join(format!("{tag}.fc"));
        std::fs::write(&path, bytes).expect("write fixture");
        let from_file = LabelFile::builder()
            .path(&path)
            .base_only(true)
            .build()
            .unwrap_or_else(|e| panic!("open {tag} fixture: {e}"));
        let from_memory = load(bytes, tag);
        assert_eq!(from_file.paths(), std::slice::from_ref(&path));
        assert!(from_memory.paths().is_empty());
        assert_eq!(from_file.num_specs(), from_memory.num_specs(), "{tag}");
        assert_eq!(lookups(&from_file), lookups(&from_memory), "{tag}");
    }
}

/// A v6 file kind byte above `LABEL_FILE_KIND_REG` (7) fails the load,
/// as in libselinux 3.11. rsguard used to read it as "any kind".
#[test]
fn v6_rejects_a_file_kind_above_regular() {
    // A literal spec stores its literal match NUL-terminated, then the
    // kind byte. `/test/dir\0` appears twice (regex string, literal
    // match); the kind follows the second.
    let needle = b"/test/dir\0";
    let at = TYPED_KINDS_V6_BIN
        .windows(needle.len())
        .rposition(|w| w == needle)
        .expect("fixture has /test/dir")
        + needle.len();
    assert_eq!(TYPED_KINDS_V6_BIN[at], 1, "-d is LABEL_FILE_KIND_DIR");

    for (byte, loads) in [(7u8, true), (8, false), (255, false)] {
        let mut bin = TYPED_KINDS_V6_BIN.to_vec();
        bin[at] = byte;
        assert_eq!(
            LabelFile::from_bytes(&bin).is_ok(),
            loads,
            "kind byte {byte}"
        );
    }
}
