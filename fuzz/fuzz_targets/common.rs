// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Helpers shared by the `LabelFile` fuzz targets.

use std::borrow::Cow;

/// `SELINUX_MAGIC_COMPILED_FCONTEXT`, the first word of a compiled
/// `file_contexts.bin`: big-endian in v6, little-endian in v5.
#[allow(dead_code)] // `text_fc` feeds its input unchanged.
pub const MAGIC: u32 = 0xf97c_ff8a;

/// `data` with `magic` in front, unless it already starts with it.
/// Prepending sends every input to the binary reader the target is for;
/// leaving a real `.bin` untouched lets it seed the corpus as is.
#[allow(dead_code)] // `text_fc` feeds its input unchanged.
pub fn with_magic(data: &[u8], magic: [u8; 4]) -> Cow<'_, [u8]> {
    if data.starts_with(&magic) {
        Cow::Borrowed(data)
    } else {
        let mut buf = Vec::with_capacity(4 + data.len());
        buf.extend_from_slice(&magic);
        buf.extend_from_slice(data);
        Cow::Owned(buf)
    }
}

/// Load `data` and run a few lookups, so lookup-side bugs (dead DFA
/// states, panics on regex specs) surface as well as parse-time ones.
pub fn load_and_probe(data: &[u8]) {
    let Ok(label) = rsguard::LabelFile::from_bytes(data) else {
        return;
    };
    for (path, mode) in [
        ("/etc/passwd", 0o100000),
        ("/var/log/messages", 0),
        ("/home/user/.bashrc", 0o100000),
        ("/dev/null", 0o020000),
        ("/usr/local/bin", 0o040000),
        ("/test/reg", 0o100000),
    ] {
        let _ = label.lookup(path, mode);
    }
    let _ = label.partial_match("/usr/");
}
