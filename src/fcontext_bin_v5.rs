// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Reader for libselinux's **pre-TREE_LAYOUT** compiled
//! `file_contexts.bin` — the flat regex-array layout used by versions
//! 1–5. This is what current mainstream distributions still ship
//! (e.g. Fedora 41 / libselinux 3.7 writes **version 5**), so reading it
//! lets rsguard use the system's precompiled policy instead of always
//! falling back to the text `file_contexts`.
//!
//! Only **version 5** (`REGEX_ARCH`) is accepted. Versions 1–4 predate
//! 2017 and are not produced by any supported distribution; they are
//! rejected with an explicit error so the loader's fallback chain moves
//! on to the sibling text file. Version 6 is the [`crate::fcontext_bin`]
//! TREE_LAYOUT reader instead.
//!
//! ## Endianness
//!
//! Unlike v6 (which is `htobe*` big-endian), the v1–v5 writer used the
//! host's **native** byte order (`next_entry` is a raw `memcpy`). Every
//! rsguard target (x86_64/aarch64/armv7/i686, Linux/Android) is
//! little-endian, and a v5 file is consumed on the same architecture
//! that produced it, so this reader interprets the file as
//! little-endian. A big-endian host is rejected at the dispatch layer.
//!
//! ## What is parsed vs skipped
//!
//! rsguard recompiles every pattern from its `regex_str` through
//! [`crate::regex_compat`], exactly as for v6 and the text path, so the
//! embedded **PCRE2 serialized blob is skipped** (no PCRE2 link). The
//! stem table is a lookup optimization in libselinux; rsguard rebuilds
//! its own spec tree from each `regex_str` (which is the *full* anchored
//! pattern), so the stem table is parsed only to advance the cursor.
//!
//! Layout (little-endian; derived from libselinux `load_mmap` at the
//! commit before TREE_LAYOUT, `92306daf^`):
//!
//! ```text
//! [u32 magic = 0xf97cff8a]
//! [u32 version]                 accepted: 5
//! [u32 reg_version_len][bytes]  PCRE version string (skipped)
//! [u32 reg_arch_len   ][bytes]  PCRE arch string    (skipped)
//! [u32 stem_map_len]
//!   for each stem:
//!     [u32 stem_len]            EXCLUDING nul
//!     [stem_len + 1 bytes]      INCLUDING nul        (skipped)
//! [u32 regex_array_len]
//!   for each spec:
//!     [u32 ctx_len][bytes]      INCLUDING nul
//!     [u32 regex_len][bytes]    INCLUDING nul        full anchored pattern
//!     [u32 mode]                S_IFMT bits or 0
//!     [i32 stem_id]             (skipped)
//!     [u32 has_meta]            (recomputed on insert; skipped)
//!     [u32 prefix_len]          (recomputed on insert; skipped)
//!     [u32 blob_len][bytes]     PCRE2 serialized      (skipped)
//! ```

use crate::bytes::Bytes;
use crate::errors::*;
use crate::fcontext_bin_common::{read_nul_terminated_field, SELINUX_MAGIC_COMPILED_FCONTEXT};

/// The only pre-TREE_LAYOUT version rsguard reads.
const SELINUX_COMPILED_FCONTEXT_REGEX_ARCH: u32 = 5;

/// One spec lifted from a v5 binary. `mode` is raw `S_IFMT` bits (or 0
/// for "any"); the caller maps it through [`crate::label_file::FileKind`]
/// — note this differs from v6, which stores a `file_kind` enum byte.
pub(crate) struct BinV5Spec {
    pub regex_str: String,
    pub ctx_raw: String,
    pub mode: u32,
}

/// Parse a little-endian v5 `file_contexts.bin` into a flat spec list.
///
/// Returns `Err` for a non-v5 magic/version (so the caller falls back to
/// text) and for any framing/UTF-8/bounds violation. Every length read
/// from the (untrusted) file is bounds-checked by [`Bytes`].
pub(crate) fn parse(buf: &[u8]) -> Result<Vec<BinV5Spec>> {
    let mut r = Bytes::from(buf);

    let magic = r.read_u32_le()?;
    if magic != SELINUX_MAGIC_COMPILED_FCONTEXT {
        return Err(Error::invalid_data("fcontext_bin_v5: bad magic"));
    }
    let version = r.read_u32_le()?;
    if version != SELINUX_COMPILED_FCONTEXT_REGEX_ARCH {
        // v1–v4 (legacy) or anything else: not handled here. v6 is
        // big-endian and routed to `fcontext_bin` before reaching us.
        log::debug!(
            "fcontext_bin_v5: unsupported version {} (only v5 flat layout is read)",
            version
        );
        return Err(Error::invalid_data(
            "fcontext_bin_v5: unsupported pre-TREE_LAYOUT version",
        ));
    }

    // reg_version (v>=2) and reg_arch (v>=5) strings — both present at
    // v5. Skipped: a mismatch only means the precompiled blob is
    // unusable, and we always recompile anyway.
    let reg_version_len = r.read_u32_le()? as usize;
    r.skip(reg_version_len)?;
    let reg_arch_len = r.read_u32_le()? as usize;
    r.skip(reg_arch_len)?;

    // Stem table: index optimization only. Parse to advance the cursor.
    let stem_map_len = r.read_u32_le()?;
    for _ in 0..stem_map_len {
        let stem_len = r.read_u32_le()? as usize;
        // length EXCLUDES the trailing nul, so skip stem_len + 1.
        let with_nul = stem_len.checked_add(1).ok_or_else(Error::not_enough_data)?;
        r.skip(with_nul)?;
    }

    let regex_array_len = r.read_u32_le()?;
    // Cap the pre-allocation: each spec needs >= ~30 bytes on disk, so a
    // hostile count far larger than the file can hold won't pre-allocate
    // unboundedly (the loop still bounds-checks every read).
    let cap = (regex_array_len as usize).min(r.remaining() / 16);
    let mut specs = Vec::with_capacity(cap);

    for _ in 0..regex_array_len {
        let ctx_raw = read_nul_terminated_str(&mut r, "ctx")?;
        let regex_str = read_nul_terminated_str(&mut r, "regex_str")?;
        let mode = r.read_u32_le()?;
        r.skip(4)?; // stem_id: i32 (unused — tree rebuilt from regex_str)
        r.skip(4)?; // has_meta: u32 (recomputed by insert_spec)
        r.skip(4)?; // prefix_len: u32 (recomputed by insert_spec)

        // Precompiled PCRE2 blob: [u32 len][len bytes] — skipped.
        //
        // The length is little-endian like every other v5 field: in the v5
        // era libselinux's `regex_writef` wrote it writer-native. (The
        // `htobe32`/`be32toh` byte-swap on this length seen in current
        // upstream `regex.c` is part of the later big-endian-portability
        // work that landed around v6/TREE_LAYOUT — it does not apply to v5.)
        // Verified against a real libselinux-3.7 `sefcontext_compile` output:
        // the blob length lands exactly on the `S2RP` PCRE2 serialize magic
        // only when read little-endian.
        let blob_len = r.read_u32_le()? as usize;
        r.skip(blob_len)?;

        specs.push(BinV5Spec {
            regex_str,
            ctx_raw,
            mode,
        });
    }

    Ok(specs)
}

/// Read a `[u32 len][len bytes]` string whose `len` **includes** the
/// trailing NUL (the v5 convention for ctx and regex_str). Only the u32 LE
/// length framing is v5-specific; the body validation is shared with v6
/// via [`read_nul_terminated_field`]. v5 places no leading-NUL restriction
/// on the body (unlike v6), so `reject_leading_nul` is `false`.
fn read_nul_terminated_str(r: &mut Bytes<'_>, what: &'static str) -> Result<String> {
    let len = r.read_u32_le()? as usize;
    read_nul_terminated_field(r, len, false, what)
}

#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "android"))]
mod tests {
    use super::*;

    /// Minimal hand-built v5 (little-endian) buffer builder.
    struct Builder(Vec<u8>);
    impl Builder {
        fn new() -> Self {
            let mut b = Vec::new();
            b.extend_from_slice(&SELINUX_MAGIC_COMPILED_FCONTEXT.to_le_bytes());
            b.extend_from_slice(&5u32.to_le_bytes()); // version
            b.extend_from_slice(&0u32.to_le_bytes()); // reg_version_len
            b.extend_from_slice(&0u32.to_le_bytes()); // reg_arch_len
            b.extend_from_slice(&0u32.to_le_bytes()); // stem_map_len
            Builder(b)
        }
        fn specs(mut self, specs: &[(&str, &str, u32, bool)]) -> Vec<u8> {
            self.0
                .extend_from_slice(&(specs.len() as u32).to_le_bytes());
            for &(ctx, regex, mode, meta) in specs {
                for s in [ctx, regex] {
                    let len = (s.len() + 1) as u32; // INCLUDING nul
                    self.0.extend_from_slice(&len.to_le_bytes());
                    self.0.extend_from_slice(s.as_bytes());
                    self.0.push(0);
                }
                self.0.extend_from_slice(&mode.to_le_bytes());
                self.0.extend_from_slice(&(-1i32).to_le_bytes()); // stem_id
                self.0.extend_from_slice(&(meta as u32).to_le_bytes());
                self.0.extend_from_slice(&0u32.to_le_bytes()); // prefix_len
                self.0.extend_from_slice(&0u32.to_le_bytes()); // blob_len = 0
            }
            self.0
        }
    }

    #[test]
    fn parses_literal_and_regex_specs() {
        let buf = Builder::new().specs(&[
            (
                "system_u:object_r:passwd_t:s0",
                "/etc/passwd",
                0o100000,
                false,
            ),
            ("system_u:object_r:bin_t:s0", "/bin/.*", 0, true),
        ]);
        let specs = parse(&buf).expect("parse v5");
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].regex_str, "/etc/passwd");
        assert_eq!(specs[0].ctx_raw, "system_u:object_r:passwd_t:s0");
        assert_eq!(specs[0].mode, 0o100000);
        assert_eq!(specs[1].regex_str, "/bin/.*");
        assert_eq!(specs[1].mode, 0);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut buf = Builder::new().specs(&[]);
        buf[0] ^= 0xff;
        assert!(parse(&buf).is_err());
    }

    #[test]
    fn rejects_non_v5_version() {
        let mut buf = Builder::new().specs(&[]);
        buf[4] = 6; // version field (LE u32 at offset 4)
        assert!(parse(&buf).is_err());
    }

    #[test]
    fn skips_pcre_blob_to_stay_framed() {
        // A non-empty blob between two specs must be skipped so the
        // second spec still parses.
        let mut b = Vec::new();
        b.extend_from_slice(&SELINUX_MAGIC_COMPILED_FCONTEXT.to_le_bytes());
        b.extend_from_slice(&5u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes()); // reg_version_len
        b.extend_from_slice(&0u32.to_le_bytes()); // reg_arch_len
        b.extend_from_slice(&0u32.to_le_bytes()); // stem_map_len
        b.extend_from_slice(&2u32.to_le_bytes()); // regex_array_len
        let mut push_spec = |ctx: &str, rgx: &str, blob: &[u8]| {
            for s in [ctx, rgx] {
                b.extend_from_slice(&((s.len() + 1) as u32).to_le_bytes());
                b.extend_from_slice(s.as_bytes());
                b.push(0);
            }
            b.extend_from_slice(&0u32.to_le_bytes()); // mode
            b.extend_from_slice(&(-1i32).to_le_bytes()); // stem_id
            b.extend_from_slice(&0u32.to_le_bytes()); // has_meta
            b.extend_from_slice(&0u32.to_le_bytes()); // prefix_len
            b.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            b.extend_from_slice(blob);
        };
        push_spec("u:r:a_t:s0", "/a", &[0xde, 0xad, 0xbe, 0xef]);
        push_spec("u:r:b_t:s0", "/b", &[]);
        let specs = parse(&b).expect("parse with blob");
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[1].regex_str, "/b");
        assert_eq!(specs[1].ctx_raw, "u:r:b_t:s0");
    }

    #[test]
    fn rejects_truncated_buffer() {
        let full = Builder::new().specs(&[("u:r:t:s0", "/x", 0, false)]);
        // Drop the trailing blob_len/blob so the last spec is incomplete.
        assert!(parse(&full[..full.len() - 2]).is_err());
    }

    #[test]
    fn rejects_field_without_nul() {
        // ctx_len claims 4 but the 4 bytes have no terminating NUL.
        let mut b = Vec::new();
        b.extend_from_slice(&SELINUX_MAGIC_COMPILED_FCONTEXT.to_le_bytes());
        b.extend_from_slice(&5u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes()); // 1 spec
        b.extend_from_slice(&4u32.to_le_bytes()); // ctx_len = 4
        b.extend_from_slice(b"abcd"); // no NUL at [3]
        assert!(parse(&b).is_err());
    }
}
