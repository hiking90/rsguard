// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! `.bin.ra` — rsguard's pure-Rust precompiled file_contexts format.
//!
//! ## Motivation
//!
//! libselinux's `file_contexts.bin` (v5 and v6) embeds each regex as a
//! pattern compiled and serialized by PCRE2 (`pcre2_serialize_encode`):
//! bytecode for PCRE2's backtracking matcher, which only the PCRE2 C
//! library of the same version, pointer and `PCRE2_SIZE` width, and
//! byte order can load. rsguard reads only the regex source string out
//! of such a binary and builds each DFA from it on the first lookup
//! that reaches the spec (a validating load builds them all at load).
//!
//! `.bin.ra` ("RA" = regex-automata) replaces the PCRE2 blob with a
//! serialized regex-automata DFA per regex spec, so that first lookup
//! checks and maps the stored DFA instead of building one.
//!
//! ## On-disk layout
//!
//! Multi-byte integers are little-endian (the byte order the file was
//! written on; the header records this so cross-arch loads can
//! diagnose mismatches gracefully).
//!
//! ```text
//! [u32 magic           = 0x5241_4243 ("CBAR" — RA Binary Compiled, LE)]
//! [u16 format_vers     = 5]
//! [u8  endianness      = 0:little, 1:big]
//! [u8  dfa_kind        = 0:dense, 1:sparse]     ← archive-wide encoding
//! [u32 ra_ver_len][ra_ver_bytes]              ← regex-automata release line
//! [u8 src_sha256[32]]                          ← sha256 of original text
//! [u32 sidtab_n][u16 ctx_len][ctx bytes]...    ← string interning table
//! [u32 node_count]
//!   per node:
//!     [u32 parent_idx | 0xFFFFFFFF for root]
//!     [u16 stem_len][stem bytes]
//!     [u32 lit_n]
//!       per lit: [u32 ctx_id][u32 lineno][u16 rs_len][rs][u16 lm_len][lm][u8 fk]
//!     [u32 rx_n]
//!       per rx:
//!         [u32 ctx_id]
//!         [u32 lineno]
//!         [u16 rs_len][rs]
//!         [u16 prefix_len][u8 fk]
//!         [u32 dfa_len][0–7 NUL pad to 8-byte align][DFA bytes]  ← per dfa_kind
//! ```
//!
//! ## DFA encoding (`dfa_kind`)
//!
//! - **Dense (default, kind=0)**: every spec's `dfa_bytes` is the output
//!   of `dense::DFA::to_bytes_little_endian`. Larger on disk but each
//!   byte of input pays one transition-table lookup (O(input) matching).
//! - **Sparse (opt-in, kind=1)**: `sparse::DFA::to_bytes_little_endian`.
//!   ~40-50% smaller on disk and in memory, but matching is 2× slower
//!   because each step does a linear/binary search through the packed
//!   transition list. Pick this when disk size is the binding
//!   constraint (Android system partition, embedded images).
//!
//! ## Compatibility
//!
//! Each `.bin.ra` records the `regex-automata` release line it was
//! written with ([`ra_version`], `"0.4"`), not the exact version. If
//! the loader's line differs, deserialization is short-circuited and
//! the caller's fallback chain moves on to `<path>` or `<path>.bin`.
//! Same idea for endianness mismatches and sha256 stamp mismatches
//! against the source text. `docs/bin-ra.md` describes this for users.
//!
//! Writers should always re-emit the file when any input changes.
//! Readers are tolerant of mismatch (fall back to text) but never
//! silently accept stale data.

use std::borrow::Cow;
use std::path::Path;

use regex_automata::dfa::dense::DFA as DenseDFA;

use crate::bytes::Bytes;
use crate::errors::*;
use crate::fcontext_bin_common::lookup_sid;
/// Encoding of every regex spec's `dfa_bytes` in an archive: the writer
/// picks one and stamps it in the header.
pub(crate) use crate::label_file::BinRaEncoding as DfaKind;
use crate::label_file::FileKind;

/// Magic at the head of every .bin.ra. "CBAR" in little-endian read order.
pub const MAGIC: u32 = 0x5241_4243;

/// Current writer format version. Bumped when on-disk layout changes
/// in a non-backward-compatible way.
///
/// History:
/// - 1: dense-only, `reserved` byte after `endianness`
/// - 2: per-archive `dfa_kind` byte at the `reserved` slot
/// - 3: each regex spec's `dfa_bytes` is preceded by 0–7 NUL padding
///   bytes so the blob starts on an 8-byte boundary from the archive
///   base. With `mmap` returning page-aligned addresses, that
///   transitively makes the absolute address of every DFA blob
///   8-byte aligned — required for `dense::DFA::from_bytes` (which
///   checks `align_of::<StateID>() == 4` on the input slice) and
///   harmless for sparse DFAs (alignment 1). The blob holds the DFA
///   without regex-automata's own leading padding, which is sized for
///   the address of the writer's buffer.
/// - 4: same layout; each DFA matches the whole key as `^(?:re)$`
///   (libselinux 3.12's anchoring). A version 3 DFA was built from
///   `^re$`, which anchors only the outer branches of a top-level `|`,
///   so those archives are refused and the text source is read.
/// - 5: each literal spec records its line number, as each regex spec
///   already did. A version 4 archive gave every literal line 0, so the
///   spec order of the 3.0–3.7 `security.sehash` digest (Android's) and
///   of an Android lookup differed from the text's; those archives are
///   refused and the text source is read.
pub const FORMAT_VERS: u16 = 5;

/// Alignment, in bytes, that every regex spec's `dfa_bytes` blob is
/// padded to from the archive base.
///
/// 8 is picked because:
/// - `regex_automata::dfa::dense::DFA::from_bytes` requires
///   alignment of `align_of::<StateID>() == 4`, but
/// - the upstream `wire::alloc_aligned_buffer<T>` helper caps at 8 and
///   the `skip_initial_padding` reader tolerates up to 7 NUL bytes —
///   matching that cap keeps us forward-compatible if a future
///   regex-automata version tightens the requirement.
pub const DFA_ALIGNMENT: usize = 8;

const ENDIAN_LITTLE: u8 = 0;
const ENDIAN_BIG: u8 = 1;

/// The encoding a header `dfa_kind` byte names. The reader rejects a
/// byte it doesn't know how to decode so the caller's text fallback
/// chain takes over.
fn dfa_kind_from_u8(v: u8) -> Result<DfaKind> {
    match v {
        0 => Ok(DfaKind::Dense),
        1 => Ok(DfaKind::Sparse),
        _ => Err(Error::invalid_data("fcontext_bin_ra: unknown dfa_kind")),
    }
}

/// Length of a SHA-256 digest, used to stamp source identity.
pub const SHA256_LEN: usize = 32;

/// In-memory mirror of a `.bin.ra` file. Reader produces this; writer
/// consumes it. Callers (today: [`crate::LabelFile`]) graft the tree
/// into their live spec tree, re-using the DFAs verbatim.
#[derive(Debug)]
pub(crate) struct RaArchive {
    /// SHA-256 of the original text `file_contexts` that produced this
    /// archive. Mismatch with the live text triggers a text reload.
    pub src_sha256: [u8; SHA256_LEN],
    /// `regex-automata` release line ([`ra_version`]). Mismatch with the
    /// loader's version triggers a text reload.
    pub ra_version: String,
    /// Encoding shared by every regex spec's `dfa_bytes` in this
    /// archive. Stamped by the writer, validated by the reader.
    pub dfa_kind: DfaKind,
    /// Interned context strings; specs reference them by 1-based id.
    /// `Cow::Borrowed` when read from mmap, `Cow::Owned` from `read()`
    /// or the writer.
    pub sidtab: Vec<Cow<'static, str>>,
    /// Flat node list. `parent` points back into this Vec; `root`
    /// is the node with `parent == None`.
    pub nodes: Vec<RaNode>,
}

/// A spec node carrying its stem, literal/regex specs, and a single
/// parent backlink. Children are recovered by scanning for nodes
/// whose `parent` equals self's index — the writer guarantees a
/// pre-order traversal so children always appear after their parent.
#[derive(Debug, Default)]
pub(crate) struct RaNode {
    pub parent: Option<u32>,
    pub stem: Cow<'static, str>,
    pub literal_specs: Vec<RaLiteralSpec>,
    pub regex_specs: Vec<RaRegexSpec>,
}

#[derive(Debug)]
pub(crate) struct RaLiteralSpec {
    pub ctx_raw: Cow<'static, str>,
    pub lineno: u32,
    pub regex_str: Cow<'static, str>,
    pub literal_match: Cow<'static, str>,
    pub file_kind: FileKind,
}

#[derive(Debug)]
pub(crate) struct RaRegexSpec {
    pub ctx_raw: Cow<'static, str>,
    pub lineno: u32,
    pub regex_str: Cow<'static, str>,
    pub prefix_len: u16,
    pub file_kind: FileKind,
    /// Serialized DFA bytes for `from_bytes`.
    ///
    /// - [`Cow::Owned`] when the archive was parsed from a heap buffer
    ///   (legacy `read()` path, writer-side construction).
    /// - [`Cow::Borrowed`] when the archive was parsed from an
    ///   `mmap`-backed buffer (zero-copy `read_mmap` path). The borrow
    ///   is laundered to `'static` and the caller is responsible for
    ///   keeping the underlying [`crate::mmap::Mmap`] alive for at
    ///   least as long as this spec — today that means stashing the
    ///   `Arc<Mmap>` on the consuming [`crate::label_file::LabelFile`]
    ///   so field-drop order tears down the borrows first.
    pub dfa_bytes: Cow<'static, [u8]>,
}

/// Compute SHA-256 of the original text source so the archive can be
/// invalidated when the source changes.
pub fn sha256_of(text: &[u8]) -> [u8; SHA256_LEN] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(text);
    let out = h.finalize();
    let mut buf = [0u8; SHA256_LEN];
    buf.copy_from_slice(&out);
    buf
}

/// The `regex-automata` release line baked into the archive header.
/// Writer and reader must agree; a mismatch invalidates the archive,
/// because regex-automata guarantees that serialized DFAs deserialize
/// only within semver-compatible releases.
pub fn ra_version() -> &'static str {
    // The crate doesn't expose its own version at runtime, so we
    // hard-code the line that goes into Cargo.toml. Bump here when
    // bumping the dep.
    "0.4"
}

// ============================================================================
// Writer
// ============================================================================

/// Serialize an [`RaArchive`] to the on-disk byte sequence. Always
/// writes little-endian so cross-arch readers have one canonical form
/// to interpret (the endianness byte records this).
pub(crate) fn write(archive: &RaArchive) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64 * 1024);

    // Header
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.extend_from_slice(&FORMAT_VERS.to_le_bytes());
    out.push(ENDIAN_LITTLE);
    out.push(archive.dfa_kind as u8);
    let ver_bytes = archive.ra_version.as_bytes();
    out.extend_from_slice(&(ver_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(ver_bytes);
    out.extend_from_slice(&archive.src_sha256);

    // sidtab
    let nel = archive.sidtab.len();
    if nel > u32::MAX as usize {
        return Err(Error::invalid_data("fcontext_bin_ra: sidtab too large"));
    }
    out.extend_from_slice(&(nel as u32).to_le_bytes());
    // Each context's 1-based id, its first position in the table.
    let mut ids: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
    for (i, ctx) in archive.sidtab.iter().enumerate() {
        write_short_string(&mut out, ctx)?;
        ids.entry(ctx).or_insert(i as u32 + 1);
    }

    // Nodes
    if archive.nodes.len() > u32::MAX as usize {
        return Err(Error::invalid_data("fcontext_bin_ra: too many nodes"));
    }
    out.extend_from_slice(&(archive.nodes.len() as u32).to_le_bytes());
    for node in &archive.nodes {
        let parent = node.parent.unwrap_or(u32::MAX);
        out.extend_from_slice(&parent.to_le_bytes());
        write_short_string(&mut out, &node.stem)?;
        // literal specs
        out.extend_from_slice(&(node.literal_specs.len() as u32).to_le_bytes());
        for lit in &node.literal_specs {
            let ctx_id = sid_lookup(&ids, &lit.ctx_raw)?;
            out.extend_from_slice(&ctx_id.to_le_bytes());
            out.extend_from_slice(&lit.lineno.to_le_bytes());
            write_short_string(&mut out, &lit.regex_str)?;
            write_short_string(&mut out, &lit.literal_match)?;
            out.push(u8::from(lit.file_kind));
        }
        // regex specs
        out.extend_from_slice(&(node.regex_specs.len() as u32).to_le_bytes());
        for rx in &node.regex_specs {
            let ctx_id = sid_lookup(&ids, &rx.ctx_raw)?;
            out.extend_from_slice(&ctx_id.to_le_bytes());
            out.extend_from_slice(&rx.lineno.to_le_bytes());
            write_short_string(&mut out, &rx.regex_str)?;
            out.extend_from_slice(&rx.prefix_len.to_le_bytes());
            out.push(u8::from(rx.file_kind));
            if rx.dfa_bytes.len() > u32::MAX as usize {
                return Err(Error::invalid_data("fcontext_bin_ra: dfa blob too large"));
            }
            out.extend_from_slice(&(rx.dfa_bytes.len() as u32).to_le_bytes());
            // Pad so the DFA blob's offset from the archive base is a
            // multiple of DFA_ALIGNMENT. Mmap base addresses are
            // page-aligned, so an offset that's 8-byte aligned makes
            // the absolute address 8-byte aligned too — which is
            // what `dense::DFA::from_bytes` checks against
            // `align_of::<StateID>()` after `skip_initial_padding`.
            let pad = (DFA_ALIGNMENT - (out.len() % DFA_ALIGNMENT)) % DFA_ALIGNMENT;
            out.resize(out.len() + pad, 0);
            out.extend_from_slice(rx.dfa_bytes.as_ref());
        }
    }

    Ok(out)
}

fn write_short_string(out: &mut Vec<u8>, s: &str) -> Result<()> {
    let b = s.as_bytes();
    if b.len() > u16::MAX as usize {
        return Err(Error::invalid_data("fcontext_bin_ra: string too large"));
    }
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn sid_lookup(ids: &std::collections::HashMap<&str, u32>, ctx: &str) -> Result<u32> {
    ids.get(ctx)
        .copied()
        .ok_or_else(|| Error::invalid_data("fcontext_bin_ra: ctx not in sidtab"))
}

// ============================================================================
// Reader
// ============================================================================

/// Parse a `.bin.ra` blob. Reader is strict: bad magic, mismatched
/// regex-automata version, foreign endianness, or any structural
/// inconsistency returns an `Err` so the caller's fallback chain can
/// drop down to the text source.
///
/// Every DFA blob is copied into an owned `Vec<u8>`. Callers that
/// hold the input buffer alive for the lifetime of the archive can
/// avoid the copy via [`read_mmap`].
pub(crate) fn read(
    buf: &[u8],
    expected_text_sha256: Option<&[u8; SHA256_LEN]>,
) -> Result<RaArchive> {
    // SAFETY of the borrow strategy: the closure copies into an owned
    // Vec, so no slice escapes `buf`. The 'static lifetime is purely
    // a type marker for the borrowed code path used by `read_mmap`.
    read_with(buf, expected_text_sha256, |slice| {
        Cow::Owned(slice.to_vec())
    })
}

/// Zero-copy variant of [`read`]. The returned [`RaArchive`]'s DFA
/// blobs are slices into `buf` (laundered to `Cow::Borrowed<'static>`),
/// so `buf` MUST remain mapped for as long as the archive is in use.
///
/// In practice the caller is [`crate::label_file::LabelFile`], which
/// holds an `Arc<Mmap>` alongside the spec tree it grafts the archive
/// into and relies on Rust field-drop order to tear the borrows down
/// before unmapping. See `try_load_bin_ra`.
///
/// # Safety
///
/// The borrow into `buf` is widened to `'static` for ergonomics in
/// downstream types (`RegexSpec`'s `Cow<'static, [u8]>`). The caller
/// must guarantee that the storage backing `buf` outlives every spec
/// reachable from the returned archive.
pub(crate) unsafe fn read_mmap(
    buf: &[u8],
    expected_text_sha256: Option<&[u8; SHA256_LEN]>,
) -> Result<RaArchive> {
    read_with(buf, expected_text_sha256, |slice| {
        // SAFETY: lifetime laundering. The caller of `read_mmap`
        // pinned `buf` for the lifetime of the consuming
        // `LabelFile`; see `crate::mmap::launder_static` and
        // function-level safety contract.
        Cow::Borrowed(unsafe { crate::mmap::launder_static(slice) })
    })
}

fn read_with<F>(
    buf: &[u8],
    expected_text_sha256: Option<&[u8; SHA256_LEN]>,
    mut take_blob: F,
) -> Result<RaArchive>
where
    F: FnMut(&[u8]) -> Cow<'static, [u8]>,
{
    // Local helper: read a u16-length-prefixed UTF-8 string and route
    // it through `take_blob` so it ends up Borrowed (mmap path) or
    // Owned (legacy `read()` path) consistently with the DFA blobs.
    // UTF-8 validation is identical on both branches.
    fn take_str<F>(r: &mut Bytes<'_>, take: &mut F) -> Result<Cow<'static, str>>
    where
        F: FnMut(&[u8]) -> Cow<'static, [u8]>,
    {
        let len = r.read_u16_le()? as usize;
        let raw = r.read_bytes(len)?;
        let bytes = take(raw);
        match bytes {
            Cow::Borrowed(b) => std::str::from_utf8(b)
                .map(Cow::Borrowed)
                .map_err(|e| Error::not_utf8("fcontext_bin_ra: spec string", e)),
            Cow::Owned(v) => String::from_utf8(v)
                .map(Cow::Owned)
                .map_err(|e| Error::not_utf8("fcontext_bin_ra: spec string", e.utf8_error())),
        }
    }

    let mut r = Bytes::from(buf);

    let magic = r.read_u32_le()?;
    if magic != MAGIC {
        return Err(Error::invalid_data("fcontext_bin_ra: bad magic"));
    }
    let vers = r.read_u16_le()?;
    if vers != FORMAT_VERS {
        return Err(Error::invalid_data(
            "fcontext_bin_ra: unsupported format version",
        ));
    }
    let endian = r.read_u8()?;
    if endian != ENDIAN_LITTLE {
        // The writer only emits little-endian, so a non-little byte
        // means a foreign or corrupt file; reject it.
        let _ = ENDIAN_BIG;
        return Err(Error::invalid_data(
            "fcontext_bin_ra: unsupported endianness",
        ));
    }
    let dfa_kind = dfa_kind_from_u8(r.read_u8()?)?;
    let ver_len = r.read_u32_le()? as usize;
    let ra_version = read_string(&mut r, ver_len)?;
    if ra_version != ra_version_self() {
        return Err(Error::invalid_data(
            "fcontext_bin_ra: regex-automata version mismatch",
        ));
    }
    let mut src_sha256 = [0u8; SHA256_LEN];
    let sha_bytes = r.read_bytes(SHA256_LEN)?;
    src_sha256.copy_from_slice(sha_bytes);
    if let Some(want) = expected_text_sha256 {
        if &src_sha256 != want {
            return Err(Error::invalid_data(
                "fcontext_bin_ra: src_sha256 differs from live text",
            ));
        }
    }

    // sidtab
    let nel = r.read_u32_le()? as usize;
    // Cap every pre-allocation to the remaining buffer size so a hostile
    // count field can't trigger a multi-GB reservation before any data
    // is read (each element consumes at least one byte from the buffer).
    let mut sidtab: Vec<Cow<'static, str>> = Vec::with_capacity(nel.min(r.remaining()));
    for _ in 0..nel {
        sidtab.push(take_str(&mut r, &mut take_blob)?);
    }

    // nodes
    let node_n = r.read_u32_le()? as usize;
    let mut nodes = Vec::with_capacity(node_n.min(r.remaining()));
    for _i in 0..node_n {
        let parent_raw = r.read_u32_le()?;
        let parent = if parent_raw == u32::MAX {
            None
        } else if (parent_raw as usize) < nodes.len() {
            Some(parent_raw)
        } else {
            return Err(Error::invalid_data("fcontext_bin_ra: forward parent ref"));
        };
        let stem = take_str(&mut r, &mut take_blob)?;

        let lit_n = r.read_u32_le()? as usize;
        let mut literal_specs = Vec::with_capacity(lit_n.min(r.remaining()));
        for _ in 0..lit_n {
            let ctx_id = r.read_u32_le()?;
            let ctx_raw = lookup_sid(&sidtab, ctx_id, "fcontext_bin_ra: bad sid_id")?;
            let lineno = r.read_u32_le()?;
            let regex_str = take_str(&mut r, &mut take_blob)?;
            let literal_match = take_str(&mut r, &mut take_blob)?;
            // A kind above the last one fails the read, as libselinux's
            // v6 reader fails it, so a graft cannot stop partway.
            let file_kind = FileKind::try_from(r.read_u8()?)?;
            literal_specs.push(RaLiteralSpec {
                ctx_raw,
                lineno,
                regex_str,
                literal_match,
                file_kind,
            });
        }

        let rx_n = r.read_u32_le()? as usize;
        let mut regex_specs = Vec::with_capacity(rx_n.min(r.remaining()));
        for _ in 0..rx_n {
            let ctx_id = r.read_u32_le()?;
            let ctx_raw = lookup_sid(&sidtab, ctx_id, "fcontext_bin_ra: bad sid_id")?;
            let lineno = r.read_u32_le()?;
            let regex_str = take_str(&mut r, &mut take_blob)?;
            let prefix_len = r.read_u16_le()?;
            let file_kind = FileKind::try_from(r.read_u8()?)?;
            let dfa_len = r.read_u32_le()? as usize;
            // Skip padding bytes inserted by the writer to align the
            // DFA blob's archive-relative offset to DFA_ALIGNMENT.
            // `Bytes::cursor` reports the read position; we discard
            // (0..align-cursor%align) bytes.
            let cursor = r.cursor();
            let pad = (DFA_ALIGNMENT - (cursor % DFA_ALIGNMENT)) % DFA_ALIGNMENT;
            if pad > 0 {
                r.skip(pad)?;
            }
            let dfa_bytes = take_blob(r.read_bytes(dfa_len)?);
            regex_specs.push(RaRegexSpec {
                ctx_raw,
                lineno,
                regex_str,
                prefix_len,
                file_kind,
                dfa_bytes,
            });
        }

        nodes.push(RaNode {
            parent,
            stem,
            literal_specs,
            regex_specs,
        });
    }

    Ok(RaArchive {
        src_sha256,
        ra_version,
        dfa_kind,
        sidtab,
        nodes,
    })
}

fn ra_version_self() -> String {
    ra_version().to_owned()
}

fn read_string(r: &mut Bytes<'_>, len: usize) -> Result<String> {
    let bytes = r.read_bytes(len)?;
    crate::text::utf8(bytes, "fcontext_bin_ra: read_string").map(str::to_owned)
}

/// Deserialize a regex-automata dense DFA from its byte slice (the
/// writer emits `DFA::to_bytes_little_endian` without its leading
/// padding), into an owned `Vec<u32>` copy.
///
/// Uses the checked `from_bytes`, as the lookup path does
/// (`RegexSpec::regex`): the header's `src_sha256` identifies the text
/// the archive was built from, not the archive's own bytes, so a
/// corrupt transition table must be caught here rather than passed to
/// `from_bytes_unchecked`, where regex-automata documents it as
/// undefined behavior.
pub(crate) fn deserialize_dense_dfa(bytes: &[u8]) -> Result<DenseDFA<Vec<u32>>> {
    let (dfa_view, _) = DenseDFA::from_bytes(bytes).map_err(|e| {
        log::warn!("fcontext_bin_ra: dense dfa::from_bytes failed: {}", e);
        Error::invalid_data("fcontext_bin_ra: dense dfa deserialization failed")
    })?;
    Ok(dfa_view.to_owned())
}

/// Sparse-DFA counterpart of [`deserialize_dense_dfa`]. Test-only:
/// production code goes through `RegexSpec::regex()`'s lazy init path,
/// which calls the same checked `from_bytes` inline.
#[cfg(test)]
pub(crate) fn deserialize_sparse_dfa(
    bytes: &[u8],
) -> Result<regex_automata::dfa::sparse::DFA<Vec<u8>>> {
    use regex_automata::dfa::sparse::DFA as SparseDFA;
    let (dfa_view, _) = SparseDFA::from_bytes(bytes).map_err(|e| {
        log::warn!("fcontext_bin_ra: sparse dfa::from_bytes failed: {}", e);
        Error::invalid_data("fcontext_bin_ra: sparse dfa deserialization failed")
    })?;
    Ok(dfa_view.to_owned())
}

/// Bench-only alias behind `__bench::deserialize_dfa`, which
/// `benches/bin_ra_components.rs` and `fuzz/fuzz_targets/bin_ra.rs` call.
#[doc(hidden)]
pub(crate) fn deserialize_dfa(bytes: &[u8]) -> Result<DenseDFA<Vec<u32>>> {
    deserialize_dense_dfa(bytes)
}

/// Filename suffix the loader will probe before falling back to `.bin`
/// or the plain text source.
pub const FILE_EXT: &str = "bin.ra";

/// Build a sibling `<path>.bin.ra` candidate. Returns the path even
/// when it doesn't exist — caller is expected to check existence
/// itself (the fallback chain treats missing as "next backend").
pub fn candidate_path(base: &Path) -> std::path::PathBuf {
    crate::label_file::with_suffix(base, FILE_EXT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex_automata::dfa::dense::Builder;
    use regex_automata::nfa::thompson;
    use regex_automata::util::syntax;

    fn build_dfa(pattern: &str) -> Vec<u8> {
        let dfa = Builder::new()
            .syntax(syntax::Config::new().utf8(false))
            .thompson(thompson::Config::new().utf8(false))
            .build(pattern)
            .expect("build dfa");
        // As `to_bin_ra` stores it: without regex-automata's padding.
        let (bytes, padding) = dfa.to_bytes_little_endian();
        bytes[padding..].to_vec()
    }

    fn build_sparse(pattern: &str) -> Vec<u8> {
        let dfa = Builder::new()
            .syntax(syntax::Config::new().utf8(false))
            .thompson(thompson::Config::new().utf8(false))
            .build(pattern)
            .expect("build dfa");
        dfa.to_sparse()
            .expect("dense → sparse")
            .to_bytes_little_endian()
    }

    fn synth_archive_with(kind: DfaKind) -> RaArchive {
        let src = b"# synthetic\n/etc/passwd\tsystem_u:object_r:passwd_file_t:s0\n";
        let dfa_bytes = match kind {
            DfaKind::Dense => build_dfa("(?-u)^/bin/.*$"),
            DfaKind::Sparse => build_sparse("(?-u)^/bin/.*$"),
        };
        RaArchive {
            src_sha256: sha256_of(src),
            ra_version: ra_version().to_owned(),
            dfa_kind: kind,
            sidtab: vec![
                Cow::Owned("system_u:object_r:passwd_file_t:s0".to_owned()),
                Cow::Owned("system_u:object_r:bin_t:s0".to_owned()),
            ],
            nodes: vec![RaNode {
                parent: None,
                stem: Cow::Owned(String::new()),
                literal_specs: vec![RaLiteralSpec {
                    ctx_raw: Cow::Owned("system_u:object_r:passwd_file_t:s0".to_owned()),
                    lineno: 7,
                    regex_str: Cow::Owned("/etc/passwd".to_owned()),
                    literal_match: Cow::Owned("/etc/passwd".to_owned()),
                    file_kind: FileKind::All,
                }],
                regex_specs: vec![RaRegexSpec {
                    ctx_raw: Cow::Owned("system_u:object_r:bin_t:s0".to_owned()),
                    lineno: 42,
                    regex_str: Cow::Owned("/bin/.*".to_owned()),
                    prefix_len: 5,
                    file_kind: FileKind::All,
                    dfa_bytes: Cow::Owned(dfa_bytes),
                }],
            }],
        }
    }

    fn synth_archive() -> RaArchive {
        synth_archive_with(DfaKind::Dense)
    }

    #[test]
    fn round_trip_serialize_then_parse() {
        let arch = synth_archive();
        let bytes = write(&arch).expect("write");
        let parsed = read(&bytes, Some(&arch.src_sha256)).expect("read");

        assert_eq!(parsed.src_sha256, arch.src_sha256);
        assert_eq!(parsed.ra_version, arch.ra_version);
        assert_eq!(parsed.dfa_kind, DfaKind::Dense);
        assert_eq!(parsed.sidtab.len(), 2);
        assert_eq!(parsed.nodes.len(), 1);

        let n = &parsed.nodes[0];
        assert_eq!(n.literal_specs.len(), 1);
        assert_eq!(n.literal_specs[0].literal_match, "/etc/passwd");
        assert_eq!(n.regex_specs.len(), 1);
        assert_eq!(n.regex_specs[0].lineno, 42);

        // DFA round-trips and still matches.
        let dfa = deserialize_dense_dfa(&n.regex_specs[0].dfa_bytes).expect("dfa");
        use regex_automata::dfa::Automaton;
        use regex_automata::{Anchored, Input};
        let input = Input::new("/bin/bash".as_bytes()).anchored(Anchored::Yes);
        assert!(dfa.try_search_fwd(&input).unwrap().is_some());
    }

    #[test]
    fn round_trip_sparse_archive() {
        let arch = synth_archive_with(DfaKind::Sparse);
        let bytes = write(&arch).expect("write");
        let parsed = read(&bytes, Some(&arch.src_sha256)).expect("read");
        assert_eq!(parsed.dfa_kind, DfaKind::Sparse);

        let n = &parsed.nodes[0];
        let dfa = deserialize_sparse_dfa(&n.regex_specs[0].dfa_bytes).expect("sparse dfa");
        use regex_automata::dfa::Automaton;
        use regex_automata::{Anchored, Input};
        let input = Input::new("/bin/bash".as_bytes()).anchored(Anchored::Yes);
        assert!(dfa.try_search_fwd(&input).unwrap().is_some());
    }

    /// A DFA blob whose transition table is damaged after the header
    /// checks is refused by the checked deserializer instead of being
    /// used. The archive's header has nothing that covers these bytes.
    #[test]
    fn a_damaged_dfa_is_refused() {
        let arch = synth_archive();
        let bytes = write(&arch).unwrap();
        let mut parsed = read(&bytes, Some(&arch.src_sha256)).expect("read");
        let blob = parsed.nodes[0].regex_specs[0].dfa_bytes.to_mut();
        assert!(deserialize_dense_dfa(blob).is_ok());
        let mid = blob.len() / 2;
        blob[mid..mid + 32].fill(0xff);
        assert!(deserialize_dense_dfa(blob).is_err());
    }

    #[test]
    fn reader_rejects_unknown_dfa_kind() {
        let mut bytes = write(&synth_archive()).unwrap();
        // dfa_kind byte sits right after magic(4) + format_vers(2) + endianness(1).
        bytes[7] = 0xFE;
        assert!(read(&bytes, None).is_err());
    }

    /// A version 3 archive holds DFAs with the old anchoring.
    #[test]
    fn reader_rejects_version_3() {
        let mut bytes = write(&synth_archive()).unwrap();
        bytes[4..6].copy_from_slice(&3u16.to_le_bytes());
        assert!(read(&bytes, None).is_err());
    }

    #[test]
    fn reader_rejects_bad_magic() {
        let mut bytes = write(&synth_archive()).unwrap();
        bytes[0] ^= 0xff;
        assert!(read(&bytes, None).is_err());
    }

    #[test]
    fn reader_rejects_sha_mismatch_when_provided() {
        let arch = synth_archive();
        let bytes = write(&arch).unwrap();
        let bogus = [0u8; SHA256_LEN];
        assert!(read(&bytes, Some(&bogus)).is_err());
        // No-stamp mode still accepts.
        assert!(read(&bytes, None).is_ok());
    }

    #[test]
    fn reader_rejects_truncated_buffer() {
        let bytes = write(&synth_archive()).unwrap();
        for cut in [bytes.len() - 1, bytes.len() / 2, 8] {
            assert!(read(&bytes[..cut], None).is_err(), "cut={}", cut);
        }
    }

    #[test]
    fn candidate_path_appends_suffix() {
        let p = candidate_path(Path::new(
            "/etc/selinux/targeted/contexts/files/file_contexts",
        ));
        assert_eq!(
            p.to_str().unwrap(),
            "/etc/selinux/targeted/contexts/files/file_contexts.bin.ra"
        );
    }
}
