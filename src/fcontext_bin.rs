// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Reader for libselinux's compiled `file_contexts.bin` files.
//!
//! This module reads the **v6 TREE_LAYOUT** format; an older version
//! number here is an error. The loader tells the layouts apart by the
//! byte order of the magic word and sends v5 (flat regex array, native
//! byte order) to `fcontext_bin_v5` instead.
//!
//! Every multi-byte integer in the file is **big-endian** (libselinux
//! writes them via `htobe{16,32,64}`). The PCRE2 precompiled regex
//! blob attached to each regex_spec is skipped — rsguard recompiles
//! patterns through `regex_compat` instead of trying to decode the
//! foreign engine's serialization.
//!
//! See `libselinux/utils/sefcontext_compile.c` (writer) and
//! `libselinux/src/label_file.c::load_mmap_spec_node` (reader) for the
//! canonical format definition.
//!
//! ## On-disk layout (v6)
//!
//! ```text
//! [u32 magic = 0xf97cff8a]                       (big-endian)
//! [u32 version = 6]
//! [u32 reg_version_len][reg_version_bytes]       (no trailing NUL)
//! [u32 reg_arch_len   ][reg_arch_bytes   ]
//! [u64 num_specs]
//! [sidtab]
//! [spec_node tree (root)]
//!
//! sidtab:
//!   [u32 nel]
//!   for each i in 0..nel:
//!     [u16 ctx_len]                              (length excludes NUL)
//!     [ctx_len bytes of raw context]
//!
//! spec_node (recursive):
//!   [u16 stem_len_plus_one]                      (root: 1 means empty stem; child: > 1)
//!   [stem bytes including trailing NUL]
//!   [u32 literal_specs_num]
//!     for each literal_spec:
//!       [u32 sid_id]                             (1-based index into sidtab)
//!       [u16 orig_regex_len_plus_1][orig_regex incl NUL]
//!       [u16 literal_match_len_plus_1][literal_match incl NUL]
//!       [u8  file_kind]
//!   [u32 regex_specs_num]
//!     for each regex_spec:
//!       [u32 sid_id]
//!       [u32 lineno]
//!       [u16 regex_len_plus_1][regex incl NUL]
//!       [u16 prefix_len]
//!       [u8  file_kind]
//!       [u32 pcre2_blob_len][pcre2_blob_bytes]   (we skip this entirely)
//!   [u32 children_num]
//!     for each child:
//!       [recurse spec_node]
//! ```

use crate::bytes::Bytes;
use crate::errors::*;
use crate::fcontext_bin_common::{
    lookup_sid, read_nul_terminated_field, SELINUX_MAGIC_COMPILED_FCONTEXT as MAGIC,
};
use crate::label_file::FileKind;
use crate::text;

/// Minimum version we accept. v1-v5 used a flat layout that rsguard
/// doesn't decode.
const VERS_TREE_LAYOUT: u32 = 6;

/// Cap recursion depth to defend against malicious nesting in
/// user-supplied .bin files. libselinux uses 32; we match.
const MAX_NODE_DEPTH: u32 = 32;

#[derive(Debug)]
pub(crate) struct BinLiteralSpec {
    pub(crate) ctx_raw: String,
    pub(crate) regex_str: String,
    pub(crate) literal_match: String,
    pub(crate) file_kind: FileKind,
}

#[derive(Debug)]
pub(crate) struct BinRegexSpec {
    pub(crate) ctx_raw: String,
    pub(crate) lineno: u32,
    pub(crate) regex_str: String,
    pub(crate) prefix_len: u16,
    pub(crate) file_kind: FileKind,
}

#[derive(Debug, Default)]
pub(crate) struct BinNode {
    pub(crate) stem: String,
    pub(crate) literal_specs: Vec<BinLiteralSpec>,
    pub(crate) regex_specs: Vec<BinRegexSpec>,
    pub(crate) children: Vec<BinNode>,
}

/// Top-level parse. Returns the root spec node ready for caller-side
/// integration. The caller is responsible for grafting these nodes
/// into the live `LabelFile` spec tree and (re)compiling regex
/// patterns via `regex_compat`.
pub(crate) fn parse(buf: &[u8]) -> Result<BinNode> {
    let mut r = Bytes::from(buf);

    let magic = r.read_u32_be()?;
    if magic != MAGIC {
        return Err(Error::invalid_data("fcontext_bin: bad magic"));
    }
    let version = r.read_u32_be()?;
    if version != VERS_TREE_LAYOUT {
        log::warn!(
            "fcontext_bin: unsupported version {} (only v{} TREE_LAYOUT is implemented)",
            version,
            VERS_TREE_LAYOUT,
        );
        return Err(Error::invalid_data(
            "fcontext_bin: only v6 TREE_LAYOUT is supported",
        ));
    }

    // reg_version and reg_arch are informational — present in every
    // v6 file but rsguard does not validate them. PCRE2 version /
    // host arch checks were only meaningful for libselinux's
    // pre-compiled regex blobs, which we skip anyway.
    let reg_version_len = r.read_u32_be()?;
    r.skip(reg_version_len as usize)?;
    let reg_arch_len = r.read_u32_be()?;
    r.skip(reg_arch_len as usize)?;

    // num_specs (informational, used for entry_size_check sanity in
    // libselinux). We trust the on-disk count of each node instead.
    let _num_specs = r.read_u64_be()?;

    let sidtab = read_sidtab(&mut r)?;
    let mut root = BinNode::default();
    read_spec_node(&mut r, &mut root, &sidtab, /* depth = */ 0)?;
    Ok(root)
}

fn read_sidtab(r: &mut Bytes<'_>) -> Result<Vec<String>> {
    let nel = r.read_u32_be()?;
    // Cap the pre-allocation to the bytes left in the buffer: each entry
    // consumes at least one byte, so a hostile `nel` can't make us
    // reserve more than the file's own size (which is already mapped).
    let mut table = Vec::with_capacity((nel as usize).min(r.remaining()));
    for _ in 0..nel {
        let ctx_len = r.read_u16_be()?;
        if ctx_len == 0 || ctx_len == u16::MAX {
            return Err(Error::invalid_data("fcontext_bin: bad ctx_len"));
        }
        let bytes = r.read_bytes(ctx_len as usize)?;
        table.push(text::utf8(bytes, "fcontext_bin: ctx table entry")?.to_owned());
    }
    Ok(table)
}

fn read_spec_node(
    r: &mut Bytes<'_>,
    node: &mut BinNode,
    sidtab: &[String],
    depth: u32,
) -> Result<()> {
    if depth >= MAX_NODE_DEPTH {
        return Err(Error::invalid_data("fcontext_bin: spec_node too deep"));
    }

    // Stem: writer stores `strlen(stem)+1` so the buffer always ends
    // with NUL. For the root, stem_len_plus_one == 1 (just NUL).
    let stem_len_plus_one = r.read_u16_be()?;
    if stem_len_plus_one == 0 {
        return Err(Error::invalid_data("fcontext_bin: bad stem_len"));
    }
    let is_root = depth == 0;
    if (stem_len_plus_one == 1) != is_root {
        return Err(Error::invalid_data(
            "fcontext_bin: stem_len/root mismatch (only root may have empty stem)",
        ));
    }
    let stem_bytes = r.read_bytes(stem_len_plus_one as usize)?;
    if stem_bytes.last() != Some(&0) {
        return Err(Error::invalid_data("fcontext_bin: stem missing NUL"));
    }
    if !is_root {
        if stem_bytes[0] == 0 {
            return Err(Error::invalid_data("fcontext_bin: empty stem for child"));
        }
        node.stem =
            text::utf8(&stem_bytes[..stem_bytes.len() - 1], "fcontext_bin: stem")?.to_owned();
    }

    // literal specs
    let lspec_num = r.read_u32_be()?;
    if lspec_num == u32::MAX {
        return Err(Error::invalid_data("fcontext_bin: bad lspec_num"));
    }
    for _ in 0..lspec_num {
        node.literal_specs.push(read_literal_spec(r, sidtab)?);
    }

    // regex specs
    let rspec_num = r.read_u32_be()?;
    if rspec_num == u32::MAX {
        return Err(Error::invalid_data("fcontext_bin: bad rspec_num"));
    }
    for _ in 0..rspec_num {
        node.regex_specs.push(read_regex_spec(r, sidtab)?);
    }

    // children
    let children_num = r.read_u32_be()?;
    if children_num == u32::MAX {
        return Err(Error::invalid_data("fcontext_bin: bad children_num"));
    }
    let first = node.children.len();
    for _ in 0..children_num {
        let mut child = BinNode::default();
        read_spec_node(r, &mut child, sidtab, depth + 1)?;
        // libselinux requires child stems to be sorted and distinct;
        // mirror that check so a tampered file is rejected. The child
        // read just before is the last one pushed in this loop.
        if let Some(prev) = node.children[first..].last() {
            if prev.stem.as_str() >= child.stem.as_str() {
                return Err(Error::invalid_data(
                    "fcontext_bin: child nodes not sorted/distinct",
                ));
            }
        }
        node.children.push(child);
    }

    Ok(())
}

fn read_literal_spec(r: &mut Bytes<'_>, sidtab: &[String]) -> Result<BinLiteralSpec> {
    let ctx_id = r.read_u32_be()?;
    let ctx_raw = lookup_sid(sidtab, ctx_id, "fcontext_bin: bad sid_id")?;

    let orig_regex_len = r.read_u16_be()?;
    if orig_regex_len <= 1 {
        return Err(Error::invalid_data("fcontext_bin: bad orig_regex_len"));
    }
    let orig_regex = read_nul_terminated(r, orig_regex_len)?;

    let lmatch_len = r.read_u16_be()?;
    if lmatch_len <= 1 {
        return Err(Error::invalid_data("fcontext_bin: bad lmatch_len"));
    }
    let literal_match = read_nul_terminated(r, lmatch_len)?;

    // A kind above `LABEL_FILE_KIND_REG` fails the read, as in
    // libselinux's `load_mmap_literal_spec`.
    let file_kind = FileKind::try_from(r.read_u8()?)?;

    Ok(BinLiteralSpec {
        ctx_raw,
        regex_str: orig_regex,
        literal_match,
        file_kind,
    })
}

fn read_regex_spec(r: &mut Bytes<'_>, sidtab: &[String]) -> Result<BinRegexSpec> {
    let ctx_id = r.read_u32_be()?;
    let ctx_raw = lookup_sid(sidtab, ctx_id, "fcontext_bin: bad sid_id")?;

    let lineno = r.read_u32_be()?;
    if lineno == 0 || lineno == u32::MAX {
        return Err(Error::invalid_data("fcontext_bin: bad lineno"));
    }

    let regex_len = r.read_u16_be()?;
    if regex_len <= 1 {
        return Err(Error::invalid_data("fcontext_bin: bad regex_len"));
    }
    let regex_str = read_nul_terminated(r, regex_len)?;

    let prefix_len = r.read_u16_be()?;
    if (prefix_len as usize) > regex_str.len() {
        return Err(Error::invalid_data("fcontext_bin: prefix_len > regex_str"));
    }

    let file_kind = FileKind::try_from(r.read_u8()?)?;

    // Skip the precompiled PCRE2 blob — rsguard recompiles the regex
    // string through regex_compat (RE2 semantics). The blob format is
    // [u32 blob_len][blob_len bytes].
    let blob_len = r.read_u32_be()?;
    r.skip(blob_len as usize)?;

    Ok(BinRegexSpec {
        ctx_raw,
        lineno,
        regex_str,
        prefix_len,
        file_kind,
    })
}

/// Read `len` bytes, the last of which MUST be NUL, returning the
/// preceding bytes as an owned UTF-8 string. The u16 BE length is read by
/// the caller; the body validation is shared with v5 via
/// [`read_nul_terminated_field`].
fn read_nul_terminated(r: &mut Bytes<'_>, len: u16) -> Result<String> {
    // Only the u16 BE length framing (read by the caller) is v6-specific;
    // the body validation is shared with v5. v6 additionally rejects a
    // *leading* NUL (an empty string body), so `reject_leading_nul` is
    // `true`.
    read_nul_terminated_field(r, len as usize, true, "fcontext_bin: string field")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-build a minimal v6 binary in memory and parse it back.
    /// Two specs: one literal (`/etc/passwd`), one regex (`/bin/.*`).
    fn synth_v6() -> Vec<u8> {
        let mut buf = Vec::new();
        // magic + version (big-endian)
        buf.extend_from_slice(&MAGIC.to_be_bytes());
        buf.extend_from_slice(&VERS_TREE_LAYOUT.to_be_bytes());
        // reg_version
        let rv = b"10.42 2024-01-01";
        buf.extend_from_slice(&(rv.len() as u32).to_be_bytes());
        buf.extend_from_slice(rv);
        // reg_arch
        let ra = b"8-8-el";
        buf.extend_from_slice(&(ra.len() as u32).to_be_bytes());
        buf.extend_from_slice(ra);
        // num_specs (informational)
        buf.extend_from_slice(&2u64.to_be_bytes());
        // sidtab: 2 entries
        buf.extend_from_slice(&2u32.to_be_bytes());
        let c1 = b"system_u:object_r:passwd_file_t:s0";
        buf.extend_from_slice(&(c1.len() as u16).to_be_bytes());
        buf.extend_from_slice(c1);
        let c2 = b"system_u:object_r:bin_t:s0";
        buf.extend_from_slice(&(c2.len() as u16).to_be_bytes());
        buf.extend_from_slice(c2);

        // root spec_node
        // stem_len = 1 (NUL only)
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.push(0);
        // 1 literal spec
        buf.extend_from_slice(&1u32.to_be_bytes());
        // literal spec: ctx_id=1, orig_regex="/etc/passwd\0", literal_match="/etc/passwd\0", file_kind=0
        buf.extend_from_slice(&1u32.to_be_bytes()); // ctx_id
        let r1 = b"/etc/passwd\0";
        buf.extend_from_slice(&(r1.len() as u16).to_be_bytes());
        buf.extend_from_slice(r1);
        let l1 = b"/etc/passwd\0";
        buf.extend_from_slice(&(l1.len() as u16).to_be_bytes());
        buf.extend_from_slice(l1);
        buf.push(0); // file_kind = All

        // 1 regex spec
        buf.extend_from_slice(&1u32.to_be_bytes());
        // regex spec: ctx_id=2, lineno=42, regex="/bin/.*\0", prefix_len=5, file_kind=0, pcre_blob_len=0
        buf.extend_from_slice(&2u32.to_be_bytes()); // ctx_id
        buf.extend_from_slice(&42u32.to_be_bytes()); // lineno
        let rg = b"/bin/.*\0";
        buf.extend_from_slice(&(rg.len() as u16).to_be_bytes());
        buf.extend_from_slice(rg);
        buf.extend_from_slice(&5u16.to_be_bytes()); // prefix_len
        buf.push(0); // file_kind
        buf.extend_from_slice(&0u32.to_be_bytes()); // pcre blob skip

        // 0 children
        buf.extend_from_slice(&0u32.to_be_bytes());

        buf
    }

    #[test]
    fn parse_synthetic_v6() {
        let buf = synth_v6();
        let root = parse(&buf).expect("parse v6");
        assert!(root.stem.is_empty(), "root stem must be empty");
        assert_eq!(root.literal_specs.len(), 1);
        assert_eq!(root.regex_specs.len(), 1);
        assert_eq!(root.children.len(), 0);

        let lit = &root.literal_specs[0];
        assert_eq!(lit.regex_str, "/etc/passwd");
        assert_eq!(lit.literal_match, "/etc/passwd");
        assert_eq!(lit.ctx_raw, "system_u:object_r:passwd_file_t:s0");

        let rx = &root.regex_specs[0];
        assert_eq!(rx.regex_str, "/bin/.*");
        assert_eq!(rx.prefix_len, 5);
        assert_eq!(rx.lineno, 42);
        assert_eq!(rx.ctx_raw, "system_u:object_r:bin_t:s0");
    }

    #[test]
    fn rejects_pre_v6() {
        // Same magic, version=5. We must reject so caller's fallback
        // chain moves on rather than silently misloading.
        let mut buf = Vec::new();
        buf.extend_from_slice(&MAGIC.to_be_bytes());
        buf.extend_from_slice(&5u32.to_be_bytes());
        let err = parse(&buf).expect_err("v5 must be rejected");
        match err {
            Error::InvalidData { .. } => {}
            other => panic!("expected InvalidData, got {:?}", other),
        }
    }

    #[test]
    fn rejects_bad_magic() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0xdead_beefu32.to_be_bytes());
        buf.extend_from_slice(&VERS_TREE_LAYOUT.to_be_bytes());
        assert!(parse(&buf).is_err());
    }

    #[test]
    fn rejects_oob_sid_id() {
        // Hand-craft: sidtab has 1 entry, literal spec references ctx_id=2.
        let mut buf = Vec::new();
        buf.extend_from_slice(&MAGIC.to_be_bytes());
        buf.extend_from_slice(&VERS_TREE_LAYOUT.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes()); // reg_version_len
        buf.extend_from_slice(&0u32.to_be_bytes()); // reg_arch_len
        buf.extend_from_slice(&0u64.to_be_bytes()); // num_specs
        buf.extend_from_slice(&1u32.to_be_bytes()); // sidtab nel
        let c1 = b"u:r:t:s0";
        buf.extend_from_slice(&(c1.len() as u16).to_be_bytes());
        buf.extend_from_slice(c1);

        // root with one bogus literal_spec
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.push(0);
        buf.extend_from_slice(&1u32.to_be_bytes()); // 1 literal
        buf.extend_from_slice(&2u32.to_be_bytes()); // ctx_id = 2 (out of range)
        let r1 = b"/x\0";
        buf.extend_from_slice(&(r1.len() as u16).to_be_bytes());
        buf.extend_from_slice(r1);
        buf.extend_from_slice(&(r1.len() as u16).to_be_bytes());
        buf.extend_from_slice(r1);
        buf.push(0);

        assert!(parse(&buf).is_err());
    }

    #[test]
    fn rejects_unsorted_children() {
        // Build a root with two children whose stems aren't sorted.
        let mut buf = Vec::new();
        buf.extend_from_slice(&MAGIC.to_be_bytes());
        buf.extend_from_slice(&VERS_TREE_LAYOUT.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u64.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes()); // empty sidtab

        // root
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.push(0);
        buf.extend_from_slice(&0u32.to_be_bytes()); // 0 literal
        buf.extend_from_slice(&0u32.to_be_bytes()); // 0 regex
        buf.extend_from_slice(&2u32.to_be_bytes()); // 2 children

        let emit_empty_child = |buf: &mut Vec<u8>, stem: &[u8]| {
            let len = (stem.len() as u16) + 1;
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(stem);
            buf.push(0);
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes());
        };
        emit_empty_child(&mut buf, b"zzz");
        emit_empty_child(&mut buf, b"aaa"); // out of order

        assert!(parse(&buf).is_err());
    }
}
