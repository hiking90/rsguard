// Copyright 2024 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Shared types for the labeling subsystem — currently the file-context
//! backend ([`crate::LabelFile`]).
//!
//! ```no_run
//! use rsguard::LabelFile;
//!
//! let label = LabelFile::open_default()?;
//! let rec = label.lookup("/etc/passwd", 0)?;
//! println!("{}", rec.raw());
//! # Ok::<(), rsguard::Error>(())
//! ```

use std::path::{Path, PathBuf};

use crate::errors::*;
use crate::SecurityContext;

/// Name that stands for a `from_bytes` input (file_contexts or an
/// Android contexts file) in error messages and in [`LabelStats`]'s
/// `Display`. Never opened.
pub(crate) const MEMORY_SOURCE: &str = "<memory>";

/// One spec-tree match.
///
/// Wraps a [`SecurityContext`] alongside the line number the matching
/// spec was parsed from. The internal `prefix_len` / `is_literal`
/// fields used by [`LabelFile::lookup_best_match`] to choose between
/// aliases are kept private — they are sorting state, not part of the
/// match's external semantics.
#[derive(Clone, Debug)]
pub struct LookupRecord {
    context: SecurityContext,
    lineno: u32,
    pub(crate) prefix_len: u32,
    pub(crate) is_literal: bool,
}

impl LookupRecord {
    pub(crate) fn new(
        context: SecurityContext,
        lineno: u32,
        prefix_len: u32,
        is_literal: bool,
    ) -> Self {
        Self {
            context,
            lineno,
            prefix_len,
            is_literal,
        }
    }

    /// The [`SecurityContext`] the loaded policy emitted for the match.
    pub fn context(&self) -> &SecurityContext {
        &self.context
    }

    /// Consume the record and return ownership of its
    /// [`SecurityContext`]. Saves a clone when the caller is going to
    /// hand the context straight to e.g. [`crate::xattr::SelinuxXattr::set_label`].
    pub fn into_context(self) -> SecurityContext {
        self.context
    }

    /// Shortcut for `self.context().raw()`.
    pub fn raw(&self) -> &str {
        self.context.raw()
    }

    /// Shortcut for `self.context().trans()`.
    pub fn trans(&self) -> &str {
        self.context.trans()
    }

    /// 1-based line number of the spec in the source `file_contexts`.
    pub fn lineno(&self) -> u32 {
        self.lineno
    }
}

/// Digest of every `file_contexts*` source contributing to a loaded
/// [`crate::LabelFile`]. Mirrors the selinux crate's `LabelDigest` and
/// libselinux's `selabel_digest` — the same 20-byte SHA-1 over the
/// concatenated spec files, stored verbatim in the `security.sehash`
/// xattr by `restorecon -F` / [`crate::restorecon::RestoreconRun`].
///
/// Get one via [`crate::LabelFile::digest`] from a load that asked for
/// it with [`LabelFileBuilder::digest`](crate::label_file::LabelFileBuilder::digest).
/// The hex form is [`crate::LabelFile::digest_hex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelDigest {
    /// 20-byte SHA-1 over the concatenated spec file contents, in
    /// load order (base → homedirs → local).
    pub digest: [u8; 20],
    /// Spec files contributing to the digest, in input order.
    pub spec_files: Vec<PathBuf>,
}

/// Result of [`crate::SecurityContext::verify_file_context`].
///
/// Encodes the four meaningful outcomes of comparing a file's on-disk
/// xattr against the policy default: matched, mismatched (with both
/// sides for triage), no policy spec covers the path, or the file has
/// no `security.selinux` xattr at all. Mirrors the selinux crate's
/// `SecurityContext::verify_file_context` return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyResult {
    /// The xattr already matches the policy default.
    Match,
    /// Both sides exist but differ. Fields carry the offending
    /// contexts so the caller can render a "would relabel from X to
    /// Y" message without re-running the same syscalls.
    Mismatch {
        /// The file's `security.selinux` xattr, read with `lgetxattr`.
        on_disk: SecurityContext,
        /// The context the loaded `file_contexts` gives the path.
        expected: SecurityContext,
    },
    /// The loaded `file_contexts` has no spec covering this path —
    /// indistinguishable from a `<<none>>` spec entry. Mirrors
    /// libselinux's `matchpathcon` ENOENT on this path.
    NoPolicyMatch,
    /// The file exists but carries no `security.selinux` xattr
    /// (`ENODATA`). Reading the xattr is the file-system equivalent
    /// of "the kernel never labeled this inode".
    NoXattr,
}

/// libselinux uses SHA-1 for both the global `file_contexts` digest and
/// the per-directory partial-match digest stored in the
/// `security.sehash` xattr; we keep the same hash so external tools
/// (restorecon, audit) round-trip with rsguard without disagreement.
///
/// Streaming: each `add_specific` feeds the SHA-1 state directly,
/// so the full concatenation of every spec file never sits in memory.
/// On a typical AOSP `file_contexts` this saves ~1.5 MiB of transient
/// allocation versus accumulating the bytes into a buffer first.
pub(crate) struct Digest {
    /// `None` when the load did not ask for a digest: the inputs are
    /// then not hashed, and a mapped `.bin.ra` is not read through.
    hasher: Option<sha1::Sha1>,
    specfile_list: Vec<PathBuf>,
}

impl Digest {
    /// A digest that hashes its inputs only when `hash` is set, as
    /// libselinux hashes them only under `SELABEL_OPT_DIGEST`.
    pub(crate) fn new(hash: bool) -> Self {
        Self {
            hasher: hash.then(sha1::Sha1::default),
            specfile_list: Vec::new(),
        }
    }

    /// Hash one input file and list its path. There is no limit on the
    /// number of files: libselinux up to 3.11 failed the open past 8
    /// (`DIGEST_FILES_MAX`), but only when `SELABEL_OPT_DIGEST` asked
    /// for a digest, and 3.12 dropped the limit (b19157ff).
    pub(crate) fn add_specific(&mut self, buf: &[u8], path: &Path) {
        self.update(buf);
        self.specfile_list.push(path.to_owned());
    }

    /// Feed `buf` to the hasher without recording a spec file. Used for
    /// an in-memory input, which has no path to list.
    pub(crate) fn update(&mut self, buf: &[u8]) {
        use sha1::Digest as _;
        if let Some(hasher) = &mut self.hasher {
            hasher.update(buf);
        }
    }

    /// The final SHA-1 digest, if one was asked for, and the files
    /// listed. Matches `selabel_digest_compute` in libselinux:
    /// `SHA1(concat_of_all_specfiles)`.
    pub(crate) fn finish(self) -> (Option<[u8; 20]>, Vec<PathBuf>) {
        use sha1::Digest as _;
        (self.hasher.map(|h| h.finalize().into()), self.specfile_list)
    }
}

use crate::label_file::LabelFile;

impl LabelFile {
    /// The SHA-1 [`LabelDigest`] over every spec file the label store
    /// loaded from, computed at load time. Equivalent to libselinux's
    /// `selabel_digest`: a load that did not ask for it with
    /// [`LabelFileBuilder::digest`](crate::label_file::LabelFileBuilder::digest)
    /// fails with `EINVAL`.
    pub fn digest(&self) -> Result<LabelDigest> {
        let digest = self
            .digest
            .ok_or_else(|| Error::from_errno("digest", rustix::io::Errno::INVAL))?;
        Ok(LabelDigest {
            digest,
            spec_files: self.spec_files.clone(),
        })
    }

    /// Hex rendering of [`Self::digest`], for display and logging: 40
    /// lowercase hex characters. Fails as `digest` does.
    ///
    /// Note this is *not* what lands in the `security.sehash` xattr:
    /// restorecon stores the raw 20-byte **per-directory partial-match**
    /// digest (see [`crate::LabelFile::get_digests_all_partial_matches`]),
    /// not this hex string and not the whole-file digest.
    pub fn digest_hex(&self) -> Result<String> {
        let digest = self.digest()?.digest;
        let mut out = String::with_capacity(40);
        for b in &digest {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{:02x}", b);
        }
        Ok(out)
    }

    /// The spec files, one per line: the list
    /// [`Self::get_digests_all_partial_matches`] returns beside the
    /// digest. Kept whether or not the load hashed its inputs.
    pub(crate) fn specfile_lines(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for path in &self.spec_files {
            if let Some(s) = path.to_str() {
                out.extend_from_slice(s.as_bytes());
                out.push(b'\n');
            }
        }
        out
    }
}

impl LabelFile {
    /// Label `path` with the policy-prescribed default context for its
    /// current file type. Equivalent to libselinux's
    /// `selinux_lsetfilecon_default`: looks up the default via
    /// [`Self::lookup`] (driven by the inode's `st_mode`) then writes
    /// the result with `lsetxattr("security.selinux")`.
    ///
    /// Operates on the symlink itself (`lstat` + `lsetfilecon`), not
    /// its target, matching the libselinux semantics. Use this when
    /// you want a single file moved back to its policy default
    /// without spinning up a full `restorecon` tree walk.
    ///
    /// Errors:
    /// - `lstat` failure on the path (missing, EPERM, …) — propagates
    ///   as [`Error::Io`].
    /// - No matching spec in the loaded policy — propagates the
    ///   lookup error, **no xattr write happens**.
    /// - Kernel rejects the resulting context — propagates from
    ///   `lsetfilecon`.
    pub fn set_default(&self, path: &std::path::Path) -> Result<()> {
        let st = rustix::fs::lstat(path).map_err(|err| Error::from_errno("lstat", err))?;
        let rec = self.lookup(path, st.st_mode)?;
        // `lookup` returned a context the loaded policy emitted, so
        // wrapping via the internal constructor is safe — no extra
        // selinuxfs validation round-trip needed (matches libselinux's
        // `selinux_lsetfilecon_default` which skips re-validation).
        crate::xattr::SelinuxXattr::set_label(&crate::xattr::Symlink(path), rec.context())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xattr::{SelinuxXattr, Symlink};
    use std::io::Write;

    /// `set_default` is a thin composition of `lookup` + `lsetfilecon`.
    /// Build a synthetic LabelFile from one line of text, write the
    /// default to a tempfile, then read the xattr back and confirm it
    /// matches the spec.
    ///
    /// Skips when SELinux isn't enabled or the FS doesn't honor
    /// security.* xattrs — same skip pattern xattr.rs's roundtrip
    /// test uses.
    #[test]
    fn set_default_writes_expected_label_to_tmp_file() {
        if crate::init::Selinux::as_self().is_err() {
            return;
        }
        let dir = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let path = dir.join(format!("rsguard-set-default-{}.tmp", std::process::id()));
        {
            let mut f = std::fs::File::create(&path).expect("create tmp");
            writeln!(f, "rsguard set_default test").ok();
        }

        let label = match LabelFile::open_default() {
            Ok(l) => l,
            Err(_) => {
                let _ = std::fs::remove_file(&path);
                return;
            }
        };
        let expected = match label.lookup(&path, 0o100_644) {
            Ok(rec) => rec.raw().to_owned(),
            Err(_) => {
                let _ = std::fs::remove_file(&path);
                return;
            }
        };

        // A domain may be refused relabeling even its own files
        // (Android's `shell`); writing back the current label tells.
        let relabel = Symlink(&path)
            .get_label()
            .and_then(|cur| Symlink(&path).set_label(&cur));
        if let Err(e) = relabel {
            let _ = std::fs::remove_file(&path);
            eprintln!("SKIP set_default_writes_expected_label_to_tmp_file: relabel refused: {e}");
            return;
        }
        if let Err(e) = label.set_default(&path) {
            let _ = std::fs::remove_file(&path);
            panic!("set_default failed: {e:?}");
        }
        let got = Symlink(&path).get_label().expect("read back xattr");
        let got_raw = got.raw().to_owned();
        let _ = std::fs::remove_file(&path);

        assert_eq!(got_raw.as_str(), expected.as_str());
    }

    /// `digest_hex` is the canonical 40-char hex form of the SHA-1
    /// the kernel xattr `security.sehash` stores. Both `digest()`
    /// and `digest_hex()` must agree on the underlying bytes.
    #[test]
    fn digest_hex_is_40_chars_lowercase() {
        // Smallest reproducible LabelFile: one literal spec line.
        let dir = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let path = dir.join(format!(
            "rsguard-digest-{}-{}.fc",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        ));
        {
            let mut f = std::fs::File::create(&path).expect("create fc");
            writeln!(f, "/foo  system_u:object_r:tmp_t:s0").expect("write fc");
        }
        let label = match LabelFile::builder().path(&path).digest(true).build() {
            Ok(l) => l,
            Err(e) => {
                let _ = std::fs::remove_file(&path);
                panic!("open fc fixture: {e}");
            }
        };
        let hex = label.digest_hex().expect("digest asked for");
        let digest = label.digest().expect("digest asked for");
        let _ = std::fs::remove_file(&path);
        let unasked = LabelFile::from_bytes(b"/foo  system_u:object_r:tmp_t:s0\n").unwrap();
        assert_eq!(
            unasked.digest().unwrap_err().errno(),
            Some(rustix::io::Errno::INVAL),
            "no digest without LabelFileBuilder::digest, as selabel_digest"
        );

        assert_eq!(hex.len(), 40, "hex form is always 40 chars");
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()),
            "hex form is lowercase",
        );
        // digest_hex should reflect the same bytes as digest.digest.
        let mut expected = String::with_capacity(40);
        use std::fmt::Write as _;
        for b in &digest.digest {
            let _ = write!(&mut expected, "{:02x}", b);
        }
        assert_eq!(hex, expected);
        assert_eq!(digest.spec_files.len(), 1);
        assert_eq!(digest.spec_files[0], path);
    }
}
