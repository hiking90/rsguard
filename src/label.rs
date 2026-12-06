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
use std::vec::Vec;

use crate::errors::*;
use crate::SecurityContext;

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
    is_valid: bool,
    lineno: u32,
    pub(crate) prefix_len: u32,
    pub(crate) is_literal: bool,
}

impl LookupRecord {
    pub(crate) fn new(context: SecurityContext, is_valid: bool, lineno: u32) -> Self {
        Self {
            context,
            is_valid,
            lineno,
            prefix_len: 0,
            is_literal: false,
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

    /// `true` when the wrapped string was produced (and, if the
    /// backend was built with validation, accepted) by the loaded
    /// policy.
    pub fn is_valid(&self) -> bool {
        self.is_valid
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
/// Get one via [`crate::LabelFile::digest`]. The hex form expected by
/// the kernel xattr is [`crate::LabelFile::digest_hex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelDigest {
    /// 20-byte SHA-1 over the concatenated spec file contents, in
    /// load order (base → homedirs → local). Empty input ⇒ empty
    /// array (no `file_contexts*` source ever fed the hasher).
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
    digest: Vec<u8>,
    /// `Some` until [`finalize`](Self::finalize) consumes it; `None`
    /// afterward. `finalize` is idempotent — once `digest` is populated
    /// further updates have no observable effect.
    hasher: Option<sha1::Sha1>,
    pub(crate) specfile_list: Vec<PathBuf>,
}

impl Default for Digest {
    fn default() -> Self {
        use sha1::Digest as _;
        Self {
            digest: Vec::new(),
            hasher: Some(sha1::Sha1::new()),
            specfile_list: Vec::new(),
        }
    }
}

impl Digest {
    /// Hash one input file and list its path. There is no limit on the
    /// number of files: libselinux up to 3.11 failed the open past 8
    /// (`DIGEST_FILES_MAX`), but only when `SELABEL_OPT_DIGEST` asked
    /// for a digest, and 3.12 dropped the limit (b19157ff). rsguard
    /// always keeps the digest, so the limit failed loads of 9 or more
    /// files.
    pub(crate) fn add_specific(&mut self, buf: &[u8], path: &Path) {
        self.update(buf);
        self.specfile_list.push(path.to_owned());
    }

    /// Feed `buf` to the hasher without recording a spec file. Used for
    /// an in-memory input, which has no path to list.
    pub(crate) fn update(&mut self, buf: &[u8]) {
        use sha1::Digest as _;
        if let Some(h) = &mut self.hasher {
            h.update(buf);
        }
    }

    /// Compute the final SHA-1 digest. Idempotent — subsequent calls
    /// are no-ops. Matches `selabel_digest_compute` in libselinux:
    /// `SHA1(concat_of_all_specfiles)`.
    pub(crate) fn finalize(&mut self) {
        use sha1::Digest as _;
        if !self.digest.is_empty() {
            return;
        }
        if let Some(h) = self.hasher.take() {
            self.digest = h.finalize().to_vec();
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.digest
    }

    pub(crate) fn specfiles(&self) -> Vec<u8> {
        // libselinux returns the digest plus a newline-joined specfile
        // list as a single blob. Keep that format so consumers receive
        // bytes that mirror libselinux's `get_digests_all_partial_matches`.
        let mut out = Vec::new();
        for path in &self.specfile_list {
            if let Some(s) = path.to_str() {
                out.extend_from_slice(s.as_bytes());
                out.push(b'\n');
            }
        }
        out
    }
}

use crate::label_file::LabelFile;

impl LabelFile {
    /// Return the SHA-1 [`LabelDigest`] over every spec file the label
    /// store loaded from. The digest is computed once at build time;
    /// this accessor only repackages the existing 20 bytes alongside
    /// the path list. Equivalent to the selinux crate's `LabelDigest`.
    pub fn digest(&self) -> LabelDigest {
        let bytes = self.digest_bytes();
        let mut digest = [0u8; 20];
        // Empty bytes (no spec file ever loaded) leaves the digest
        // at all-zero, distinguishable from any non-trivial input.
        if bytes.len() == 20 {
            digest.copy_from_slice(bytes);
        }
        LabelDigest {
            digest,
            spec_files: self.digest_specfile_list().to_vec(),
        }
    }

    /// Hex rendering of the whole-`file_contexts` SHA-1 digest, for
    /// display and logging. 40 lowercase hex characters; always exactly
    /// 40 even when the digest is the empty-input all-zero form.
    ///
    /// Note this is *not* what lands in the `security.sehash` xattr:
    /// restorecon stores the raw 20-byte **per-directory partial-match**
    /// digest (see [`crate::LabelFile::get_digests_all_partial_matches`]),
    /// not this hex string and not the whole-file digest.
    pub fn digest_hex(&self) -> String {
        let bytes = self.digest_bytes();
        let mut out = String::with_capacity(40);
        // Always emit 40 hex chars regardless of input; the all-zero
        // form (no spec file loaded) stays meaningful.
        let slice: &[u8] = if bytes.len() == 20 { bytes } else { &[0u8; 20] };
        for b in slice {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{:02x}", b);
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
        let label = match LabelFile::open(path.clone()) {
            Ok(l) => l,
            Err(e) => {
                let _ = std::fs::remove_file(&path);
                panic!("open fc fixture: {e}");
            }
        };
        let hex = label.digest_hex();
        let digest = label.digest();
        let _ = std::fs::remove_file(&path);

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
