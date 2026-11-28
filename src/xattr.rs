// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust reimplementation of libselinux's `*filecon` xattr operations.
//!
//! The kernel stores per-inode SELinux contexts in the `security.selinux`
//! extended attribute. This module wraps the path-, fd-, and link-variant
//! getxattr/setxattr syscalls (via `rustix`) and decodes the byte payload
//! into a [`SecurityContext`].
//!
//! ## API surface
//!
//! Reach for the [`SelinuxXattr`] trait. It is implemented for
//! [`Path`] (follow symlinks, equivalent to libselinux's `getfilecon`),
//! the [`Symlink`] newtype (operate on the link itself, equivalent to
//! `lgetfilecon`), and [`BorrowedFd<'_>`] (open file descriptors,
//! equivalent to `fgetfilecon`).
//!
//! ```no_run
//! use std::path::Path;
//! use rsguard::xattr::{SelinuxXattr, Symlink};
//!
//! let ctx        = Path::new("/etc/passwd").get_label()?;
//! let link_ctx   = Symlink(Path::new("/some/link")).get_label()?;
//! # Ok::<(), rsguard::Error>(())
//! ```
//!
//! ## Trans / raw
//!
//! The kernel only ever stores raw contexts. rsguard's
//! [`SecurityContext`] is single-representation: it holds the kernel
//! bytes as the source of truth and derives the trans (display) form
//! lazily through `setrans` the first time the caller asks for it.
//!
//! **Validation:** `setfilecon` does *not* parse or validate the
//! context string before writing — the kernel is the source of truth
//! for context syntax. If the context is malformed (wrong field
//! count, unknown user/role/type, etc.) the setxattr call surfaces as
//! `Error::Io { source: IoSource::Errno(Errno::INVAL), .. }`. For pre-flight
//! validation against the loaded policy use [`crate::check_context`]
//! / [`crate::check_context_raw`] (or
//! [`crate::SecurityContext::parse`] / [`parse_raw`][raw] for a typed
//! constructor that combines validation with `SecurityContext`
//! creation).
//!
//! [raw]: crate::SecurityContext::parse_raw

use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use rustix::fs::XattrFlags;

use crate::context::SecurityContext;
use crate::errors::*;

/// Name of the xattr SELinux uses, identical on every Linux variant.
/// Matches libselinux's `XATTR_NAME_SELINUX`.
const SECURITY_SELINUX: &str = "security.selinux";

/// Initial buffer size. 256 bytes covers every SELinux context observed
/// in the wild — the largest typed contexts in refpolicy are well under
/// 200 bytes. We still grow on `ERANGE` so unusually long MLS contexts
/// don't trip up callers.
const INITIAL_BUF: usize = 256;

/// Upper bound to keep a runaway xattr from exhausting memory. 64 KiB
/// matches the kernel's hard limit on a single xattr value.
const MAX_BUF: usize = 64 * 1024;

/// Generic "fetch xattr into a growing buffer" helper. Used by the path
/// and fd variants alike — the only difference is the actual syscall.
fn fetch<F>(mut call: F) -> Result<Vec<u8>>
where
    F: FnMut(&mut [u8]) -> rustix::io::Result<usize>,
{
    let mut buf = vec![0u8; INITIAL_BUF];
    loop {
        match call(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                return Ok(buf);
            }
            Err(rustix::io::Errno::RANGE) => {
                let new_len = buf.len().saturating_mul(2);
                if new_len > MAX_BUF {
                    return Err(Error::from_errno("getxattr", rustix::io::Errno::RANGE));
                }
                buf.resize(new_len, 0);
                continue;
            }
            Err(e) => return Err(Error::from_errno("getxattr", e)),
        }
    }
}

/// Trim trailing NULs (libselinux behavior — the kernel returns
/// NUL-terminated context strings on most filesystems) and wrap the
/// raw bytes in a [`SecurityContext`]. The trans form is left
/// unmaterialized; the first caller that asks for it via
/// `SecurityContext::trans()` triggers the setrans round-trip.
fn finalize(bytes: Vec<u8>) -> Result<SecurityContext> {
    let trimmed_end = bytes.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    if trimmed_end == 0 {
        // A zero-length `security.selinux` value is not a valid context.
        // libselinux's `getfilecon_raw`/`fgetfilecon_raw` explicitly
        // remap this case (`ret == 0`) to `ENOTSUP` rather than handing
        // back an empty string that would silently corrupt downstream
        // policy checks.
        return Err(Error::from_errno("getxattr", rustix::io::Errno::NOTSUP));
    }
    let raw = std::str::from_utf8(&bytes[..trimmed_end])
        .map_err(|e| Error::not_utf8("xattr::finalize", e))?
        .to_owned();
    Ok(SecurityContext::from_raw(raw))
}

/// Encode a `SecurityContext` to the byte payload SELinux expects.
/// Always appends a trailing NUL — libselinux does the same; some
/// filesystems are picky about it. The kernel only ever accepts raw
/// contexts, and `SecurityContext` stores exactly that form, so the
/// encoding is a direct byte copy.
fn encode(ctx: &SecurityContext) -> Vec<u8> {
    let raw = ctx.raw().as_bytes();
    let mut bytes = Vec::with_capacity(raw.len() + 1);
    bytes.extend_from_slice(raw);
    bytes.push(0);
    bytes
}

// ---------------------------------------------------------------------
// Core get/set helpers (private). The [`SelinuxXattr`] trait impls
// below dispatch through these.

fn get_path(path: &Path) -> Result<SecurityContext> {
    let bytes = fetch(|buf| rustix::fs::getxattr(path, SECURITY_SELINUX, &mut buf[..]))?;
    finalize(bytes)
}

fn get_lpath(path: &Path) -> Result<SecurityContext> {
    let bytes = fetch(|buf| rustix::fs::lgetxattr(path, SECURITY_SELINUX, &mut buf[..]))?;
    finalize(bytes)
}

fn get_fd(fd: BorrowedFd<'_>) -> Result<SecurityContext> {
    let bytes = fetch(|buf| rustix::fs::fgetxattr(fd, SECURITY_SELINUX, &mut buf[..]))?;
    finalize(bytes)
}

fn set_path(path: &Path, ctx: &SecurityContext, follow: bool) -> Result<()> {
    let payload = encode(ctx);
    let res = if follow {
        rustix::fs::setxattr(path, SECURITY_SELINUX, &payload, XattrFlags::empty())
    } else {
        rustix::fs::lsetxattr(path, SECURITY_SELINUX, &payload, XattrFlags::empty())
    };
    res.map_err(|e| Error::from_errno("setxattr", e))
}

fn set_fd(fd: BorrowedFd<'_>, ctx: &SecurityContext) -> Result<()> {
    let payload = encode(ctx);
    rustix::fs::fsetxattr(fd.as_fd(), SECURITY_SELINUX, &payload, XattrFlags::empty())
        .map_err(|e| Error::from_errno("fsetxattr", e))
}

// ---------------------------------------------------------------------
// Public trait — the modern API surface.

/// Read and write SELinux file labels on anything path- or fd-like.
///
/// rsguard implements this for [`Path`] (follows symlinks), the
/// [`Symlink`] newtype (operates on the link itself), and
/// [`BorrowedFd<'_>`] (open file descriptors). Callers reach for it
/// instead of the libselinux-style `getfilecon` / `lgetfilecon` /
/// `fgetfilecon` free-function fan-out.
///
/// ```no_run
/// use std::path::Path;
/// use rsguard::xattr::{SelinuxXattr, Symlink};
///
/// // Follow symlinks (== libselinux getfilecon).
/// let ctx = Path::new("/etc/passwd").get_label()?;
///
/// // Operate on the link itself (== libselinux lgetfilecon).
/// let link_ctx = Symlink(Path::new("/some/link")).get_label()?;
/// # Ok::<(), rsguard::Error>(())
/// ```
pub trait SelinuxXattr {
    /// Read the kernel-stored SELinux context for this target.
    fn get_label(&self) -> Result<SecurityContext>;
    /// Write a SELinux context to this target. The kernel rejects
    /// malformed contexts with `EINVAL`; for pre-flight validation see
    /// [`SecurityContext::parse_raw`].
    fn set_label(&self, ctx: &SecurityContext) -> Result<()>;
}

impl SelinuxXattr for Path {
    fn get_label(&self) -> Result<SecurityContext> {
        get_path(self)
    }
    fn set_label(&self, ctx: &SecurityContext) -> Result<()> {
        set_path(self, ctx, /* follow = */ true)
    }
}

/// Path wrapper that requests `lstat`-style xattr operations — the
/// label is read from / written to the symlink itself rather than
/// its target.
///
/// ```no_run
/// use std::path::Path;
/// use rsguard::xattr::{SelinuxXattr, Symlink};
///
/// let ctx = Symlink(Path::new("/var/run/rsyslogd.pid")).get_label()?;
/// # Ok::<(), rsguard::Error>(())
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Symlink<'a>(pub &'a Path);

impl SelinuxXattr for Symlink<'_> {
    fn get_label(&self) -> Result<SecurityContext> {
        get_lpath(self.0)
    }
    fn set_label(&self, ctx: &SecurityContext) -> Result<()> {
        set_path(self.0, ctx, /* follow = */ false)
    }
}

impl SelinuxXattr for BorrowedFd<'_> {
    fn get_label(&self) -> Result<SecurityContext> {
        get_fd(*self)
    }
    fn set_label(&self, ctx: &SecurityContext) -> Result<()> {
        set_fd(*self, ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn synth_ctx(raw: &str) -> SecurityContext {
        SecurityContext::from_raw(raw.to_owned())
    }

    #[test]
    fn encode_appends_trailing_nul() {
        let ctx = synth_ctx("system_u:object_r:tmp_t:s0");
        let bytes = encode(&ctx);
        assert_eq!(*bytes.last().unwrap(), 0);
    }

    #[test]
    fn finalize_trims_trailing_nuls() {
        let bytes = b"system_u:object_r:tmp_t:s0\0\0".to_vec();
        let ctx = finalize(bytes).unwrap();
        assert_eq!(ctx.raw().as_bytes(), b"system_u:object_r:tmp_t:s0");
    }

    #[test]
    fn finalize_wraps_raw_bytes_verbatim() {
        // The single-representation SecurityContext stores the kernel
        // bytes as `raw`. `trans()` is lazy and falls back to the raw
        // form when setrans is unavailable (typical for tests).
        let ctx = finalize(b"system_u:object_r:tmp_t:s0\0".to_vec()).unwrap();
        assert_eq!(ctx.raw(), "system_u:object_r:tmp_t:s0");
        assert_eq!(ctx.trans(), "system_u:object_r:tmp_t:s0");
    }

    /// Writes back the label a new file got (any policy, Linux or
    /// Android, accepts it) and reads it again.
    #[test]
    fn round_trip_via_tmp_file() {
        if !crate::selinux_enabled_or_skip() {
            return;
        }
        let mut tmp = tempfile_in(&std::env::temp_dir()).expect("create temp file");
        tmp.write_all(b"hi").unwrap();
        let fd = tmp.as_fd();
        let want = fd.get_label().expect("label of a new file");
        if let Err(e) = fd.set_label(&want) {
            // Unprivileged on a filesystem that refuses the write.
            eprintln!("SKIP round_trip_via_tmp_file: set_label: {e}");
            return;
        }
        let got = fd.get_label().expect("SelinuxXattr::get_label after set");
        assert_eq!(got.raw(), want.raw());
    }

    fn tempfile_in(dir: &std::path::Path) -> Option<std::fs::File> {
        let pid = rustix::process::getpid().as_raw_nonzero().get();
        let path = dir.join(format!("rsguard-xattr-{pid}.tmp"));
        let _ = std::fs::remove_file(&path);
        let f = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .ok()?;
        // unlink immediately so the test leaves nothing behind
        let _ = std::fs::remove_file(&path);
        Some(f)
    }
}
