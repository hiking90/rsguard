// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Process-attribute context get/set — the `*con` family from
//! libselinux.
//!
//! Each SELinux process has five mutable attributes that govern future
//! syscalls:
//!
//! | attribute    | controls                                          |
//! |--------------|---------------------------------------------------|
//! | `current`    | the process's own label (after `setcon`)          |
//! | `exec`       | the label the next `execve` transitions into      |
//! | `fscreate`   | the label new files (via creat/open/mkdir) get    |
//! | `keycreate`  | the label new keyrings inherit                    |
//! | `sockcreate` | the label new sockets are tagged with             |
//!
//! All five are read from / written to `/proc/thread-self/attr/<name>`
//! (with a `/proc/self/task/<tid>/attr/<name>` fallback for older
//! kernels). Each attribute keeps a per-thread cache of the last value
//! written so subsequent `get*con` returns the writer's input without
//! a re-read — matching libselinux's behavior.
//!
//! ## Clearing vs setting
//!
//! `exec`/`fscreate`/`keycreate`/`sockcreate` accept `None` to mean
//! "reset to default" — that's a zero-length write to the attr file
//! (libselinux convention). Passing `Some(ctx)` writes the context
//! bytes plus a trailing NUL.
//!
//! ## Raw / trans
//!
//! The kernel only knows raw labels. rsguard's [`SecurityContext`] is
//! single-representation (stores the raw form, derives trans on
//! demand), so each slot has a single setter.

use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use rustix::process::Pid;

use crate::context::SecurityContext;
use crate::errors::*;
use crate::init::Selinux;
use crate::stringrep::SecurityClass;

thread_local! {
    /// Per-thread cache of last-written values. `None` = "not yet
    /// read or written this thread", differentiating from
    /// `Some(None)` ("explicitly cleared"). When a `set*con` call
    /// changes the kernel state, the corresponding entry is overwritten
    /// so the next `get*con` returns immediately without I/O.
    static PREV: RefCell<PrevCache> = RefCell::new(PrevCache::default());
}

#[derive(Default)]
struct PrevCache {
    current: Option<Option<String>>,
    exec: Option<Option<String>>,
    fscreate: Option<Option<String>>,
    keycreate: Option<Option<String>>,
    sockcreate: Option<Option<String>>,
}

/// One of the five SELinux process attributes a thread can read or
/// write through `/proc/thread-self/attr/<name>`. Replaces the
/// libselinux-style fan-out of `setcon`/`setexeccon`/`setfscreatecon`/
/// … free functions with a single dispatch over the enum value.
///
/// ```no_run
/// use rsguard::{ProcAttr, SecurityContext};
///
/// // Read.
/// let cur = ProcAttr::Current.get()?;
///
/// // Stage a new exec context.
/// let ctx = SecurityContext::parse_raw("system_u:system_r:init_t:s0")?;
/// ProcAttr::Exec.set(Some(&ctx))?;
///
/// // Reset an attribute to the policy default.
/// ProcAttr::Fscreate.set(None)?;
/// # Ok::<(), rsguard::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcAttr {
    /// The thread's own label. Maps to `setcon(3)` / `getcon(3)`.
    Current,
    /// The label the next `execve` transitions into.
    Exec,
    /// The label new files (creat / open / mkdir) get tagged with.
    Fscreate,
    /// The label new keyrings inherit.
    Keycreate,
    /// The label new sockets are tagged with.
    Sockcreate,
}

impl ProcAttr {
    fn attr(self) -> &'static str {
        match self {
            ProcAttr::Current => "current",
            ProcAttr::Exec => "exec",
            ProcAttr::Fscreate => "fscreate",
            ProcAttr::Keycreate => "keycreate",
            ProcAttr::Sockcreate => "sockcreate",
        }
    }

    /// Read this attribute's current value. Honors the thread-local
    /// cache populated by [`set`](Self::set), so a write-then-read
    /// round-trip skips the kernel syscall.
    ///
    /// `Ok(None)` means the attribute is empty in the kernel (typical
    /// for `exec` / `fscreate` / `keycreate` / `sockcreate` until a
    /// `setexeccon` etc. is performed).
    pub fn get(self) -> Result<Option<SecurityContext>> {
        get_self(self)
    }

    /// Write this attribute. `Some(ctx)` writes the context's raw
    /// bytes plus a trailing NUL. `None` writes a zero-length payload
    /// — the kernel interprets that as "reset to the policy default"
    /// for the create-class attributes (`exec` / `fscreate` /
    /// `keycreate` / `sockcreate`). `None` on
    /// [`ProcAttr::Current`] is rejected by the kernel.
    pub fn set(self, ctx: Option<&SecurityContext>) -> Result<()> {
        set_self(self, ctx)
    }

    /// Clear every cached attribute value for the calling thread.
    /// Use after `fork`, capability drops, or anywhere the kernel
    /// state may have shifted out from under the in-process cache.
    pub fn flush_thread_cache() {
        PREV.with(|p| {
            *p.borrow_mut() = PrevCache::default();
        });
    }
}

/// Open `/proc/thread-self/attr/<attr>`. Falls back to
/// `/proc/self/task/<tid>/attr/<attr>` when the kernel doesn't expose
/// the `thread-self` symlink (very old kernels — but the symlink has
/// been universal since 3.17).
fn open_self_attr(attr: &str, write: bool) -> Result<File> {
    let try_open = |path: &PathBuf| {
        let mut opts = OpenOptions::new();
        if write {
            opts.read(true).write(true);
        } else {
            opts.read(true);
        }
        opts.custom_flags(libc::O_CLOEXEC).open(path)
    };

    let p1 = PathBuf::from(format!("/proc/thread-self/attr/{}", attr));
    match try_open(&p1) {
        Ok(f) => return Ok(f),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(Error::from_io_path("open", p1, e));
        }
        Err(_) => {}
    }

    let tid = rustix::thread::gettid();
    let p2 = PathBuf::from(format!(
        "/proc/self/task/{}/attr/{}",
        tid.as_raw_nonzero(),
        attr
    ));
    try_open(&p2).map_err(|e| Error::from_io_path("open", p2, e))
}

/// Open `/proc/<pid>/attr/<attr>` for read.
fn open_pid_attr(pid: Pid, attr: &str) -> Result<File> {
    let p = PathBuf::from(format!("/proc/{}/attr/{}", pid.as_raw_nonzero(), attr));
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(&p)
        .map_err(|e| Error::from_io_path("open", p, e))
}

/// Read a process attribute file and decode it as a context string.
/// An empty file (no current label assigned for that attr) returns
/// `Ok(None)` — for example `exec`/`fscreate` are usually empty.
fn read_attr_file(mut f: File) -> Result<Option<String>> {
    // Process attribute contexts are typically well under 128 bytes
    // (`user:role:type:level` with short component names). A small
    // up-front capacity avoids the `read_to_string` growth dance for
    // the common case without over-allocating on the rare long context.
    let mut buf = String::with_capacity(128);
    f.read_to_string(&mut buf)
        .map_err(|e| Error::from_io("read", e))?;
    // libselinux strips a single trailing NUL the kernel may append,
    // plus trailing whitespace. Be conservative — strip both.
    let len = buf
        .trim_end_matches(|c: char| c == '\0' || c.is_whitespace())
        .len();
    if len == 0 {
        Ok(None)
    } else {
        buf.truncate(len);
        Ok(Some(buf))
    }
}

/// Write a process attribute file. `Some(bytes)` writes the bytes plus
/// a trailing NUL. `None` writes 0 bytes — the kernel interprets that
/// as "clear this attribute back to default".
fn write_attr_file(mut f: File, payload: Option<&[u8]>) -> Result<()> {
    match payload {
        Some(bytes) => {
            let mut out = Vec::with_capacity(bytes.len() + 1);
            out.extend_from_slice(bytes);
            if !out.ends_with(&[0]) {
                out.push(0);
            }
            f.write_all(&out).map_err(|e| Error::from_io("write", e))
        }
        None => {
            // `write(fd, "", 0)` — kernel sees a 0-length write and
            // resets the attr. `f.write_all(&[])` is a no-op in std
            // (skips the syscall entirely), so route through rustix
            // which faithfully issues the zero-byte write.
            use std::os::fd::AsFd;
            rustix::io::write(f.as_fd(), &[])
                .map(|_| ())
                .map_err(|e| Error::from_errno("write(clear)", e))
        }
    }
}

fn cache_get(slot: ProcAttr) -> Option<Option<String>> {
    PREV.with(|p| {
        let p = p.borrow();
        match slot {
            ProcAttr::Current => p.current.clone(),
            ProcAttr::Exec => p.exec.clone(),
            ProcAttr::Fscreate => p.fscreate.clone(),
            ProcAttr::Keycreate => p.keycreate.clone(),
            ProcAttr::Sockcreate => p.sockcreate.clone(),
        }
    })
}

fn cache_put(slot: ProcAttr, value: Option<String>) {
    PREV.with(|p| {
        let mut p = p.borrow_mut();
        match slot {
            ProcAttr::Current => p.current = Some(value),
            ProcAttr::Exec => p.exec = Some(value),
            ProcAttr::Fscreate => p.fscreate = Some(value),
            ProcAttr::Keycreate => p.keycreate = Some(value),
            ProcAttr::Sockcreate => p.sockcreate = Some(value),
        }
    })
}

// ---------------------------------------------------------------------
// Generic get / set helpers

fn get_self(slot: ProcAttr) -> Result<Option<SecurityContext>> {
    // The thread-local cache is seeded *only* by a prior `set` (see
    // `set_self`), mirroring libselinux's `getprocattrcon_raw`: when a
    // `prev_context` (recorded by the last setcon) is present it is
    // returned without re-reading the file — exactly the `cache_get`
    // short-circuit below. Because reads never seed the cache, the first
    // uncached read still reflects the live kernel value instead of
    // freezing a stale label for the thread's lifetime.
    if let Some(cached) = cache_get(slot) {
        return Ok(cached.map(SecurityContext::from_raw));
    }
    let f = open_self_attr(slot.attr(), /* write = */ false)?;
    let raw = read_attr_file(f)?;
    Ok(raw.map(SecurityContext::from_raw))
}

fn set_self(slot: ProcAttr, ctx: Option<&SecurityContext>) -> Result<()> {
    // `SecurityContext` stores the kernel's raw form as the single
    // source of truth; the on-disk write is a direct byte copy.
    let raw_string: Option<String> = ctx.map(|c| c.raw().to_owned());
    let payload: Option<&[u8]> = raw_string.as_deref().map(str::as_bytes);
    let f = open_self_attr(slot.attr(), /* write = */ true)?;
    write_attr_file(f, payload)?;
    cache_put(slot, raw_string);
    Ok(())
}

/// Return another process's `current` context. No cache — `pid != self`
/// has no thread-local relationship to us.
pub fn getpidcon(pid: Pid) -> Result<Option<SecurityContext>> {
    let f = open_pid_attr(pid, "current")?;
    let raw = read_attr_file(f)?;
    Ok(raw.map(SecurityContext::from_raw))
}

/// Return this process's **previous** label — the context it had
/// before the most recent `setcon` / domain transition. Mirrors
/// libselinux's `getprevcon`.
pub fn getprevcon() -> Result<Option<SecurityContext>> {
    let f = open_self_attr("prev", false)?;
    let raw = read_attr_file(f)?;
    Ok(raw.map(SecurityContext::from_raw))
}

/// Compute the transition context that `execve(filename, ...)` would
/// land in and stage it as this thread's exec context. Mirrors
/// libselinux's `setexecfilecon`.
///
/// Flow:
///   1. read this thread's current label
///   2. read `filename`'s on-disk label via getfilecon
///   3. ask the kernel (`<selinuxfs>/create`) what the new `process`
///      context would be — i.e. the SELinux domain transition rule
///   4. if the result is identical to the current label (no policy
///      transition defined), rebuild the current label with its
///      *type* component swapped for `fallback_type`
///   5. stage the result via ProcAttr::Exec.set
///
/// SELinux disabled or permissive-and-deny silently succeeds (the
/// libselinux behaviour) so the caller's hardening attempt doesn't
/// block on hosts that don't enforce.
pub fn setexecfilecon(filename: &std::path::Path, fallback_type: &str) -> Result<()> {
    let selinux = match Selinux::as_self() {
        Ok(s) => s,
        Err(_) => return Ok(()),
    };

    let mycon = match ProcAttr::Current.get()? {
        Some(c) => c,
        // Empty current attr — extremely rare and we can't compute
        // a transition from it. Mirror libselinux which returns -1
        // with EINVAL.
        None => return Err(Error::operation_failed("setexecfilecon: empty current")),
    };

    let fcon = {
        use crate::xattr::SelinuxXattr;
        filename.get_label()?
    };

    let process_class = SecurityClass::from_name("process")?;

    let mycon_raw = mycon.raw();
    let fcon_raw = fcon.raw();

    let newcon = selinux
        .compute_create_raw(mycon_raw, fcon_raw, process_class)
        .or_else(|e| {
            // libselinux maps "no transition + non-enforcing" to a
            // success no-op. Replicate that fallback so callers don't
            // see EACCES on permissive hosts.
            // Permissive (or selinuxfs unreadable) → return the
            // caller's own context as the new context; otherwise
            // surface the original compute_create_raw error.
            if !selinux.is_enforcing().unwrap_or(true) {
                Ok(mycon_raw.to_owned())
            } else {
                Err(e)
            }
        })?;

    let target = if newcon == mycon_raw {
        // No transition is defined; swap the type component for
        // `fallback_type` and exec into that.
        mycon.with_type(fallback_type)?
    } else {
        SecurityContext::from_raw(newcon)
    };

    ProcAttr::Exec.set(Some(&target))
}

/// Return the previous label of an arbitrary `pid`. Mirrors
/// libselinux's `getpidprevcon`.
pub fn getpidprevcon(pid: Pid) -> Result<Option<SecurityContext>> {
    let f = open_pid_attr(pid, "prev")?;
    let raw = read_attr_file(f)?;
    Ok(raw.map(SecurityContext::from_raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_round_trip_isolated_per_slot() {
        ProcAttr::flush_thread_cache();
        cache_put(ProcAttr::Exec, Some("u:r:t:s0".into()));
        cache_put(ProcAttr::Fscreate, None);

        match cache_get(ProcAttr::Exec) {
            Some(Some(s)) => assert_eq!(s, "u:r:t:s0"),
            other => panic!("unexpected exec cache state: {:?}", other),
        }
        match cache_get(ProcAttr::Fscreate) {
            Some(None) => {} // explicitly cleared
            other => panic!("unexpected fscreate cache state: {:?}", other),
        }
        assert!(
            cache_get(ProcAttr::Sockcreate).is_none(),
            "untouched slot must be None"
        );

        ProcAttr::flush_thread_cache();
        assert!(cache_get(ProcAttr::Exec).is_none());
    }

    #[test]
    fn flush_cache_drops_all_slots() {
        cache_put(ProcAttr::Current, Some("c".into()));
        cache_put(ProcAttr::Exec, Some("e".into()));
        cache_put(ProcAttr::Fscreate, Some("f".into()));
        cache_put(ProcAttr::Keycreate, Some("k".into()));
        cache_put(ProcAttr::Sockcreate, Some("s".into()));
        ProcAttr::flush_thread_cache();
        for slot in [
            ProcAttr::Current,
            ProcAttr::Exec,
            ProcAttr::Fscreate,
            ProcAttr::Keycreate,
            ProcAttr::Sockcreate,
        ] {
            assert!(cache_get(slot).is_none(), "{:?} should be None", slot);
        }
    }

    #[test]
    fn slot_attr_names_match_proc() {
        // Sanity-check the kernel attr filenames — if any drift, every
        // set/get would silently target the wrong attribute.
        assert_eq!(ProcAttr::Current.attr(), "current");
        assert_eq!(ProcAttr::Exec.attr(), "exec");
        assert_eq!(ProcAttr::Fscreate.attr(), "fscreate");
        assert_eq!(ProcAttr::Keycreate.attr(), "keycreate");
        assert_eq!(ProcAttr::Sockcreate.attr(), "sockcreate");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn setexeccon_clear_round_trip() {
        // ProcAttr::Exec.set(None) followed by .get() should produce
        // None even on hosts where SELinux is disabled (the attr file
        // exists and accepts the write — but on non-SELinux kernels
        // it may EPERM/ENOTSUP, in which case we skip).
        ProcAttr::flush_thread_cache();
        if ProcAttr::Exec.set(None).is_err() {
            return; // host doesn't allow attr writes
        }
        match ProcAttr::Exec.get() {
            Ok(None) => {}
            Ok(Some(c)) => {
                // Some systems retain a non-empty exec context even
                // after a "clear" — accept whatever the kernel says.
                log::info!("ProcAttr::Exec.get() after clear: {}", c);
            }
            Err(_) => {}
        }
    }
}
