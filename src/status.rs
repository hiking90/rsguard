// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! SELinux kernel status page interface.
//!
//! This module provides access to the SELinux kernel status page at `/selinux/status`.
//! It allows monitoring SELinux enforcing mode, policy reload events, and other status
//! information without making system calls for each query.

use std::fs::File;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;

use crate::errors::*;
use crate::init::Selinux;

/// Mirror of the SELinux status page in kernel memory, matching the
/// kernel's C `selinux_status_t`.
// Fields are read as `AtomicU32` rather than plain `u32`: the kernel
// mutates this mapping concurrently, and in Rust a plain (non-atomic)
// load racing with a foreign writer is undefined behavior. `AtomicU32`
// has the same layout as `u32`, so the kernel's plain stores remain
// layout-compatible, while `load(Relaxed)` gives us well-defined reads.
// `repr(C)` (not `packed`): every field is a `u32` already at its
// natural 4-byte offset, so the layout is identical to the kernel's
// `selinux_status_t`, and we avoid forming references to packed fields
// (which `AtomicU32::load` requires).
#[repr(C)]
struct SelinuxStatusPage {
    /// Version number of this structure
    version: AtomicU32,
    /// Sequence number for seqlock logic
    sequence: AtomicU32,
    /// Current setting of enforcing mode
    enforcing: AtomicU32,
    /// Number of times policy was reloaded
    policyload: AtomicU32,
    /// Current setting of deny_unknown
    deny_unknown: AtomicU32,
}

/// Owning wrapper around a `PROT_READ` mapping of the kernel status
/// page, which the kernel keeps updating.
///
/// Concentrates every raw-pointer access into a single `read` method so
/// the rest of the module can stay in safe code.
struct StatusMap {
    ptr: NonNull<SelinuxStatusPage>,
    len: usize,
}

// StatusMap owns a `PROT_READ` mapping and never writes through `ptr`:
// its only access is the `Relaxed` load in `read`, which takes a `Field`
// rather than a closure. Nothing in it is tied to the creating thread,
// so moving or sharing the handle is sound. The kernel's concurrent
// writes are covered by the `AtomicU32` fields, stated at the mmap call.
unsafe impl Send for StatusMap {}
unsafe impl Sync for StatusMap {}

impl StatusMap {
    fn new(file: &File, len: usize) -> Result<Self> {
        // SAFETY: with a null hint and no MAP_FIXED the kernel picks an
        // address that overlaps no existing Rust memory. The kernel
        // keeps writing the page; `read` forms a reference to
        // `SelinuxStatusPage`, whose fields are `AtomicU32`, so those
        // writes are not changes a reference forbids. The mapping is
        // PROT_READ, so `read` does nothing with that reference but a
        // `Relaxed` load of one `u32` field (see `read`).
        let mapped = unsafe {
            rustix::mm::mmap(
                std::ptr::null_mut(),
                len,
                rustix::mm::ProtFlags::READ,
                rustix::mm::MapFlags::SHARED,
                file,
                0,
            )
        };
        let raw = mapped.map_err(|e| Error::from_errno("mmap", e))?;

        let ptr = NonNull::new(raw.cast::<SelinuxStatusPage>())
            .ok_or_else(|| Error::invalid_data("mmap returned null"))?;

        Ok(Self { ptr, len })
    }

    /// Load `field` from the status page, whose `AtomicU32` fields the
    /// kernel updates concurrently. The load is `Relaxed`; callers that
    /// need ordering get it from a separate `fence`.
    ///
    /// Takes a `Field` rather than a closure over `&SelinuxStatusPage`:
    /// the mapping is `PROT_READ`, and `core::sync::atomic` ("Atomic
    /// accesses to read-only memory") permits only `Relaxed` loads of at
    /// most the target's size limit there. A closure could call
    /// `load(Acquire)` (UB) or a store/RMW (SIGSEGV) on the same field.
    #[inline]
    fn read(&self, field: Field) -> u32 {
        // SAFETY: ptr is a page-aligned mapping of a SelinuxStatusPage
        // for the lifetime of `self`; no `&mut` aliases it, and the
        // kernel's writes land only in its `AtomicU32` fields (see
        // `new`). The reference does not leave this function, and the
        // only operation on it is one 4-byte `Relaxed` load, which
        // `core::sync::atomic` allows on read-only memory on every
        // target in its table.
        let page = unsafe { self.ptr.as_ref() };
        let atomic = match field {
            Field::Sequence => &page.sequence,
            Field::Enforcing => &page.enforcing,
            Field::Policyload => &page.policyload,
            Field::DenyUnknown => &page.deny_unknown,
        };
        atomic.load(Ordering::Relaxed)
    }
}

/// Status page field that `StatusMap::read` loads.
#[derive(Clone, Copy)]
enum Field {
    Sequence,
    Enforcing,
    Policyload,
    DenyUnknown,
}

impl Drop for StatusMap {
    fn drop(&mut self) {
        // SAFETY: ptr / len come from a successful mmap call, and no
        // reference into the page is live: the one `read` forms does not
        // outlive the call. munmap can fail (EINVAL on a
        // mangled handle), but that requires external state corruption;
        // log rather than panic so a drop failure doesn't abort the
        // process.
        let unmapped =
            unsafe { rustix::mm::munmap(self.ptr.as_ptr().cast::<std::ffi::c_void>(), self.len) };
        if let Err(e) = unmapped {
            log::error!("StatusMap::drop: munmap failed: {}", e);
        }
    }
}

/// Move `last_seqno` to the sequence `read` returns. `true` when it
/// moved from an earlier reading, `false` on the first call (the odd
/// sentinel) or when nothing changed. Of several concurrent callers,
/// only the one whose exchange moves `last_seqno` forward returns
/// `true` for that move, which may span several changes.
fn advance(last_seqno: &AtomicU32, mut read: impl FnMut() -> u32) -> bool {
    loop {
        // Load `last` before reading the page: the reading is then no
        // older than `last`, so the exchange never moves it back.
        let last = last_seqno.load(Ordering::SeqCst);
        let curr = read();
        if last == curr {
            return false;
        }
        let swapped = last_seqno.compare_exchange(last, curr, Ordering::SeqCst, Ordering::SeqCst);
        if swapped.is_ok() {
            return last & 1 == 0;
        }
    }
}

/// SELinux status monitor that provides access to kernel status information.
///
/// This struct maps the SELinux kernel status page and provides methods to
/// read the current enforcing mode, policy load count, and other status
/// information efficiently.
pub struct Status {
    map: StatusMap,
    /// Sequence at the last [`updated`](Self::updated) call; the odd
    /// `u32::MAX` until the first.
    last_seqno: AtomicU32,
}

impl std::fmt::Debug for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Status").finish_non_exhaustive()
    }
}

/// The status page fields the AVC follows, read in one seqlock pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Snapshot {
    /// The page's (even) sequence when the fields were read.
    pub(crate) seqno: u32,
    pub(crate) enforcing: bool,
    /// The kernel's policy load counter, the seqno of
    /// `SELNL_MSG_POLICYLOAD` and of access decisions.
    pub(crate) policyload: u32,
}

impl Status {
    /// Opens and maps the SELinux kernel status page.
    ///
    /// This function attempts to open `/selinux/status` and map it into memory.
    /// The status page provides efficient access to SELinux state without
    /// requiring system calls for each query.
    ///
    /// # Returns
    ///
    /// Returns `Ok(Status)` on success, or an error if the status page
    /// cannot be opened or mapped.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - SELinux is not enabled or mounted
    /// - The status file cannot be opened
    /// - Memory mapping fails
    ///
    /// # Example
    ///
    /// ```no_run
    /// use rsguard::status::Status;
    ///
    /// let status = Status::new()?;
    /// println!("SELinux enforcing: {}", status.is_enforcing());
    /// # Ok::<(), rsguard::Error>(())
    /// ```
    pub fn new() -> Result<Self> {
        let selinux = Selinux::as_self().map_err(|_| Error::SelinuxNotEnabled)?;
        Self::from_mount(selinux.mount_path(), selinux.page_size())
    }

    /// Construct from an explicit mount path + page size. Used by
    /// [`Selinux::as_self`]'s init closure to break the recursive
    /// `as_self → Avc::new → Status::new → as_self` cycle that would
    /// otherwise deadlock on the shared `OnceLock`. External callers
    /// should use [`Status::new`].
    pub(crate) fn from_mount(mount_path: &Path, page_size: usize) -> Result<Self> {
        let status_path = mount_path.join("status");

        let file = File::open(&status_path)
            .map_err(|err| Error::from_io_path("open", &status_path, err))?;

        let map = StatusMap::new(&file, page_size)?;

        Ok(Self {
            map,
            last_seqno: AtomicU32::new(u32::MAX), // odd → "no prior reading"
        })
    }

    /// Read the sequence number, spinning while an update is in flight.
    ///
    /// The kernel increments `sequence` to an odd value before updating
    /// the page and back to even when done; an even reading is therefore
    /// a stable snapshot point. The load is followed by a `SeqCst`
    /// fence, which [`Avc::sync_kernel_state`](crate::Avc) relies on.
    pub(crate) fn read_sequence(&self) -> u32 {
        loop {
            let seqno = self.map.read(Field::Sequence);
            std::sync::atomic::fence(Ordering::SeqCst);

            if seqno & 1 == 0 {
                return seqno;
            }

            thread::yield_now();
        }
    }

    /// Read a value from the status page with seqlock protection.
    fn read_with_seqlock(&self, field: Field) -> u32 {
        loop {
            let seqno1 = self.read_sequence();
            let value = self.map.read(field);
            // Fence so the data loads above cannot be reordered after the
            // trailing sequence load — otherwise a torn update could slip
            // past the `seqno1 == seqno2` check on a weakly-ordered CPU.
            std::sync::atomic::fence(Ordering::SeqCst);
            let seqno2 = self.map.read(Field::Sequence);

            if seqno1 == seqno2 {
                return value;
            }
        }
    }

    /// Read the enforcing mode and policy load counter together, with
    /// the sequence they belong to.
    pub(crate) fn snapshot(&self) -> Snapshot {
        loop {
            let seqno = self.read_sequence();
            let enforcing = self.map.read(Field::Enforcing) != 0;
            let policyload = self.map.read(Field::Policyload);
            // Order the data loads before the trailing sequence load.
            std::sync::atomic::fence(Ordering::SeqCst);
            if self.map.read(Field::Sequence) == seqno {
                return Snapshot {
                    seqno,
                    enforcing,
                    policyload,
                };
            }
        }
    }

    /// Checks if SELinux status has been updated since the last call.
    ///
    /// The first call records the current sequence and returns `false`,
    /// as libselinux's `selinux_status_updated` does, even if the page
    /// changed after the `Status` was created. Later calls return `true`
    /// when the enforcing mode changed or a policy was loaded since the
    /// previous call. When several threads call it on one `Status`, a
    /// change is reported to one of them, never twice; changes that one
    /// call sees together are one `true`.
    ///
    /// Every call also applies the page to the [`Selinux::avc`], as
    /// [`Avc::has_perm`](crate::Avc::has_perm) does. If another thread is
    /// applying a change at that moment, it is that thread that applies
    /// this one too, before it returns; so right after `true` the AVC
    /// may not show the change yet.
    ///
    /// # Returns
    ///
    /// - `true` if status has been updated
    /// - `false` if no changes detected
    ///
    /// # Example
    ///
    /// ```no_run
    /// use rsguard::status::Status;
    ///
    /// let status = Status::new()?;
    ///
    /// // The first call only records the current sequence
    /// assert_eq!(status.updated(), false);
    ///
    /// // After a policy change, this would return true
    /// if status.updated() {
    ///     println!("SELinux status changed!");
    /// }
    /// # Ok::<(), rsguard::Error>(())
    /// ```
    pub fn updated(&self) -> bool {
        let changed = advance(&self.last_seqno, || self.read_sequence());
        crate::avc::sync_kernel_state();
        changed
    }

    /// Returns the current SELinux enforcing mode.
    ///
    /// Infallible: the read is a seqlock loop over the kernel-mapped
    /// status page, which cannot fail. Only [`Status::new`] (the mmap)
    /// can return an error.
    ///
    /// This is the kernel's mode. The AVC may decide otherwise under an
    /// [`AvcMode`](crate::AvcMode); see [`Avc::is_enforcing`](crate::Avc::is_enforcing).
    ///
    /// ```no_run
    /// use rsguard::status::Status;
    ///
    /// let status = Status::new()?;
    /// if status.is_enforcing() {
    ///     println!("SELinux is enforcing");
    /// } else {
    ///     println!("SELinux is permissive");
    /// }
    /// # Ok::<(), rsguard::Error>(())
    /// ```
    pub fn is_enforcing(&self) -> bool {
        self.read_with_seqlock(Field::Enforcing) != 0
    }

    /// Returns the number of times the SELinux policy has been reloaded.
    ///
    /// This value is incremented each time the SELinux policy is reloaded.
    /// It can be used to detect policy changes by comparing with a previously
    /// stored value.
    ///
    /// ```no_run
    /// use rsguard::status::Status;
    ///
    /// let status = Status::new()?;
    /// let load_count = status.policy_load_count();
    /// println!("Policy has been loaded {} times", load_count);
    /// # Ok::<(), rsguard::Error>(())
    /// ```
    pub fn policy_load_count(&self) -> u32 {
        self.read_with_seqlock(Field::Policyload)
    }

    /// Returns the current deny_unknown setting.
    ///
    /// This indicates how SELinux handles undefined object classes or permissions:
    /// - `true`: queries on undefined items are denied
    /// - `false`: queries on undefined items are allowed
    ///
    /// ```no_run
    /// use rsguard::status::Status;
    ///
    /// let status = Status::new()?;
    /// if status.deny_unknown() {
    ///     println!("Undefined classes/permissions are denied");
    /// } else {
    ///     println!("Undefined classes/permissions are allowed");
    /// }
    /// # Ok::<(), rsguard::Error>(())
    /// ```
    pub fn deny_unknown(&self) -> bool {
        self.read_with_seqlock(Field::DenyUnknown) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each `Field` loads the field it names: a file laid out as the
    /// kernel's page, every field a different value, mapped the way
    /// `Status` maps selinuxfs `status`.
    #[test]
    fn status_map_reads_each_field_by_name() {
        let path = std::env::temp_dir().join(format!("rsguard-status-page-{}", std::process::id()));
        let mut bytes = Vec::new();
        // version, sequence, enforcing, policyload, deny_unknown
        for v in [11u32, 22, 33, 44, 55] {
            bytes.extend_from_slice(&v.to_ne_bytes());
        }
        std::fs::write(&path, &bytes).unwrap();
        let file = File::open(&path).unwrap();
        let map = StatusMap::new(&file, bytes.len()).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(map.read(Field::Sequence), 22);
        assert_eq!(map.read(Field::Enforcing), 33);
        assert_eq!(map.read(Field::Policyload), 44);
        assert_eq!(map.read(Field::DenyUnknown), 55);
    }

    /// On a live system the page agrees with the selinuxfs files. No
    /// test in this binary changes the mode.
    #[test]
    fn test_status_open() {
        let Ok(selinux) = Selinux::as_self() else {
            println!("SKIP: SELinux not available");
            return;
        };
        let status = Status::new().expect("SELinux is on, so the status page opens");
        match selinux.is_enforcing() {
            Ok(enforce) => assert_eq!(status.is_enforcing(), enforce, "enforcing"),
            Err(e) => println!("SKIP enforcing: {e}"),
        }
        match selinux.undefined_handling() {
            Ok((_, deny)) => assert_eq!(status.deny_unknown(), deny, "deny_unknown"),
            Err(e) => println!("SKIP deny_unknown: {e}"),
        }
    }

    #[test]
    fn test_status_updated() {
        if let Ok(status) = Status::new() {
            // First call should return false (no change since creation)
            let updated = status.updated();
            assert!(!updated);

            // Second call should also return false (no change)
            let updated = status.updated();
            assert!(!updated);
        }
    }

    /// The first reading only records the sequence; later ones report
    /// a change once.
    #[test]
    fn advance_reports_each_change_once() {
        let last = AtomicU32::new(u32::MAX);
        assert!(!advance(&last, || 4), "first call");
        assert!(!advance(&last, || 4), "no change");
        assert!(advance(&last, || 6), "changed");
        assert!(!advance(&last, || 6), "reported already");
    }

    /// A caller whose reading is older than one another caller stored
    /// in the meantime neither moves `last_seqno` back nor reports it.
    #[test]
    fn advance_never_moves_back() {
        let last = AtomicU32::new(8);
        let mut readings = [10, 12].into_iter();
        let changed = advance(&last, || {
            let seq = readings.next().expect("two readings");
            if seq == 10 {
                // Another caller reads 12 and stores it before this
                // caller's exchange.
                last.store(12, Ordering::SeqCst);
            }
            seq
        });
        assert!(!changed, "the other caller reported 12");
        assert_eq!(last.load(Ordering::SeqCst), 12);
    }
}
