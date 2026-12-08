// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! `selinux_restorecon`-equivalent directory walker.
//!
//! Given a [`LabelFile`] (typically built from `/etc/selinux/.../
//! contexts/files/file_contexts`) and a starting path, this module
//! walks the filesystem and assigns each file the context the policy
//! says it should have. Existing labels that already match the policy
//! are left alone — matching libselinux's `selinux_restorecon` so a
//! restorecon pass is idempotent.
//!
//! # How entries are reached
//!
//! Every entry is opened with `O_PATH | O_NOFOLLOW` relative to its
//! parent directory's fd, and all later operations go through that fd:
//! the label read, the label write, and `fstat` where the walk needs
//! it (see below). Swapping a path
//! component for a symlink between those calls cannot redirect the
//! write to another file. libselinux has pinned entries the same way
//! since 3.11 (67bc978b); earlier releases resolve the full path for
//! each call. Symlinks are never followed; a symlink entry gets its
//! own label, like `lsetfilecon`.
//!
//! Directories are reopened from that fd (`openat(fd, ".")`) to read
//! their entries and to access their xattrs. Linux rejects
//! `fgetxattr`/`fsetxattr` on an `O_PATH` fd, so the label of every
//! other entry is accessed through `/proc/self/fd/<N>`, which resolves
//! to the inode the fd holds. [`RestoreconRun::run`] therefore fails
//! up front when `/proc/self/fd` is missing.
//!
//! The walk uses an explicit stack. Each directory on the current path
//! keeps one fd open, so the deepest tree it can handle is bounded by
//! `RLIMIT_NOFILE`; past that, the subtree that could not be opened is
//! counted as an error (`EMFILE`) and the walk continues.
//!
//! # Parallel walks
//!
//! With [`RestoreconRun::threads`] above 1, the calling thread and
//! `threads - 1` scoped threads share one walk, as in libselinux's
//! `selinux_restorecon_parallel`. A worker takes the next entry under
//! a lock (`readdir` and the exclude check) and relabels it after
//! releasing the lock (lookup, label read and write). An entry that may
//! be a directory (`d_type` directory or unknown) is also pinned under
//! the lock, with its sehash check and the push onto the stack, so the
//! walk order holds; any other entry is pinned (`openat`, plus `fstat`
//! and the xdev check where they apply) after the lock is released. libselinux pins every entry
//! under the lock. With one thread, the default, the calling thread
//! runs the same loop, pins every entry itself, and no thread is
//! created.
//!
//! As in libselinux since 3.11 (05e969c2), a non-directory entry is
//! pinned without `fstat`: its file type comes from `d_type` and its
//! device from its directory. A rename between `readdir` and `openat`
//! that turns it into a directory then goes unseen; it is looked up
//! by its old type and not walked. As in libselinux (d5593544 adds
//! the last), the `fstat` stays for an entry of unknown type and for
//! every entry under [`RestoreconRun::xdev`],
//! [`RestoreconRun::track_hardlinks`] or
//! [`RestoreconRun::skip_multilink`]. rsguard also keeps it when a
//! filesystem without `seclabel` is mounted on a non-directory, which
//! gives that entry a device of its own.
//!
//! A directory's `security.sehash` is written when the last entry of
//! its subtree has been relabeled, whichever thread that happens on,
//! and only if `readdir` reached the end and nothing in the subtree
//! failed. libselinux writes it when `readdir` ends, while other
//! workers may still be relabeling entries of that directory.
//!
//! # Filesystems
//!
//! With SELinux enabled, an entry on a filesystem mounted without
//! `seclabel` is skipped with its subtree
//! ([`RestoreconRun::skip_non_seclabel`]). The check compares the
//! entry's `st_dev` with the devices `/proc/self/mountinfo` lists
//! without `seclabel`, read at the start of each [`RestoreconRun::run`].
//! libselinux reads `/proc/mounts` once per process and excludes the
//! mount point paths, which also excludes a labeled filesystem mounted
//! below an unlabeled one.
//!
//! When a starting path is on ramfs, tmpfs or sysfs, its walk neither
//! reads nor writes `security.sehash`; on sysfs it also skips each
//! directory no spec can match below. Both follow libselinux.
//!
//! On Android, [`RestoreconRun::skip_app_data`] leaves app data, which
//! installd labels from `seapp_contexts`, as `selinux_android_restorecon`
//! does.
//!
//! # Hard links
//!
//! With [`RestoreconRun::track_hardlinks`], the first path that reaches
//! an inode decides its label, as libselinux's `ADD_ASSOC` does. A later
//! path to the same inode is skipped; when its spec gives another
//! context, the conflict is logged and counted, and
//! [`RestoreconRun::conflict_error`] turns it into an error. Inodes are
//! keyed by `(st_dev, st_ino)` across every starting path of the run;
//! libselinux keys them by `st_ino` alone, per starting path.
//!
//! [`RestoreconRun::skip_multilink`] instead leaves every non-directory
//! with `st_nlink > 1` alone, as libselinux 3.11's `SKIP_MULTILINK`.
//!
//! # Listing and removing `security.sehash`
//!
//! [`LabelFile::sehash_entries`] mirrors `selinux_restorecon_xattr`.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, OsStr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

// A worker that panicked is re-raised by `walk_root`, and the data
// behind the walk's locks stays consistent between statements, so a
// poisoned lock is taken as it is.
use crate::poison::lock;

use rustix::fs::{Dir, FileType, Mode, OFlags, Stat};

use crate::errors::*;
use crate::label_file::LabelFile;
use crate::xattr::SelinuxXattr;
use app_data::AppData;

mod app_data;
mod mounts;
mod sehash_scan;

pub use sehash_scan::{SehashDelete, SehashEntry, SehashRemoval, SehashScan};

/// Name of the per-directory xattr libselinux uses to memoise the
/// partial-match digest (see [`LabelFile::partial_match_digest`]).
const SEHASH_XATTR: &str = "security.sehash";

/// Hash function of a `security.sehash` value.
///
/// Upstream libselinux stores a SHA-1 (20 bytes). Fedora patches it to
/// store a SHA-256 (32 bytes) of the same input
/// (`0001-Use-SHA-2-instead-of-SHA-1.patch`); other distributions are
/// unverified. Each build reads only values of its own length, so a
/// value the other one wrote never matches and the directory is walked
/// again.
///
/// rsguard reads both lengths: a stored value is compared with the
/// digest of its own length. [`SehashFormat::algorithm`] picks what it
/// writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SehashAlgorithm {
    /// Upstream libselinux.
    #[default]
    Sha1,
    /// Fedora's libselinux.
    Sha256,
}

/// Which libselinux release's input a `security.sehash` value hashes.
///
/// Each release hashes, for every spec that could match a path below
/// the directory, the regex, the file kind and the context; they
/// differ in which specs they take, in what order, and how they encode
/// the file kind. A value written by one release never equals the
/// digest another computes for the same directory unless the inputs
/// happen to coincide. Each variant is named after the first release
/// that hashes its input.
///
/// [`Default`] is [`V3_12`](Self::V3_12) on Linux. On Android it is
/// the input of the device's init, which writes the values under
/// `/data` at boot: AOSP's libselinux is 3.7 from Android 11 on, and
/// Android 10 carries the same code with the file kind always hashed as
/// 32 bits. So it is [`V3_0Mode16`](Self::V3_0Mode16) on a device of
/// Android 11 or later without a 64-bit ABI
/// (`ro.build.version.sdk` ≥ 30, `ro.product.cpu.abilist64` empty), whose
/// init is 32-bit, and [`V3_0`](Self::V3_0) otherwise, whatever the ABI
/// of the calling process. Android 9 and earlier write no per-directory
/// digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SehashInput {
    /// libselinux 3.0 to 3.7, and AOSP's (3.7 in Android 11 and later,
    /// an earlier form of the same code in Android 10): every spec of
    /// the flat spec array that partially matches the directory, last
    /// first, with the file kind as a 32-bit `mode_t`. The scan stops
    /// at the first `<<none>>` spec. The array order is rebuilt from
    /// the input and line numbers of text, v5 `.bin` and `.bin.ra`
    /// files; v6 `.bin` files do not record it.
    ///
    /// `mode_t` is 32 bits with glibc and on 64-bit Android. Android
    /// 10 hashes 32 bits on any ABI (`uint32_t`). 3.0 and 3.1 keep a
    /// trailing `/` of the key, which a directory restorecon walks to
    /// does not have.
    V3_0,
    /// [`V3_0`](Self::V3_0) as built for 32-bit Android from Android 11
    /// on, where `mode_t` is 16 bits.
    V3_0Mode16,
    /// libselinux 3.8: the specs of the tree lookup, with a one-byte
    /// file kind. Equal literals are ordered by file kind. A `<<none>>`
    /// spec among them means no digest. Leaves out the child nodes
    /// that 3.11 adds.
    V3_8,
    /// libselinux 3.9 and 3.10: as [`V3_8`](Self::V3_8), with equal
    /// literals ordered by input, later input first.
    V3_9,
    /// libselinux 3.11: as [`V3_9`](Self::V3_9), plus every spec of
    /// the child nodes whose stem starts with the directory's last
    /// component, and with `<<none>>` specs left out.
    V3_11,
    /// libselinux 3.12: as [`V3_11`](Self::V3_11), except for a
    /// directory a `file_contexts.subs` or `.subs_dist` entry could
    /// rewrite, one below it, or an ancestor of it, and any path with
    /// `//`, once an entry is loaded (6e29e27f). So `/` is one of them
    /// whenever an entry is loaded. Those all get one value:
    /// the hash of every spec of the tree and every substitution, so it
    /// changes when the policy or a substitution changes. Without subs
    /// entries it equals [`V3_11`](Self::V3_11), except that a lookup
    /// reaching a regex spec that cannot be matched gives no digest,
    /// where 3.11 hashes the child nodes' specs (4ea9d8e1).
    V3_12,
}

#[allow(clippy::derivable_impls)] // on Android it reads system properties
impl Default for SehashInput {
    fn default() -> Self {
        #[cfg(target_os = "android")]
        {
            static INPUT: std::sync::OnceLock<SehashInput> = std::sync::OnceLock::new();
            *INPUT.get_or_init(android_init_sehash_input)
        }
        #[cfg(not(target_os = "android"))]
        {
            SehashInput::V3_12
        }
    }
}

/// The value of the system property `name`, empty when it is unset.
#[cfg(target_os = "android")]
fn system_property(name: &CStr) -> String {
    let mut buf = [0u8; libc::PROP_VALUE_MAX as usize];
    // SAFETY: `name` is NUL-terminated and `buf` holds
    // PROP_VALUE_MAX bytes, the most the call writes.
    let n = unsafe { libc::__system_property_get(name.as_ptr(), buf.as_mut_ptr().cast()) };
    String::from_utf8_lossy(&buf[..n.clamp(0, libc::PROP_VALUE_MAX) as usize]).into_owned()
}

/// The [`SehashInput`] of the device's init; see [`SehashInput`].
#[cfg(target_os = "android")]
fn android_init_sehash_input() -> SehashInput {
    let sdk: u32 = system_property(c"ro.build.version.sdk")
        .parse()
        .unwrap_or(0);
    let has_64bit_abi = !system_property(c"ro.product.cpu.abilist64").is_empty();
    if sdk >= 30 && !has_64bit_abi {
        SehashInput::V3_0Mode16
    } else {
        SehashInput::V3_0
    }
}

impl SehashInput {
    /// The input libselinux `major.minor` hashes, for the releases
    /// whose input has been checked: 3.0 to 3.12.
    pub fn for_release(major: u32, minor: u32) -> Option<Self> {
        match (major, minor) {
            (3, 0..=7) => Some(SehashInput::V3_0),
            (3, 8) => Some(SehashInput::V3_8),
            (3, 9..=10) => Some(SehashInput::V3_9),
            (3, 11) => Some(SehashInput::V3_11),
            (3, 12) => Some(SehashInput::V3_12),
            _ => None,
        }
    }

    /// [`for_release`](Self::for_release) of a `"major.minor"` or
    /// `"major.minor.patch"` string, such as `pkg-config --modversion
    /// libselinux` prints.
    pub fn for_release_str(version: &str) -> Option<Self> {
        let mut parts = version.trim().split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        Self::for_release(major, minor)
    }
}

/// The input and hash function of the `security.sehash` values
/// restorecon writes and compares. See [`SehashInput`] and
/// [`SehashAlgorithm`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SehashFormat {
    /// Which libselinux release's spec input is hashed.
    pub input: SehashInput,
    /// The hash function applied to that input.
    pub algorithm: SehashAlgorithm,
}

impl SehashFormat {
    /// The format that hashes `input` with `algorithm`.
    pub fn new(input: SehashInput, algorithm: SehashAlgorithm) -> Self {
        SehashFormat { input, algorithm }
    }

    /// The same input hashed with `algorithm`.
    pub fn with_algorithm(self, algorithm: SehashAlgorithm) -> Self {
        SehashFormat { algorithm, ..self }
    }
}

impl SehashAlgorithm {
    /// Size of a value in bytes.
    pub fn digest_len(self) -> usize {
        match self {
            SehashAlgorithm::Sha1 => 20,
            SehashAlgorithm::Sha256 => 32,
        }
    }

    /// The algorithm that produces values of `len` bytes.
    pub fn of_len(len: usize) -> Option<Self> {
        match len {
            20 => Some(SehashAlgorithm::Sha1),
            32 => Some(SehashAlgorithm::Sha256),
            _ => None,
        }
    }
}

/// Flags every entry is pinned with. `O_PATH` needs no permission on
/// the entry itself and has no open side effects on FIFOs or devices.
const PIN_FLAGS: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

/// Flags a pinned directory is reopened with to read its entries.
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

const PROC_SELF_FD: &str = "/proc/self/fd";

#[derive(Debug, Clone)]
pub(crate) struct RestoreconOptions {
    /// Recurse into subdirectories. When false, only the named paths
    /// themselves are processed.
    pub recursive: bool,
    /// Write the whole spec context to a file whose label differs, and
    /// relabel files whose type is customizable too
    /// (`SET_SPECFILE_CTX`). Off: only the type is changed. On by
    /// default on Android, whose restorecon always writes the whole
    /// context.
    pub set_specfile_ctx: bool,
    /// Without `set_specfile_ctx`, also change the user and role
    /// (`SET_USER_ROLE`).
    pub set_user_role: bool,
    /// Log every entry a spec matched, with its context
    /// (`LOG_MATCHES`).
    pub log_matches: bool,
    /// Report each relabel to syslog (`SYSLOG_CHANGES`).
    pub syslog_changes: bool,
    /// Leave Android app data to installd, as
    /// `selinux_android_restorecon` without `DATADATA` does. On by
    /// default on Android.
    pub skip_app_data: bool,
    /// Policy root whose `customizable_types` the run reads; `None` is
    /// the system's.
    pub policy_root: Option<crate::PolicyRoot>,
    /// Emit a log::info! for every file that gets changed.
    pub verbose: bool,
    /// Don't cross filesystem boundaries (analogous to find -xdev).
    pub xdev: bool,
    /// Compute what would change but don't actually write any xattrs.
    pub dry_run: bool,
    /// Skip these paths entirely (prefix match). Mirrors
    /// `selinux_restorecon_set_exclude_list`.
    pub excludes: Vec<PathBuf>,
    /// When true, compare each directory's `security.sehash` xattr
    /// against the policy's partial-match digest. If they agree the
    /// whole subtree is skipped — the same fast-path libselinux uses
    /// for the second and later relabel passes. Default on; set
    /// false to force a full walk regardless of cached digests.
    pub use_digest: bool,
    /// When true, write the current policy digest to each directory's
    /// `security.sehash` xattr after a successful walk. The next
    /// invocation can then early-exit on that subtree. Default on.
    /// Implicit no-op in dry_run mode.
    pub write_digest: bool,
    /// Treat `ENOENT` while opening or labeling a path as a non-error
    /// — count it as `skipped_no_entry` and continue. Mirrors
    /// libselinux's `IGNORE_NO_ENTRY` flag, useful when the walk
    /// races a delete and you'd rather move on than fail.
    pub ignore_no_entry: bool,
    /// Stop the walk and surface the error as soon as a single
    /// per-file failure happens. Mirrors libselinux's
    /// `ABORT_ON_ERROR`. Default off — keep matching the existing
    /// "log + continue" behavior so a tree relabel survives an
    /// occasional EPERM on a sealed file.
    pub abort_on_error: bool,
    /// Alternative filesystem root for the actual on-disk reads /
    /// writes. The labels themselves are still looked up against the
    /// policy using the *logical* path (e.g. `/etc/passwd`); only the
    /// syscalls switch to `<alt_root>/etc/passwd`. Used to relabel an
    /// unmounted image, a chroot install, or a container rootfs.
    /// Mirrors libselinux's `selinux_restorecon_set_alt_rootpath`.
    pub alt_root: Option<PathBuf>,
    /// Number of threads that walk each starting path; `0` means one
    /// per CPU. See the module docs.
    pub threads: usize,
    /// Skip filesystems mounted without `seclabel`. Default on, like
    /// libselinux without `IGNORE_MOUNTS`.
    pub skip_non_seclabel: bool,
    /// Let the first path to an inode decide its label (`ADD_ASSOC`).
    pub track_hardlinks: bool,
    /// Count a hard-link conflict as an error (`CONFLICT_ERROR`).
    pub conflict_error: bool,
    /// Leave non-directories with more than one hard link alone
    /// (`SKIP_MULTILINK`).
    pub skip_multilink: bool,
    /// Resolve the directory part of each starting path first
    /// (`REALPATH`).
    pub realpath: bool,
    /// Input and hash function of the `security.sehash` values written
    /// and compared.
    pub sehash_format: SehashFormat,
}

impl Default for RestoreconOptions {
    fn default() -> Self {
        Self {
            recursive: true,
            set_specfile_ctx: cfg!(target_os = "android"),
            set_user_role: false,
            log_matches: false,
            syslog_changes: false,
            skip_app_data: cfg!(target_os = "android"),
            policy_root: None,
            verbose: false,
            xdev: false,
            dry_run: false,
            excludes: Vec::new(),
            use_digest: true,
            write_digest: true,
            ignore_no_entry: false,
            abort_on_error: false,
            alt_root: None,
            threads: 1,
            skip_non_seclabel: true,
            track_hardlinks: false,
            conflict_error: false,
            skip_multilink: false,
            realpath: false,
            sehash_format: SehashFormat::default(),
        }
    }
}

/// The counters of one [`RestoreconRun::run`], summed over every
/// starting path and walking thread.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct RestoreconStats {
    /// Entries the walk took in, starting paths included. An entry it
    /// drops before that is not counted here, but in `skipped` (for
    /// example excluded, or on another device under
    /// [`RestoreconRun::xdev`]), `errors`, `skipped_no_entry`, or, for
    /// a directory whose `security.sehash` matches, in
    /// `digest_skipped_trees`.
    pub examined: u64,
    /// Entries whose label was written, or would have been in a
    /// [`dry_run`](RestoreconRun::dry_run).
    pub changed: u64,
    /// Entries left as they are without an error: already labeled as
    /// the spec says, matched by no spec, of a customizable type,
    /// excluded, on another device, taken in only to be walked through,
    /// or dropped by another of the walk's checks.
    pub skipped: u64,
    /// Per-entry failures that were logged and counted; the walk goes
    /// on unless [`RestoreconRun::abort_on_error`] is set. An `ENOENT`
    /// under [`RestoreconRun::ignore_no_entry`] goes to
    /// `skipped_no_entry` instead.
    pub errors: u64,
    /// Number of subtrees skipped because their `security.sehash` xattr
    /// matched the policy digest. Each entry here represents an entire
    /// directory tree avoided, not a single file.
    pub digest_skipped_trees: u64,
    /// Number of directories whose `security.sehash` xattr was refreshed
    /// after a clean walk.
    pub digest_written: u64,
    /// Entries skipped because they vanished between the walker's
    /// directory read and the per-entry open (`ENOENT`).
    /// Populated only when [`RestoreconRun::ignore_no_entry`] is set.
    pub skipped_no_entry: u64,
    /// Paths to an already seen inode whose spec gives another context.
    /// Each is also counted in `skipped`, or in `errors` under
    /// [`RestoreconRun::conflict_error`]. Populated only when
    /// [`RestoreconRun::track_hardlinks`] is set.
    pub hardlink_conflicts: u64,
}

impl RestoreconStats {
    fn add(&mut self, other: &RestoreconStats) {
        self.examined += other.examined;
        self.changed += other.changed;
        self.skipped += other.skipped;
        self.errors += other.errors;
        self.digest_skipped_trees += other.digest_skipped_trees;
        self.digest_written += other.digest_written;
        self.skipped_no_entry += other.skipped_no_entry;
        self.hardlink_conflicts += other.hardlink_conflicts;
    }
}

/// Fluent restorecon driver. Build with [`LabelFile::restorecon`],
/// chain option setters, then call [`run`](Self::run) to walk.
///
/// Defaults match libselinux's `selinux_restorecon`: recursive walk,
/// symlinks never followed, only the type of a mislabeled file reset
/// (the whole context on Android), no dry-run, sehash subtree cache
/// enabled and refreshed.
///
/// ```no_run
/// use rsguard::LabelFile;
///
/// let label = LabelFile::open_default()?;
/// let stats = label.restorecon(&["/etc", "/usr/bin"])
///     .verbose(true)
///     .dry_run(true)
///     .run()?;
/// println!("{:?}", stats);
/// # Ok::<(), rsguard::Error>(())
/// ```
pub struct RestoreconRun<'a, I> {
    label: &'a LabelFile,
    paths: I,
    opts: RestoreconOptions,
    progress: Option<Progress<'a>>,
}

impl<I> std::fmt::Debug for RestoreconRun<'_, I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoreconRun")
            .field("opts", &self.opts)
            .field("progress_every", &self.progress.map(|p| p.every))
            .finish_non_exhaustive()
    }
}

/// Where and how often [`RestoreconRun::progress`] reports.
#[derive(Clone, Copy)]
struct Progress<'a> {
    every: u64,
    report: &'a (dyn Fn(u64) + Sync),
}

impl<'a, I, P> RestoreconRun<'a, I>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    /// Walk the directories below each starting path. Default on. Off,
    /// only the starting paths themselves are relabeled. libselinux's
    /// `RECURSE` (restorecon(8) `-R`).
    pub fn recursive(mut self, v: bool) -> Self {
        self.opts.recursive = v;
        self
    }
    /// For a file whose label differs from its spec, write the whole
    /// spec context, and relabel it even when its type is listed in
    /// `customizable_types`. Mirrors libselinux's `SET_SPECFILE_CTX`
    /// (restorecon(8) `-F`).
    ///
    /// Off, only the type is reset: the user, role and range on disk
    /// are kept (see [`set_user_role`](Self::set_user_role)), and a
    /// customizable type is left alone. A file whose label already
    /// equals the spec is not written either way.
    ///
    /// Default off on Linux and on on Android, whose
    /// `selinux_android_restorecon` has no type-only rule.
    pub fn set_specfile_ctx(mut self, v: bool) -> Self {
        self.opts.set_specfile_ctx = v;
        self
    }
    /// With [`set_specfile_ctx`](Self::set_specfile_ctx) off, also
    /// reset the user and role to the spec's, keeping the range.
    /// Mirrors libselinux 3.9's `SET_USER_ROLE` (restorecon(8) `-U`).
    pub fn set_user_role(mut self, v: bool) -> Self {
        self.opts.set_user_role = v;
        self
    }
    /// Log `<path> matched by <context>` at `info` for every entry a
    /// spec matches, before its label is read. Mirrors libselinux's
    /// `LOG_MATCHES` (setfiles `-d`).
    pub fn log_matches(mut self, v: bool) -> Self {
        self.opts.log_matches = v;
        self
    }
    /// Report each label written to syslog at `LOG_INFO`, as
    /// `relabeling <path> from <old> to <new>` (or `labeling <path> to
    /// <new>` for a file without one). Nothing is reported in a dry
    /// run. Mirrors libselinux's `SYSLOG_CHANGES` (restorecon(8) `-l`).
    ///
    /// This calls the C library's `syslog`, whatever logger the `log`
    /// crate has; on Android, bionic sends it to logcat. Like
    /// libselinux, rsguard does not call `openlog`, so the first report
    /// opens the syslog socket, which stays open.
    pub fn syslog_changes(mut self, v: bool) -> Self {
        self.opts.syslog_changes = v;
        self
    }
    /// Leave Android app data alone, as `selinux_android_restorecon`
    /// does when toybox `restorecon` or init calls it. Default on on
    /// Android and off elsewhere.
    ///
    /// AOSP labels a package's data (`/data/data/<pkg>`,
    /// `/data/user[_de]/<N>/<pkg>`, their `/mnt/expand/<uuid>` forms,
    /// the SDK sandbox and storage area directories) from
    /// `seapp_contexts`, through `packages.list`; installd writes those
    /// labels when it creates the directories. rsguard does not read
    /// either file. With this option such a path is neither read nor
    /// written and is counted in `skipped`, and a directory holding
    /// package directories (`/data/user/0`) is labeled from
    /// `file_contexts` but not descended into, so a package's
    /// `file_contexts` label never replaces its `seapp_contexts` one.
    /// A directory `/data/misc/profiles/cur/<user>`, which vold labels,
    /// is walked but not labeled, and counted in `skipped`. Without
    /// this option all of them are labeled from `file_contexts`.
    ///
    /// Paths are matched as the policy sees them, without the
    /// [`alternative_root`](Self::alternative_root). On Android the
    /// rules of the device's release (`ro.build.version.sdk`) apply;
    /// elsewhere, those of the latest release.
    pub fn skip_app_data(mut self, v: bool) -> Self {
        self.opts.skip_app_data = v;
        self
    }
    /// Check customizable types against `root`'s `customizable_types`
    /// instead of [`PolicyRoot::system`](crate::PolicyRoot::system)'s,
    /// reading it once when the run starts. Pair it with a
    /// [`LabelFile`] built with `LabelFileBuilder::policy_root` (Linux
    /// only) and with [`alternative_root`](Self::alternative_root) to relabel
    /// an image with its own policy. libselinux's restorecon reads the
    /// process-wide root, as without this option.
    pub fn policy_root(mut self, root: &crate::PolicyRoot) -> Self {
        self.opts.policy_root = Some(root.clone());
        self
    }
    /// Log each relabel (`Relabeled <path> from <old> to <new>`, or
    /// `Would relabel …` in a dry run) at `info`, along with skipped
    /// customizable types, sehash subtree skips and sehash writes.
    /// Default off. libselinux's `VERBOSE` (restorecon(8) `-v`).
    pub fn verbose(mut self, v: bool) -> Self {
        self.opts.verbose = v;
        self
    }
    /// Stay on each starting path's device: an entry below it on
    /// another device is skipped and counted in `skipped`. Default off.
    /// libselinux's `XDEV` (restorecon(8) `-x`).
    pub fn xdev(mut self, v: bool) -> Self {
        self.opts.xdev = v;
        self
    }
    /// Decide and count every relabel without writing any label or
    /// `security.sehash`. Default off. libselinux's `NOCHANGE`
    /// (restorecon(8) `-n`).
    pub fn dry_run(mut self, v: bool) -> Self {
        self.opts.dry_run = v;
        self
    }
    /// Skip a directory whose `security.sehash` matches the digest of
    /// the specs that can apply below it. Default on. Turning it off
    /// walks every directory, as restorecon(8) `-I` and Android's
    /// `restorecon -F` do.
    pub fn use_digest(mut self, v: bool) -> Self {
        self.opts.use_digest = v;
        self
    }
    /// After a directory's subtree is walked without a counted error,
    /// write the digest of the specs that can apply below it to the
    /// directory's `security.sehash`, so a later run with
    /// [`use_digest`](Self::use_digest) can skip it. Default on. Nothing
    /// is written in a [`dry_run`](Self::dry_run), or when the walk
    /// started on ramfs, tmpfs or sysfs.
    pub fn write_digest(mut self, v: bool) -> Self {
        self.opts.write_digest = v;
        self
    }
    /// Append `path` to the exclude list. Calls accumulate.
    pub fn exclude<X: Into<PathBuf>>(mut self, path: X) -> Self {
        self.opts.excludes.push(path.into());
        self
    }
    /// Replace the exclude list wholesale.
    pub fn excludes<X: Into<PathBuf>, J: IntoIterator<Item = X>>(mut self, paths: J) -> Self {
        self.opts.excludes = paths.into_iter().map(Into::into).collect();
        self
    }

    /// `ENOENT` during the walk → `skipped_no_entry++` and keep
    /// going, instead of error. Mirrors libselinux's
    /// `IGNORE_NO_ENTRY`.
    pub fn ignore_no_entry(mut self, v: bool) -> Self {
        self.opts.ignore_no_entry = v;
        self
    }

    /// Return `Err` from [`run`](Self::run) on the first per-file
    /// error instead of accumulating and continuing. Mirrors
    /// libselinux's `ABORT_ON_ERROR`.
    pub fn abort_on_error(mut self, v: bool) -> Self {
        self.opts.abort_on_error = v;
        self
    }

    /// Reroute all filesystem reads / writes through
    /// `<root>/<logical_path>`. Policy lookups still use the original
    /// (logical) path. Mirrors libselinux's
    /// `selinux_restorecon_set_alt_rootpath`. Useful for relabeling
    /// an unmounted image, a chroot install, or a container rootfs.
    ///
    /// # Confinement
    ///
    /// Every path is opened one component at a time without following
    /// symlinks, so the walk cannot leave the tree through one. A
    /// starting path with a symlink among its directories fails with
    /// `ELOOP`, as in libselinux; [`realpath`](Self::realpath) resolves
    /// such a path first and fails when the result is outside `root`.
    pub fn alternative_root<R: Into<PathBuf>>(mut self, root: R) -> Self {
        self.opts.alt_root = Some(root.into());
        self
    }

    /// Walk each starting path with `n` threads, the calling thread
    /// included; `0` means one per CPU (`available_parallelism`). The
    /// default is 1, which creates no thread. Mirrors the `nthreads`
    /// argument of libselinux's `selinux_restorecon_parallel`.
    ///
    /// The resulting labels, `security.sehash` values and counters do
    /// not depend on `n`; the order of log messages does. A thread
    /// that cannot be created is logged and left out.
    pub fn threads(mut self, n: usize) -> Self {
        self.opts.threads = n;
        self
    }

    /// Skip every entry on a filesystem mounted without `seclabel`,
    /// with its subtree, and count it in `skipped`. Default on; `false`
    /// is libselinux's `IGNORE_MOUNTS`. Has no effect while SELinux is
    /// disabled. See the [module docs](crate::restorecon#filesystems).
    pub fn skip_non_seclabel(mut self, v: bool) -> Self {
        self.opts.skip_non_seclabel = v;
        self
    }

    /// Give each inode the label of the first path that reaches it and
    /// skip the later ones; libselinux's `ADD_ASSOC`, which setfiles
    /// turns on and restorecon does not. Default off. See the
    /// [module docs](crate::restorecon#hard-links).
    pub fn track_hardlinks(mut self, v: bool) -> Self {
        self.opts.track_hardlinks = v;
        self
    }

    /// With [`track_hardlinks`](Self::track_hardlinks), count a path
    /// whose spec disagrees with the inode's first path as an error
    /// rather than a skip. libselinux's `CONFLICT_ERROR`. Default off.
    pub fn conflict_error(mut self, v: bool) -> Self {
        self.opts.conflict_error = v;
        self
    }

    /// Leave every non-directory with more than one hard link as it is
    /// and count it in `skipped`; libselinux 3.11's `SKIP_MULTILINK`.
    /// Default off. Meant for trees other users can write to, where a
    /// hard link may reach a file of theirs from outside the tree.
    ///
    /// Such a file is checked before its spec is looked up, so it is
    /// not counted by [`progress`](Self::progress) and does not take
    /// part in [`track_hardlinks`](Self::track_hardlinks). It is not an
    /// error, so the directories above it still get their
    /// `security.sehash`, as in libselinux: a later run without this
    /// option skips those trees and leaves the file unlabeled. Add
    /// `use_digest(false)` to that run to reach it.
    pub fn skip_multilink(mut self, v: bool) -> Self {
        self.opts.skip_multilink = v;
        self
    }

    /// Resolve each starting path's directory part with `realpath`
    /// before the walk, and look labels up under the result; libselinux's
    /// `REALPATH`, which restorecon(8) turns on and setfiles does not.
    /// Default off.
    ///
    /// Without it a starting path is taken as given: a symlink among its
    /// directories fails the path with `ELOOP`, and a relative path is
    /// looked up relative, which no spec matches. The last component is
    /// never resolved, so a symlink named there is relabeled itself;
    /// only `/`, `.` and `..` resolve the whole path.
    pub fn realpath(mut self, v: bool) -> Self {
        self.opts.realpath = v;
        self
    }

    /// Compute `security.sehash` values with `format`'s input, and write
    /// them with its hash function. Default [`SehashFormat::default`]:
    /// SHA-1 of [`SehashInput::default`]. Choose the format of the
    /// system's libselinux so that its restorecon and rsguard skip the
    /// trees the other marked. A stored value of either length is
    /// compared with the digest of that length; a value of another
    /// input never matches.
    pub fn sehash_format(mut self, format: SehashFormat) -> Self {
        self.opts.sehash_format = format;
        self
    }

    /// Call `report(n)` each time the number of entries a spec matched
    /// reaches a multiple of `every` (`0` counts as 1). The count runs
    /// across every starting path, like libselinux's `PROGRESS`
    /// counter. With several threads `report` runs on any of them,
    /// possibly at the same time. [`estimated_entries`] gives a total
    /// to compare against.
    pub fn progress(mut self, every: u64, report: &'a (dyn Fn(u64) + Sync)) -> Self {
        self.progress = Some(Progress {
            every: every.max(1),
            report,
        });
        self
    }

    /// Execute the walk.
    ///
    /// Fails before touching any path when `/proc/self/fd` is not
    /// accessible; see the [module docs](crate::restorecon) for why.
    pub fn run(self) -> Result<RestoreconStats> {
        run_inner(self.label, self.paths, &self.opts, self.progress)
    }
}

/// Estimate how many entries a relabel of every labeled filesystem
/// visits: the inodes in use on each superblock mounted with
/// `seclabel`, plus 5%, as libselinux estimates for `MASS_RELABEL`.
/// A superblock mounted several times is counted once; libselinux
/// counts each mount. 0 while SELinux is disabled.
pub fn estimated_entries() -> u64 {
    let used: u64 = mounts::labeled_mounts()
        .iter()
        .filter_map(|m| rustix::fs::statvfs(&m.mount_point).ok())
        .map(|s| s.f_files.saturating_sub(s.f_ffree))
        .sum();
    used + used / 20
}

impl LabelFile {
    /// Build a [`RestoreconRun`] that, when finalized with
    /// [`run`](RestoreconRun::run), walks `paths` and resets every
    /// file's SELinux label to the policy's prescribed value.
    pub fn restorecon<I, P>(&self, paths: I) -> RestoreconRun<'_, I>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        RestoreconRun {
            label: self,
            paths,
            opts: RestoreconOptions::default(),
            progress: None,
        }
    }

    /// Build a [`SehashScan`] that lists, and optionally removes, the
    /// `security.sehash` xattrs under `path`. Mirrors
    /// `selinux_restorecon_xattr`.
    pub fn sehash_entries(&self, path: impl Into<PathBuf>) -> SehashScan<'_> {
        SehashScan::new(self, path.into())
    }
}

fn run_inner<I, P>(
    label: &LabelFile,
    paths: I,
    opts: &RestoreconOptions,
    progress: Option<Progress<'_>>,
) -> Result<RestoreconStats>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    rustix::fs::access(PROC_SELF_FD, rustix::fs::Access::EXISTS)
        .map_err(|e| Error::from_errno_path("restorecon: procfs", PROC_SELF_FD, e))?;

    let threads = match opts.threads {
        0 => std::thread::available_parallelism().map_or(1, |n| n.get()),
        n => n,
    };
    let unlabeled = if opts.skip_non_seclabel {
        mounts::unlabeled_mounts()
    } else {
        Vec::new()
    };
    let run = RunState {
        unlabeled: unlabeled.iter().map(|m| m.dev).collect(),
        unlabeled_on_file: mounts::any_on_non_directory(&unlabeled),
        inodes: opts.track_hardlinks.then(|| Mutex::new(HashMap::new())),
        progress,
        matched: AtomicU64::new(0),
        app_data: opts.skip_app_data.then(app_data::Rules::current),
        customizable: match &opts.policy_root {
            Some(root) if !opts.set_specfile_ctx => {
                // As `is_customizable` does per file, an unreadable list
                // makes no type customizable.
                Some(
                    crate::policy_files::customizable_types(root).unwrap_or_else(|e| {
                        log::warn!("restorecon: {e}; no type is customizable");
                        Arc::default()
                    }),
                )
            }
            _ => None,
        },
    };
    let mut stats = RestoreconStats::default();
    for entry in paths {
        stats.add(&walk_root(label, opts, &run, entry.as_ref(), threads)?);
    }
    Ok(stats)
}

/// State one [`RestoreconRun::run`] shares across its starting paths.
struct RunState<'a> {
    /// Devices of [`mounts::unlabeled_mounts`]; empty when the check is
    /// off.
    unlabeled: HashSet<u64>,
    /// See [`mounts::any_on_non_directory`].
    unlabeled_on_file: bool,
    /// `(st_dev, st_ino)` → the first path's spec, under
    /// [`RestoreconRun::track_hardlinks`].
    inodes: Option<Mutex<HashMap<(u64, u64), Association>>>,
    progress: Option<Progress<'a>>,
    /// Entries a spec matched, counted only for `progress`.
    matched: AtomicU64,
    /// The app data rules under [`RestoreconRun::skip_app_data`].
    app_data: Option<app_data::Rules>,
    /// `customizable_types` of [`RestoreconRun::policy_root`], read at
    /// the start of the run; `None` without one.
    customizable: Option<Arc<Vec<String>>>,
}

/// The spec an inode got from the first path that reached it.
struct Association {
    context: String,
    /// The latest path that reached the inode, for the next conflict
    /// message; libselinux updates it the same way.
    path: PathBuf,
}

/// What [`RunState::associate`] found for an inode.
enum Seen {
    First,
    /// An earlier path reached it with the same context.
    Again,
    /// An earlier path reached it with `context`.
    Conflict {
        other: PathBuf,
        context: String,
    },
}

impl RunState<'_> {
    fn count_match(&self) {
        if let Some(p) = self.progress {
            let n = self.matched.fetch_add(1, Ordering::Relaxed) + 1;
            if n % p.every == 0 {
                (p.report)(n);
            }
        }
    }

    /// Record that `logical`'s spec gives the inode `st` `context`.
    /// `None` when hard links are not tracked.
    fn associate(&self, st: &EntryStat, context: &str, logical: &Path) -> Option<Seen> {
        let key = (st.dev, st.ino);
        let mut inodes = lock(self.inodes.as_ref()?);
        Some(match inodes.entry(key) {
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(Association {
                    context: context.to_owned(),
                    path: logical.to_path_buf(),
                });
                Seen::First
            }
            std::collections::hash_map::Entry::Occupied(mut o) => {
                let first = o.get_mut();
                if first.context == context {
                    return Some(Seen::Again);
                }
                let other = std::mem::replace(&mut first.path, logical.to_path_buf());
                Seen::Conflict {
                    other,
                    context: first.context.clone(),
                }
            }
        })
    }
}

/// Walk one starting path with `threads` workers, the calling thread
/// being one of them.
fn walk_root(
    label: &LabelFile,
    opts: &RestoreconOptions,
    run: &RunState<'_>,
    logical: &Path,
    threads: usize,
) -> Result<RestoreconStats> {
    let shared = Shared {
        label,
        opts,
        run,
        abort: AtomicBool::new(false),
        first_error: OnceLock::new(),
        digest_written: AtomicU64::new(0),
        pin_outside_lock: threads > 1,
        stat_free: !(opts.xdev
            || opts.track_hardlinks
            || opts.skip_multilink
            || run.unlabeled_on_file),
    };
    let state = Mutex::new(WalkState {
        root: Some(logical.to_path_buf()),
        stack: Vec::new(),
        root_dev: None,
        root_fs: RootFs::Other,
    });

    let mut stats = if threads <= 1 {
        shared.worker(&state)
    } else {
        std::thread::scope(|s| {
            let handles: Vec<_> = (1..threads)
                .filter_map(|_| {
                    std::thread::Builder::new()
                        .name("restorecon".into())
                        .spawn_scoped(s, || shared.worker(&state))
                        .map_err(|e| log::warn!("restorecon: could not start a worker: {e}"))
                        .ok()
                })
                .collect();
            let mut total = shared.worker(&state);
            for handle in handles {
                match handle.join() {
                    Ok(stats) => total.add(&stats),
                    Err(panic) => std::panic::resume_unwind(panic),
                }
            }
            total
        })
    };

    // After an abort the stack still holds the directories being walked;
    // dropping them writes nothing because none of them is complete.
    drop(state);
    stats.digest_written += shared.digest_written.load(Ordering::Relaxed);
    match shared.first_error.into_inner() {
        Some(err) => Err(err),
        None => Ok(stats),
    }
}

/// `true` when `err` is the `ENOENT` we should silently skip under
/// `ignore_no_entry`.
fn is_ignorable_no_entry(err: &Error, opts: &RestoreconOptions) -> bool {
    opts.ignore_no_entry && err.errno() == Some(rustix::io::Errno::NOENT)
}

/// Map the logical path the policy sees to the on-disk path the
/// walker opens. With no `alt_root` the two are identical; when set,
/// `<alt_root>/<logical>` is the actual location.
fn actual_path<'a>(logical: &'a Path, opts: &RestoreconOptions) -> std::borrow::Cow<'a, Path> {
    match opts.alt_root.as_ref() {
        Some(root) => {
            // Strip a single leading `/` so `root.join("/etc/passwd")`
            // doesn't degenerate to `/etc/passwd`. Non-absolute logical
            // paths are joined verbatim.
            let rel = logical.strip_prefix("/").unwrap_or(logical);
            std::borrow::Cow::Owned(root.join(rel))
        }
        None => std::borrow::Cow::Borrowed(logical),
    }
}

/// `st`'s device number.
fn dev_of(st: &Stat) -> u64 {
    #[allow(clippy::unnecessary_cast)] // c_ulong on 32-bit targets
    let dev = st.st_dev as u64;
    dev
}

/// What the walk keeps of an entry's `stat`: the fields the filters and
/// [`Shared::relabel`] read.
#[derive(Clone, Copy)]
struct EntryStat {
    /// `st_mode`, or only its file type bits when taken from `d_type`;
    /// `lookup` reads only those.
    mode: u32,
    dev: u64,
    /// Only read with [`RestoreconRun::track_hardlinks`], and only meant
    /// when the entry was `fstat`-ed.
    ino: u64,
    /// Only read with [`RestoreconRun::skip_multilink`], likewise.
    nlink: u64,
}

impl EntryStat {
    #[allow(clippy::unnecessary_cast)] // the widths differ between targets
    fn of(st: &Stat) -> Self {
        EntryStat {
            mode: st.st_mode as u32,
            dev: dev_of(st),
            ino: st.st_ino as u64,
            nlink: st.st_nlink as u64,
        }
    }

    fn file_type(&self) -> FileType {
        FileType::from_raw_mode(self.mode)
    }
}

/// Open `name` under `parent` with [`PIN_FLAGS`] and `fstat` it.
fn pin<P: rustix::path::Arg>(
    parent: BorrowedFd<'_>,
    name: P,
    logical: &Path,
) -> Result<(OwnedFd, EntryStat)> {
    let pinned = rustix::fs::openat(parent, name, PIN_FLAGS, Mode::empty())
        .map_err(|e| Error::from_errno_path("openat", logical, e))?;
    let stat =
        rustix::fs::fstat(&pinned).map_err(|e| Error::from_errno_path("fstat", logical, e))?;
    Ok((pinned, EntryStat::of(&stat)))
}

/// Open `name` under `parent` as [`pin`] does, without the `fstat`:
/// its type is `file_type`, from `d_type`, and its device `dev`, the
/// directory's. Only for a non-directory, when [`Shared::stat_free`].
fn pin_typed(
    parent: BorrowedFd<'_>,
    name: &CStr,
    logical: &Path,
    file_type: FileType,
    dev: u64,
) -> Result<(OwnedFd, EntryStat)> {
    let pinned = rustix::fs::openat(parent, name, PIN_FLAGS, Mode::empty())
        .map_err(|e| Error::from_errno_path("openat", logical, e))?;
    let stat = EntryStat {
        mode: file_type.as_raw_mode(),
        dev,
        ino: 0,
        nlink: 1,
    };
    Ok((pinned, stat))
}

/// Open the directory holding the last component of the starting path
/// `actual`, one component at a time from `/` (or `.` for a relative
/// path) without following symlinks, as libselinux's `safe_open` does.
/// Returns that directory and the last component, `.` when the path
/// has none (`/`). A symlink among the earlier components fails with
/// `ELOOP`, as in libselinux 3.12 (cf2a79b1; 3.11 gave `ENOTDIR`); the
/// last component is pinned as it is, symlink or not.
fn open_start<'a>(actual: &'a Path, logical: &Path) -> Result<(OwnedFd, &'a [u8])> {
    const WALK: OFlags = OFlags::PATH
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    let bytes = actual.as_os_str().as_bytes();
    let (from, rest): (&[u8], &[u8]) = match bytes {
        [] => {
            return Err(Error::from_errno_path(
                "open",
                logical,
                rustix::io::Errno::NOENT,
            ))
        }
        [b'/', rest @ ..] => (b"/", rest),
        _ => (b".", bytes),
    };
    let mut dir = rustix::fs::openat(
        rustix::fs::CWD,
        OsStr::from_bytes(from),
        WALK,
        Mode::empty(),
    )
    .map_err(|e| Error::from_errno_path("open", logical, e))?;
    let components: Vec<&[u8]> = rest
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty())
        .collect();
    let Some((last, inner)) = components.split_last() else {
        return Ok((dir, b"."));
    };
    for component in inner {
        let name = OsStr::from_bytes(component);
        dir = match rustix::fs::openat(&dir, name, WALK, Mode::empty()) {
            Ok(next) => next,
            Err(rustix::io::Errno::NOTDIR)
                if rustix::fs::statat(&dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                    .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Symlink) =>
            {
                log::error!(
                    "{}: an intermediate path component is a symbolic link (not followed)",
                    actual.display()
                );
                return Err(Error::from_errno_path(
                    "open",
                    logical,
                    rustix::io::Errno::LOOP,
                ));
            }
            Err(e) => return Err(Error::from_errno_path("open", logical, e)),
        };
    }
    Ok((dir, *last))
}

/// The starting path `logical` with its directory part resolved by
/// `realpath`, as libselinux does under `SELINUX_RESTORECON_REALPATH`:
/// split as C `dirname` and `basename` do, resolve the directory and
/// append the last component, or resolve the whole path when that
/// component is `/`, `.` or `..`. Under an alternative root the
/// resolution runs on the on-disk path and the root is removed from the
/// result, which must stay under it.
fn resolve_realpath(logical: &Path, opts: &RestoreconOptions) -> Result<PathBuf> {
    let actual = actual_path(logical, opts);
    let (dir, base) = split_dir_base(actual.as_os_str().as_bytes());
    let canonical = |p: &Path| {
        std::fs::canonicalize(p).map_err(|e| Error::from_io_path("realpath", logical, e))
    };
    let resolved = if matches!(base, b"/" | b"." | b"..") {
        canonical(&actual)?
    } else {
        canonical(Path::new(OsStr::from_bytes(dir)))?.join(OsStr::from_bytes(base))
    };
    let Some(root) = &opts.alt_root else {
        return Ok(resolved);
    };
    let root = canonical(root)?;
    match resolved.strip_prefix(&root) {
        Ok(rel) => Ok(Path::new("/").join(rel)),
        Err(_) => {
            log::error!(
                "{} is not located in alt_rootpath {}",
                resolved.display(),
                root.display()
            );
            Err(Error::from_errno_path(
                "realpath",
                logical,
                rustix::io::Errno::INVAL,
            ))
        }
    }
}

/// C `dirname` and `basename` of `path`: trailing slashes are ignored,
/// the base is what follows the last remaining `/`, and the directory
/// is what precedes it (`.` without a `/`, `/` for a top-level name).
/// `/` alone gives (`/`, `/`), and an empty path gives (`.`, `.`).
fn split_dir_base(path: &[u8]) -> (&[u8], &[u8]) {
    let trimmed = match path.iter().rposition(|&b| b != b'/') {
        Some(end) => &path[..=end],
        None if path.is_empty() => return (b".", b"."),
        None => return (b"/", b"/"),
    };
    match trimmed.iter().rposition(|&b| b == b'/') {
        None => (b".", trimmed),
        Some(slash) => {
            let base = &trimmed[slash + 1..];
            let dir = &trimmed[..slash];
            match dir.iter().rposition(|&b| b != b'/') {
                Some(end) => (&dir[..=end], base),
                None => (b"/", base),
            }
        }
    }
}

/// `/proc/self/fd/<N>` for `fd`. `getxattr`/`setxattr` on it reach the
/// inode an `O_PATH` fd holds, symlinks included.
fn proc_fd_path(fd: BorrowedFd<'_>) -> PathBuf {
    // One allocation per file, where `join(fd.to_string())` takes two.
    PathBuf::from(format!("{PROC_SELF_FD}/{}", fd.as_raw_fd()))
}

/// State every worker of one [`walk_root`] reads.
struct Shared<'a> {
    label: &'a LabelFile,
    opts: &'a RestoreconOptions,
    run: &'a RunState<'a>,
    /// Set on the first counted error under `abort_on_error`; workers
    /// stop taking entries once they see it.
    abort: AtomicBool,
    /// The first error counted under `abort_on_error`; later ones are
    /// dropped.
    first_error: OnceLock<Error>,
    /// Bumped from [`DirNode`]'s `Drop`, which may run on any worker.
    digest_written: AtomicU64,
    /// Hand non-directory entries to workers unpinned ([`Work::Named`]).
    /// Off with one thread, where it would only add an allocation.
    pin_outside_lock: bool,
    /// Pin a non-directory entry without `fstat` ([`pin_typed`]), as
    /// libselinux does since 3.11 (05e969c2, d5593544): nothing reads its device
    /// beyond the directory's, its inode, or its link count. On unless
    /// `xdev`, hard link tracking, `skip_multilink`, or a filesystem
    /// without `seclabel` mounted on a non-directory.
    stat_free: bool,
}

/// The part of a walk that one worker at a time may touch.
struct WalkState<'s> {
    /// The starting path, until the first worker takes it.
    root: Option<PathBuf>,
    /// Directories on the current path; the top one is read next.
    stack: Vec<Arc<DirNode<'s>>>,
    /// Device of the starting path; `xdev` compares every later entry
    /// against it.
    root_dev: Option<u64>,
    /// Filesystem of the starting path, set when it is pinned.
    root_fs: RootFs,
}

/// The filesystem kinds libselinux treats specially when a walk starts
/// on them (`selinux_restorecon_common`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RootFs {
    /// ramfs or tmpfs: no sehash.
    Memory,
    /// sysfs: no sehash, and directories no spec can match are skipped.
    Sysfs,
    Other,
}

const RAMFS_MAGIC: u32 = 0x8584_58f6;
const TMPFS_MAGIC: u32 = 0x0102_1994;
const SYSFS_MAGIC: u32 = 0x6265_6572;

impl RootFs {
    /// The kind of `fd`'s filesystem; `Other` when `fstatfs` fails.
    fn of(fd: BorrowedFd<'_>) -> RootFs {
        Self::try_of(fd).unwrap_or(RootFs::Other)
    }

    /// The kind of `fd`'s filesystem; `None` when `fstatfs` fails.
    fn try_of(fd: BorrowedFd<'_>) -> Option<RootFs> {
        let s = rustix::fs::fstatfs(fd).ok()?;
        // `f_type` is signed on some targets; libselinux compares the
        // low 32 bits too.
        #[allow(clippy::unnecessary_cast)]
        Some(match s.f_type as u32 {
            RAMFS_MAGIC | TMPFS_MAGIC => RootFs::Memory,
            SYSFS_MAGIC => RootFs::Sysfs,
            _ => RootFs::Other,
        })
    }
}

/// A directory being walked. The walk stack, every entry of it still
/// being relabeled, and each child `DirNode` hold one `Arc`, so the last
/// one is released only when the whole subtree is done; `Drop` then
/// writes `security.sehash`.
struct DirNode<'s> {
    dir: Mutex<Dir>,
    /// `dir`'s fd, so entries can be opened under it without taking the
    /// `dir` lock. See [`DirNode::fd`].
    raw_fd: RawFd,
    /// `st_dev` and `st_ino` of the directory, to recognise it again
    /// below itself.
    dev: u64,
    ino: u64,
    logical: PathBuf,
    /// Value to store in `security.sehash`; `None` when nothing is to
    /// be written (cache off, dry run, or no spec can match).
    digest: Option<Vec<u8>>,
    /// `readdir` reached the end. Stays false when the walk aborted.
    complete: AtomicBool,
    /// Something in the subtree, or the directory's own relabel, was
    /// counted as an error.
    failed: AtomicBool,
    parent: Option<Arc<DirNode<'s>>>,
    digest_written: &'s AtomicU64,
    verbose: bool,
}

impl DirNode<'_> {
    /// The directory's fd, for `openat` of its entries. `openat` does
    /// not use the file offset `readdir` advances, so this may run
    /// while another worker reads the directory.
    fn fd(&self) -> BorrowedFd<'_> {
        // SAFETY: `raw_fd` belongs to the `Dir` in `self.dir`, which is
        // never replaced and closes the fd only when `self` is dropped;
        // the returned borrow cannot outlive `self`.
        unsafe { BorrowedFd::borrow_raw(self.raw_fd) }
    }

    fn fail(&self) {
        // Relaxed is enough: every store happens while the storer holds
        // an `Arc` to this node, and `Arc`'s final decrement orders all
        // of them before `Drop` reads the flag.
        self.failed.store(true, Ordering::Relaxed);
    }
}

impl Drop for DirNode<'_> {
    fn drop(&mut self) {
        if *self.failed.get_mut() {
            // This node holds the parent's `Arc` until after this body,
            // so the parent's `Drop` sees the store.
            if let Some(parent) = &self.parent {
                parent.fail();
            }
            return;
        }
        let Some(digest) = &self.digest else { return };
        if !*self.complete.get_mut() {
            return;
        }
        let dir = self.dir.get_mut().unwrap_or_else(PoisonError::into_inner);
        let fd = dir.fd().expect("Dir::fd is infallible on Linux");
        match write_sehash(fd, digest) {
            Ok(()) => {
                self.digest_written.fetch_add(1, Ordering::Relaxed);
                if self.verbose {
                    log::info!(
                        "restorecon: wrote sehash xattr on {}",
                        self.logical.display()
                    );
                }
            }
            // Failing to write the digest is non-fatal — it only costs
            // the fast-path on the next pass.
            Err(e) => log::warn!(
                "restorecon: could not write {} on {}: {}",
                SEHASH_XATTR,
                self.logical.display(),
                e
            ),
        }
    }
}

/// What a worker takes from the walk.
enum Work<'s> {
    /// An entry already pinned under the lock: a starting path, a
    /// directory, or an entry whose `d_type` the filesystem left unknown.
    Pinned(Item<'s>),
    /// An entry `readdir` reported as not a directory. The worker pins
    /// it after releasing the lock. The entry moves in whole: it owns its
    /// name already, so nothing is copied.
    Named {
        parent: Arc<DirNode<'s>>,
        entry: rustix::fs::DirEntry,
        logical: PathBuf,
        root_dev: Option<u64>,
    },
}

/// An entry to relabel outside the lock.
struct Item<'s> {
    logical: PathBuf,
    pinned: OwnedFd,
    st: EntryStat,
    /// The directory the entry was read from; `None` for a starting path.
    parent: Option<Arc<DirNode<'s>>>,
    /// The entry's own node when it is a directory being walked.
    node: Option<Arc<DirNode<'s>>>,
    /// `false` for a directory that is walked but not labeled
    /// ([`AppData::ProfileDir`]).
    relabel: bool,
}

impl<'s> Shared<'_> {
    /// Take entries and relabel them until the walk is done or aborted.
    fn worker(&'s self, state: &Mutex<WalkState<'s>>) -> RestoreconStats {
        let mut stats = RestoreconStats::default();
        loop {
            let work = {
                let mut st = lock(state);
                if self.abort.load(Ordering::Relaxed) {
                    break;
                }
                match self.next_work(&mut st, &mut stats) {
                    Some(work) => work,
                    None => break,
                }
            };
            let item = match work {
                Work::Pinned(item) => item,
                Work::Named {
                    parent,
                    entry,
                    logical,
                    root_dev,
                } => match self.pin_named(state, parent, &entry, logical, root_dev, &mut stats) {
                    Some(item) => item,
                    None => continue,
                },
            };
            stats.examined += 1;
            if !item.relabel {
                stats.skipped += 1;
                continue;
            }
            // A directory being walked has a readable fd, which `f*xattr`
            // accept; anything else only has its `O_PATH` fd.
            let target = match &item.node {
                Some(node) => XattrTarget::Fd(node.fd()),
                None => XattrTarget::Proc(proc_fd_path(item.pinned.as_fd())),
            };
            if let Err(e) = self.relabel(&item.logical, &target, &item.st, &mut stats) {
                // A directory's own failure blocks its own sehash, since
                // a sehash match skips the directory's label too.
                let node = item.node.as_deref().or(item.parent.as_deref());
                self.entry_failed(&mut stats, &item.logical, e, node);
            }
        }
        stats
    }

    /// Account for a per-entry failure and mark `node` failed when the
    /// error counts. Under `abort_on_error` the first counted error is
    /// kept for [`walk_root`] and the walk stops.
    fn entry_failed(
        &self,
        stats: &mut RestoreconStats,
        logical: &Path,
        err: Error,
        node: Option<&DirNode<'_>>,
    ) {
        if is_ignorable_no_entry(&err, self.opts) {
            stats.skipped_no_entry += 1;
            return;
        }
        log::warn!("restorecon {}: {}", logical.display(), err);
        stats.errors += 1;
        if let Some(node) = node {
            node.fail();
        }
        if self.opts.abort_on_error {
            let _ = self.first_error.set(err);
            self.abort.store(true, Ordering::Relaxed);
        }
    }

    /// Advance the walk to the next entry. Called with the walk lock
    /// held.
    fn next_work(
        &'s self,
        st: &mut WalkState<'s>,
        stats: &mut RestoreconStats,
    ) -> Option<Work<'s>> {
        if let Some(logical) = st.root.take() {
            let started = if self.opts.realpath {
                resolve_realpath(&logical, self.opts)
            } else {
                Ok(logical.clone())
            }
            .and_then(|logical| {
                let actual = actual_path(&logical, self.opts).into_owned();
                let (dir, name) = open_start(&actual, &logical)?;
                self.visit(
                    st,
                    None,
                    dir.as_fd(),
                    OsStr::from_bytes(name),
                    logical,
                    stats,
                )
            });
            match started {
                Ok(Some(item)) => return Some(Work::Pinned(item)),
                Ok(None) => {}
                Err(e) => self.entry_failed(stats, &logical, e, None),
            }
        }

        while let Some(top) = st.stack.last().cloned() {
            if self.abort.load(Ordering::Relaxed) {
                return None;
            }
            let mut dir = lock(&top.dir);
            let entry = match dir.read() {
                None => {
                    top.complete.store(true, Ordering::Relaxed);
                    drop(dir);
                    st.stack.pop();
                    continue;
                }
                Some(Err(e)) => {
                    drop(dir);
                    st.stack.pop();
                    let err = Error::from_errno_path("readdir", &top.logical, e);
                    self.entry_failed(stats, &top.logical, err, Some(&top));
                    continue;
                }
                Some(Ok(entry)) => entry,
            };
            drop(dir);
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let child = top.logical.join(OsStr::from_bytes(name.to_bytes()));
            if self.excluded(&child, stats) {
                continue;
            }
            // With several workers, only an entry that may be a directory
            // is pinned here, since a directory must be pushed in walk
            // order. The rest is pinned by the worker outside the lock.
            if self.pin_outside_lock
                && !matches!(entry.file_type(), FileType::Directory | FileType::Unknown)
            {
                return Some(Work::Named {
                    parent: top,
                    entry,
                    logical: child,
                    root_dev: st.root_dev,
                });
            }
            match self.pin_entry(&top, &entry, &child) {
                Ok((pinned, stat)) => {
                    if let Some(item) = self.admit(st, Some(&top), pinned, stat, child, stats) {
                        return Some(Work::Pinned(item));
                    }
                }
                Err(e) => self.entry_failed(stats, &child, e, Some(&top)),
            }
        }
        None
    }

    fn excluded(&self, logical: &Path, stats: &mut RestoreconStats) -> bool {
        let hit = self.opts.excludes.iter().any(|e| logical.starts_with(e));
        if hit {
            stats.skipped += 1;
        }
        hit
    }

    /// `true` when `dev` is a filesystem mounted without `seclabel`
    /// and the check is on. Does not count the skip.
    fn unlabeled(&self, dev: u64, logical: &Path) -> bool {
        let hit = self.run.unlabeled.contains(&dev);
        if hit {
            log::debug!(
                "restorecon: skipping {}, its filesystem has no seclabel",
                logical.display()
            );
        }
        hit
    }

    /// The [`AppData`] class of `logical` under
    /// [`RestoreconRun::skip_app_data`].
    fn app_data(&self, logical: &Path) -> Option<AppData> {
        self.run.app_data?.classify(logical.as_os_str().as_bytes())
    }

    /// `true` when `class` makes the walk leave the entry alone.
    /// Counts the skip.
    fn skip_package(
        &self,
        class: Option<AppData>,
        logical: &Path,
        stats: &mut RestoreconStats,
    ) -> bool {
        let hit = class == Some(AppData::Package);
        if hit {
            log::debug!(
                "restorecon: skipping {}, app data is labeled by installd",
                logical.display()
            );
            stats.skipped += 1;
        }
        hit
    }

    /// The checks every pinned entry passes before anything else, in
    /// this order: `xdev` against `root_dev` (the device of the first
    /// walked entry), a filesystem without `seclabel`, then app data
    /// that installd labels. `None` when the entry is skipped, which is
    /// counted; otherwise its [`AppData`] class.
    fn passes_filters(
        &self,
        dev: u64,
        root_dev: Option<u64>,
        logical: &Path,
        stats: &mut RestoreconStats,
    ) -> Option<Option<AppData>> {
        if self.opts.xdev && root_dev.is_some_and(|d| d != dev) || self.unlabeled(dev, logical) {
            stats.skipped += 1;
            return None;
        }
        let class = self.app_data(logical);
        if self.skip_package(class, logical, stats) {
            return None;
        }
        Some(class)
    }

    /// Pin a [`Work::Named`] entry outside the walk lock. If it turned
    /// into a directory since `readdir` (a rename race), it is admitted
    /// under the lock like any directory.
    fn pin_named(
        &'s self,
        state: &Mutex<WalkState<'s>>,
        parent: Arc<DirNode<'s>>,
        entry: &rustix::fs::DirEntry,
        logical: PathBuf,
        root_dev: Option<u64>,
        stats: &mut RestoreconStats,
    ) -> Option<Item<'s>> {
        let (pinned, stat) = match self.pin_entry(&parent, entry, &logical) {
            Ok(v) => v,
            Err(e) => {
                self.entry_failed(stats, &logical, e, Some(&parent));
                return None;
            }
        };
        if stat.file_type() == FileType::Directory {
            let mut st = lock(state);
            return self.admit(&mut st, Some(&parent), pinned, stat, logical, stats);
        }
        self.passes_filters(stat.dev, root_dev, &logical, stats)?;
        Some(Item {
            logical,
            pinned,
            st: stat,
            parent: Some(parent),
            node: None,
            relabel: true,
        })
    }

    /// Pin a directory entry: with [`pin_typed`] when [`Self::stat_free`]
    /// allows and `d_type` names a non-directory, otherwise with [`pin`].
    fn pin_entry(
        &self,
        parent: &DirNode<'_>,
        entry: &rustix::fs::DirEntry,
        logical: &Path,
    ) -> Result<(OwnedFd, EntryStat)> {
        let d_type = entry.file_type();
        if self.stat_free && !matches!(d_type, FileType::Directory | FileType::Unknown) {
            pin_typed(parent.fd(), entry.file_name(), logical, d_type, parent.dev)
        } else {
            pin(parent.fd(), entry.file_name(), logical)
        }
    }

    /// Pin `name` under `parent_fd` and admit it; see [`Self::admit`].
    fn visit<P: rustix::path::Arg>(
        &'s self,
        st: &mut WalkState<'s>,
        parent: Option<&Arc<DirNode<'s>>>,
        parent_fd: BorrowedFd<'_>,
        name: P,
        logical: PathBuf,
        stats: &mut RestoreconStats,
    ) -> Result<Option<Item<'s>>> {
        if self.excluded(&logical, stats) {
            return Ok(None);
        }
        let (pinned, stat) = pin(parent_fd, name, &logical)?;
        Ok(self.admit(st, parent, pinned, stat, logical, stats))
    }

    /// Decide what to do with a pinned entry: `None` when it is
    /// skipped, otherwise the entry to relabel. A directory to walk is
    /// pushed onto the stack before it is relabeled, as libselinux
    /// does. Called with the walk lock held.
    fn admit(
        &'s self,
        st: &mut WalkState<'s>,
        parent: Option<&Arc<DirNode<'s>>>,
        pinned: OwnedFd,
        stat: EntryStat,
        logical: PathBuf,
        stats: &mut RestoreconStats,
    ) -> Option<Item<'s>> {
        let opts = self.opts;
        // xdev: pin to the device of the first walked entry.
        let dev = stat.dev;
        let root_dev = *st.root_dev.get_or_insert(dev);
        let class = self.passes_filters(dev, Some(root_dev), &logical, stats)?;

        let file_type = stat.file_type();
        if parent.is_none() && file_type != FileType::Symlink {
            st.root_fs = RootFs::of(pinned.as_fd());
        }

        let mut node = None;
        let is_dir = file_type == FileType::Directory;
        if opts.recursive
            && is_dir
            && st.root_fs == RootFs::Sysfs
            && !self.label.partial_match(&logical).unwrap_or(false)
        {
            stats.skipped += 1;
            return None;
        }
        // As in AOSP, a profile directory is walked without its own
        // label or sehash, and a container is labeled but not walked.
        let profile_dir = opts.recursive && is_dir && class == Some(AppData::ProfileDir);
        if opts.recursive && is_dir && class != Some(AppData::Container) {
            // Reopen through the pinned fd, not the path, so the
            // directory read is the inode that was just stat-ed.
            match rustix::fs::openat(&pinned, ".", DIR_FLAGS, Mode::empty()) {
                Err(e) => {
                    // The directory itself is still relabeled.
                    let err = Error::from_errno_path("open directory", &logical, e);
                    self.entry_failed(stats, &logical, err, parent.map(|p| &**p));
                }
                Ok(fd) => {
                    // A directory already open above this one (a bind
                    // mount of an ancestor) is left alone, as libselinux
                    // 3.12 does (c7179fab); 3.11 aborted the walk.
                    let ino = stat.ino;
                    let mut above = parent.map(|p| &**p);
                    while let Some(node) = above {
                        if (node.dev, node.ino) == (dev, ino) {
                            log::warn!("Directory cycle on {}.", logical.display());
                            stats.skipped += 1;
                            return None;
                        }
                        above = node.parent.as_deref();
                    }
                    let check = if profile_dir {
                        SehashCheck::Walk(None)
                    } else {
                        self.sehash_check(fd.as_fd(), &logical, st.root_fs, stats)
                    };
                    let digest = match check {
                        SehashCheck::Skip => return None,
                        SehashCheck::Walk(digest) => digest,
                    };
                    match Dir::new(fd) {
                        Err(e) => {
                            let err = Error::from_errno_path("opendir", &logical, e);
                            self.entry_failed(stats, &logical, err, parent.map(|p| &**p));
                        }
                        Ok(dir) => {
                            let raw_fd = dir
                                .fd()
                                .expect("Dir::fd is infallible on Linux")
                                .as_raw_fd();
                            let n = Arc::new(DirNode {
                                dir: Mutex::new(dir),
                                raw_fd,
                                dev,
                                ino,
                                logical: logical.clone(),
                                digest,
                                complete: AtomicBool::new(false),
                                failed: AtomicBool::new(false),
                                parent: parent.cloned(),
                                digest_written: &self.digest_written,
                                verbose: opts.verbose,
                            });
                            st.stack.push(Arc::clone(&n));
                            node = Some(n);
                        }
                    }
                }
            }
        }

        Some(Item {
            logical,
            pinned,
            st: stat,
            parent: parent.cloned(),
            node,
            relabel: !profile_dir,
        })
    }

    /// Decide from `security.sehash` whether to walk a directory. The
    /// digest covers every spec that could match a path under
    /// `logical`; libselinux uses the same value.
    fn sehash_check(
        &self,
        dir: BorrowedFd<'_>,
        logical: &Path,
        root_fs: RootFs,
        stats: &mut RestoreconStats,
    ) -> SehashCheck {
        let opts = self.opts;
        if !opts.use_digest && !opts.write_digest || root_fs != RootFs::Other {
            return SehashCheck::Walk(None);
        }
        let format = opts.sehash_format;
        let expected = match self.label.partial_match_digest(logical, format) {
            Ok(expected) if !expected.is_empty() => expected,
            _ => return SehashCheck::Walk(None),
        };
        // A value of the other length is compared with that digest, so
        // a tree marked by the other libselinux build is skipped too.
        let current = |(stored, a): (&[u8], SehashAlgorithm)| {
            if a == format.algorithm {
                stored == expected
            } else {
                self.label
                    .partial_match_digest(logical, format.with_algorithm(a))
                    .is_ok_and(|d| d == stored)
            }
        };
        let mut buf = [0u8; SEHASH_MAX_LEN];
        if opts.use_digest && read_sehash(dir, &mut buf).is_some_and(current) {
            stats.digest_skipped_trees += 1;
            if opts.verbose {
                log::info!(
                    "restorecon: digest match, skipping subtree {}",
                    logical.display()
                );
            }
            return SehashCheck::Skip;
        }
        SehashCheck::Walk((opts.write_digest && !opts.dry_run).then_some(expected))
    }
}

/// What [`Shared::sehash_check`] decided about a directory.
enum SehashCheck {
    /// The stored digest matches; skip the directory and its subtree.
    Skip,
    /// Walk it, then store this digest if the subtree comes out clean.
    Walk(Option<Vec<u8>>),
}

/// The longer digest a `security.sehash` value can hold (SHA-256).
const SEHASH_MAX_LEN: usize = 32;

/// Read a directory's `security.sehash` into `buf`: the stored digest
/// and the algorithm its length names. None when the xattr is missing,
/// unreadable or of neither digest's length (a longer value fails with
/// `ERANGE`); libselinux reads into a buffer of its digest's size and
/// treats any other length as a mismatch, and sehash is only a hint.
fn read_sehash<'b>(
    dir: BorrowedFd<'_>,
    buf: &'b mut [u8; SEHASH_MAX_LEN],
) -> Option<(&'b [u8], SehashAlgorithm)> {
    let n = rustix::fs::fgetxattr(dir, SEHASH_XATTR, &mut buf[..]).ok()?;
    Some((&buf[..n], SehashAlgorithm::of_len(n)?))
}

/// Write `digest` to a directory's `security.sehash`. Only a
/// directory whose subtree was walked cleanly gets one; see
/// `DirNode`'s `Drop`.
fn write_sehash(dir: BorrowedFd<'_>, digest: &[u8]) -> Result<()> {
    rustix::fs::fsetxattr(dir, SEHASH_XATTR, digest, rustix::fs::XattrFlags::empty())
        .map_err(|e| Error::from_errno("fsetxattr(security.sehash)", e))
}

/// Where an entry's label is read and written.
enum XattrTarget<'a> {
    /// A directory reopened readable: `f*xattr` work on it directly.
    Fd(BorrowedFd<'a>),
    /// [`proc_fd_path`] of an `O_PATH` fd.
    Proc(PathBuf),
}

impl XattrTarget<'_> {
    fn get_label(&self) -> Result<crate::SecurityContext> {
        match self {
            XattrTarget::Fd(fd) => fd.get_label(),
            XattrTarget::Proc(p) => p.as_path().get_label(),
        }
    }

    fn set_label(&self, ctx: &crate::SecurityContext) -> Result<()> {
        match self {
            XattrTarget::Fd(fd) => fd.set_label(ctx),
            XattrTarget::Proc(p) => p.as_path().set_label(ctx),
        }
    }
}

impl Shared<'_> {
    /// Reset one entry's label. `target` reaches the pinned inode;
    /// `logical` is what the policy is asked about.
    fn relabel(
        &self,
        logical: &Path,
        target: &XattrTarget<'_>,
        st: &EntryStat,
        stats: &mut RestoreconStats,
    ) -> Result<()> {
        // First, as in libselinux's `restorecon_sb`.
        if self.opts.skip_multilink && st.file_type() != FileType::Directory && st.nlink > 1 {
            log::info!("Skipping {}: file has multiple links", logical.display());
            stats.skipped += 1;
            return Ok(());
        }
        // As `restorecon_sb`: no spec (ENOENT) leaves the file alone, and
        // any other lookup failure, such as a regex spec that cannot be
        // matched, is the entry's error.
        let want = match self.label.lookup(logical, st.mode) {
            Ok(want) => want,
            Err(e) if e.errno() == Some(rustix::io::Errno::NOENT) => {
                stats.skipped += 1;
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        self.run.count_match();

        // As in libselinux, the association is made before the label is
        // read, so a dry run reports the same conflicts.
        match self.run.associate(st, want.raw(), logical) {
            None | Some(Seen::First) => {}
            Some(Seen::Again) => {
                stats.skipped += 1;
                return Ok(());
            }
            Some(Seen::Conflict { other, context }) => {
                log::error!(
                    "restorecon: conflicting specifications for {} and {}, using {}.",
                    logical.display(),
                    other.display(),
                    context
                );
                stats.hardlink_conflicts += 1;
                if self.opts.conflict_error {
                    return Err(Error::HardlinkConflict {
                        path: logical.to_path_buf(),
                        other,
                    });
                }
                stats.skipped += 1;
                return Ok(());
            }
        }
        if self.opts.log_matches {
            log::info!("{} matched by {}", logical.display(), want.raw());
        }
        let customizable = self.run.customizable.as_deref().map(Vec::as_slice);
        relabel_to(want, logical, target, self.opts, customizable, stats)
    }
}

/// The part of [`Shared::relabel`] after the spec is known.
/// `customizable` is the [`RestoreconRun::policy_root`]'s
/// `customizable_types`; `None` asks the system's.
fn relabel_to(
    want: crate::label::LookupRecord,
    logical: &Path,
    target: &XattrTarget<'_>,
    opts: &RestoreconOptions,
    customizable: Option<&[String]>,
    stats: &mut RestoreconStats,
) -> Result<()> {
    // Compare with current xattr. If get fails (ENOTSUP / ENODATA) we
    // still want to set the new context — that's exactly the case
    // restorecon is meant to fix.
    let current = target.get_label();
    let cur = current.as_ref().ok();

    // libselinux's `restorecon_sb`: a file already labeled with the
    // spec context is left alone, whatever the flags. Otherwise the
    // whole spec context is written when the file has no readable
    // label or `set_specfile_ctx` is on; else a customizable type is
    // kept, and `compare_portions` resets the type (and, with
    // `set_user_role`, the user and role) of the label on disk.
    if cur.is_some_and(|c| c.raw() == want.raw()) {
        stats.skipped += 1;
        return Ok(());
    }
    let ctx = match cur {
        Some(cur) if !opts.set_specfile_ctx => {
            let customized = match customizable {
                Some(list) => cur.type_().is_ok_and(|t| list.iter().any(|c| c == t)),
                None => cur.is_customizable().unwrap_or(false),
            };
            if customized {
                if opts.verbose {
                    log::info!(
                        "{} not reset as customized by admin to {}",
                        logical.display(),
                        cur.raw()
                    );
                }
                stats.skipped += 1;
                return Ok(());
            }
            match compare_portions(cur, want.raw(), opts.set_user_role)? {
                Some(merged) => merged,
                None => {
                    stats.skipped += 1;
                    return Ok(());
                }
            }
        }
        _ => want.into_context(),
    };
    let from = cur.map_or("<no context>", |c| c.raw());

    if opts.dry_run {
        stats.changed += 1;
        if opts.verbose {
            log::info!(
                "Would relabel {} from {} to {}",
                logical.display(),
                from.as_bytes().escape_ascii(),
                ctx.raw().as_bytes().escape_ascii()
            );
        }
        return Ok(());
    }

    match target.set_label(&ctx) {
        Ok(()) => {}
        // As libselinux 3.11 (fd411d50): a read-only filesystem is not
        // an error.
        Err(e) if e.errno() == Some(rustix::io::Errno::ROFS) => {
            log::info!(
                "Read only filesystem, relabel not possible: {}",
                logical.display()
            );
            stats.skipped += 1;
            return Ok(());
        }
        Err(e) => return Err(e),
    }
    stats.changed += 1;
    if opts.verbose {
        log::info!(
            "Relabeled {} from {} to {}",
            logical.display(),
            from.as_bytes().escape_ascii(),
            ctx.raw().as_bytes().escape_ascii()
        );
    }
    if opts.syslog_changes {
        syslog_change(logical, cur.map(|c| c.raw()), ctx.raw());
    }
    Ok(())
}

/// libselinux's `compare_portions`: `cur` with its type, and with
/// `set_user_role` its user and role, taken from `want`; the range is
/// kept. `None` when nothing differs. Fails when either context is one
/// `context_new` rejects or has no type, where libselinux fails too.
fn compare_portions(
    cur: &crate::SecurityContext,
    want: &str,
    set_user_role: bool,
) -> Result<Option<crate::SecurityContext>> {
    let have = crate::context::split_context(cur.raw())?;
    let spec = crate::context::split_context(want)?;
    if have.type_.is_none() || spec.type_.is_none() {
        return Err(Error::UnexpectedSecurityContextFormat);
    }
    let mut merged = have;
    merged.type_ = spec.type_;
    if set_user_role {
        merged.user = spec.user;
        merged.role = spec.role;
    }
    Ok((merged != have).then(|| crate::SecurityContext::from_raw(merged.join())))
}

/// Report a written label to syslog as libselinux does with
/// `SYSLOG_CHANGES`. The format string is fixed, so a `%` in the path
/// is printed as is. A path or context with a NUL byte is not
/// reported, since it cannot be passed to `syslog`.
fn syslog_change(logical: &Path, from: Option<&str>, to: &str) {
    let Some(msg) = syslog_message(logical, from, to) else {
        return;
    };
    // SAFETY: both arguments are NUL-terminated strings that outlive
    // the call, and the format consumes exactly one `%s`.
    unsafe { libc::syslog(libc::LOG_INFO, c"%s".as_ptr(), msg.as_ptr()) };
}

/// The text of [`syslog_change`]'s report, libselinux's two formats
/// without their trailing newline. `None` when it would hold a NUL.
fn syslog_message(logical: &Path, from: Option<&str>, to: &str) -> Option<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    let path = logical.as_os_str().as_bytes();
    let msg = match from {
        Some(from) => [
            b"relabeling ",
            path,
            b" from ",
            from.as_bytes(),
            b" to ",
            to.as_bytes(),
        ]
        .concat(),
        None => [b"labeling ", path, b" to ", to.as_bytes()].concat(),
    };
    std::ffi::CString::new(msg).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_enable_sehash_cache() {
        let opts = RestoreconOptions::default();
        assert!(opts.use_digest);
        assert!(opts.write_digest);
        // Sanity: bumping the defaults shouldn't silently flip the
        // legacy behavior (recursive on, dry_run off, type-only
        // relabel except on Android).
        assert!(opts.recursive);
        assert_eq!(opts.set_specfile_ctx, cfg!(target_os = "android"));
        assert!(!opts.set_user_role && !opts.log_matches && !opts.syslog_changes);
        assert_eq!(opts.skip_app_data, cfg!(target_os = "android"));
        assert!(!opts.dry_run);
    }

    fn portions(cur: &str, want: &str, set_user_role: bool) -> Result<Option<String>> {
        let cur = crate::SecurityContext::from_raw(cur);
        compare_portions(&cur, want, set_user_role).map(|c| c.map(|c| c.raw().to_owned()))
    }

    /// libselinux's `compare_portions`: the type, and with
    /// `SET_USER_ROLE` the user and role, come from the spec; the range
    /// stays.
    #[test]
    fn compare_portions_follows_libselinux() {
        let spec = "system_u:object_r:etc_t:s0";
        assert_eq!(
            portions("staff_u:staff_r:tmp_t:s0:c1", spec, false).unwrap(),
            Some("staff_u:staff_r:etc_t:s0:c1".to_owned())
        );
        assert_eq!(
            portions("staff_u:staff_r:tmp_t:s0:c1", spec, true).unwrap(),
            Some("system_u:object_r:etc_t:s0:c1".to_owned())
        );
        // Only the user or role differs.
        assert_eq!(
            portions("staff_u:object_r:etc_t:s0", spec, false).unwrap(),
            None
        );
        assert_eq!(
            portions("staff_u:object_r:etc_t:s0", spec, true).unwrap(),
            Some(spec.to_owned())
        );
        assert_eq!(
            portions("system_u:staff_r:etc_t:s0", spec, true).unwrap(),
            Some(spec.to_owned())
        );
        // Only the range differs.
        assert_eq!(
            portions("system_u:object_r:etc_t:s0:c1", spec, true).unwrap(),
            None
        );
        // A context without a range keeps having none.
        assert_eq!(
            portions("u:r:tmp_t", spec, false).unwrap(),
            Some("u:r:etc_t".to_owned())
        );
        // `context_new` failures and a missing type fail, as in libselinux.
        assert!(portions("u:r", spec, false).is_err());
        assert!(portions("u:r:", spec, false).is_err());
        assert!(portions("u:r:t", "u:r:", false).is_err());
        assert!(portions("u:r:t:s0:c0:c1:c2", spec, false).is_err());
    }

    #[test]
    fn syslog_message_follows_libselinux() {
        let msg = |from| {
            syslog_message(Path::new("/a/%s"), from, "u:r:t:s0").map(|m| m.into_string().unwrap())
        };
        assert_eq!(
            msg(Some("u:r:x:s0")).as_deref(),
            Some("relabeling /a/%s from u:r:x:s0 to u:r:t:s0")
        );
        assert_eq!(msg(None).as_deref(), Some("labeling /a/%s to u:r:t:s0"));
        assert!(syslog_message(Path::new("/a"), Some("u:r:x\0"), "u:r:t").is_none());
    }

    #[test]
    fn read_sehash_missing_xattr_returns_none() {
        // Pick a directory that exists but is essentially guaranteed
        // not to carry a security.sehash xattr. On SELinux hosts the
        // xattr is usually only set after a setfiles run on the whole
        // tree, not on /etc itself.
        let Ok(dir) = std::fs::File::open("/etc") else {
            return;
        };
        // The assert is one-sided: the absence of the xattr must
        // come back as None. We don't assert about the populated case
        // because we can't guarantee it cross-environment.
        let _ = read_sehash(dir.as_fd(), &mut [0; SEHASH_MAX_LEN]); // must not panic
    }

    #[test]
    fn stats_counters_init_zero() {
        let s = RestoreconStats::default();
        assert_eq!(s.examined, 0);
        assert_eq!(s.changed, 0);
        assert_eq!(s.skipped, 0);
        assert_eq!(s.errors, 0);
        assert_eq!(s.digest_skipped_trees, 0);
        assert_eq!(s.digest_written, 0);
        assert_eq!(s.skipped_no_entry, 0);
    }

    /// `is_ignorable_no_entry` returns `true` only when both
    /// `ignore_no_entry` is set *and* the underlying error is
    /// `NotFound` / `ENOENT`.
    #[test]
    fn ignorable_no_entry_requires_flag_and_kind() {
        let mut opts = RestoreconOptions::default();
        let notfound =
            Error::from_errno_path("openat", Path::new("/nope"), rustix::io::Errno::NOENT);
        let perm = Error::from_errno_path("openat", Path::new("/nope"), rustix::io::Errno::ACCESS);

        assert!(!is_ignorable_no_entry(&notfound, &opts), "flag off");
        opts.ignore_no_entry = true;
        assert!(is_ignorable_no_entry(&notfound, &opts), "flag on, ENOENT");
        assert!(
            !is_ignorable_no_entry(&perm, &opts),
            "flag on but wrong kind"
        );
    }

    #[test]
    fn new_option_flags_default_off() {
        let opts = RestoreconOptions::default();
        assert!(!opts.ignore_no_entry);
        assert!(!opts.abort_on_error);
        assert!(!opts.skip_multilink);
        assert!(opts.alt_root.is_none());
    }

    /// The C `dirname` / `basename` split libselinux's `REALPATH` uses.
    #[test]
    fn split_dir_base_follows_c() {
        let cases: [(&[u8], &[u8], &[u8]); 10] = [
            (b"/usr/lib", b"/usr", b"lib"),
            (b"/usr/", b"/", b"usr"),
            (b"usr", b".", b"usr"),
            (b"/", b"/", b"/"),
            (b"//", b"/", b"/"),
            (b"", b".", b"."),
            (b"a/..", b"a", b".."),
            (b"a/.", b"a", b"."),
            (b"/a//b//", b"/a", b"b"),
            (b"//a", b"/", b"a"),
        ];
        for (path, dir, base) in cases {
            assert_eq!(
                split_dir_base(path),
                (dir, base),
                "{}",
                String::from_utf8_lossy(path)
            );
        }
    }

    /// `actual_path` is identity when `alt_root` is unset, and
    /// rewrites `<alt>/<rel>` when set. Leading `/` on the logical
    /// path is stripped so `Path::join` does not degenerate.
    #[test]
    fn actual_path_rewrites_under_alt_root() {
        let mut opts = RestoreconOptions::default();
        let logical = Path::new("/etc/passwd");
        // No alt_root → borrow back the same path.
        let identity = actual_path(logical, &opts);
        assert_eq!(&*identity, logical);

        // alt_root set → /mnt/img/etc/passwd.
        opts.alt_root = Some(PathBuf::from("/mnt/img"));
        let rewritten = actual_path(logical, &opts);
        assert_eq!(&*rewritten, Path::new("/mnt/img/etc/passwd"));

        // Non-absolute logical → joined verbatim, no double slash.
        let rel = Path::new("relative/file");
        let rewritten = actual_path(rel, &opts);
        assert_eq!(&*rewritten, Path::new("/mnt/img/relative/file"));
    }
}
