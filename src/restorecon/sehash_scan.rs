// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! [`SehashScan`], the counterpart of libselinux's
//! `selinux_restorecon_xattr`: list the directories that carry a
//! `security.sehash` xattr, compare each with the digest the policy
//! gives now, and optionally remove it.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use rustix::fs::{Dir, FileType, Mode};

use super::{
    mounts, pin, RootFs, SehashAlgorithm, SehashFormat, SehashInput, DIR_FLAGS, SEHASH_XATTR,
};
use crate::errors::*;
use crate::label_file::LabelFile;

/// Which xattrs [`SehashScan`] removes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SehashDelete {
    /// Remove nothing.
    #[default]
    None,
    /// Remove the xattrs that differ from the current digest
    /// (`SELINUX_RESTORECON_XATTR_DELETE_NONMATCH_DIGESTS`).
    NonMatching,
    /// Remove every xattr found
    /// (`SELINUX_RESTORECON_XATTR_DELETE_ALL_DIGESTS`).
    All,
}

/// What happened to an entry's xattr.
#[derive(Debug, Clone)]
pub enum SehashRemoval {
    /// The xattr was left in place: the [`SehashDelete`] setting did
    /// not select it.
    Kept,
    /// `fremovexattr` removed the xattr.
    Deleted,
    /// `fremovexattr` failed; libselinux reports this as `ERROR`.
    Failed(Error),
}

/// A directory with a `security.sehash` xattr.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SehashEntry {
    /// The directory's path: the scanned path, joined with the names
    /// walked below it.
    pub path: PathBuf,
    /// The stored value: 20 bytes (SHA-1) or 32 (SHA-256).
    pub digest: Vec<u8>,
    /// The stored value equals the digest of the specs that can match
    /// below `path` now, so restorecon would skip the subtree.
    pub matches: bool,
    /// Whether the scan removed the xattr.
    pub removal: SehashRemoval,
}

impl SehashEntry {
    /// [`digest`](Self::digest) in lower-case hex, as
    /// `restorecon_xattr(8)` prints it.
    pub fn digest_hex(&self) -> String {
        self.digest.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// What one [`SehashScan::run`] keeps while it walks.
struct WalkState {
    /// Devices of the filesystems mounted without `seclabel`; empty when
    /// they are not skipped.
    unlabeled: HashSet<u64>,
    /// The [`RootFs`] of each device met. `f_type` belongs to the
    /// superblock, which one `st_dev` names, so one `fstatfs` answers
    /// for every directory of a filesystem; libselinux calls `statfs`
    /// for each.
    fs_kinds: HashMap<u64, RootFs>,
}

impl WalkState {
    /// The [`RootFs`] of `dir`, a directory on device `dev`. A failed
    /// `fstatfs` counts as [`RootFs::Other`] and is not kept, so the next
    /// directory of the device asks again.
    fn fs_kind(&mut self, dev: u64, dir: BorrowedFd<'_>) -> RootFs {
        if let Some(&kind) = self.fs_kinds.get(&dev) {
            return kind;
        }
        match RootFs::try_of(dir) {
            Some(kind) => *self.fs_kinds.entry(dev).or_insert(kind),
            None => RootFs::Other,
        }
    }
}

/// `st`'s device number.
fn dev_of(st: &rustix::fs::Stat) -> u64 {
    #[allow(clippy::unnecessary_cast)] // c_ulong on 32-bit targets
    let dev = st.st_dev as u64;
    dev
}

/// Builder returned by [`LabelFile::sehash_entries`].
///
/// Only directories are examined. A `security.sehash` of 20 or 32
/// bytes is reported and compared with the digest of that length (see
/// [`SehashAlgorithm`]) of the chosen [`SehashInput`]; libselinux
/// reports only its own length, and
/// ignores the other like any malformed value. The walk opens each
/// directory relative to its parent without following symlinks, and
/// crosses mount points. A directory on ramfs or tmpfs is not reported
/// but is still walked. An excluded directory, or one on a filesystem
/// mounted without `seclabel` (see
/// [`skip_non_seclabel`](Self::skip_non_seclabel)), is skipped with its
/// subtree. An entry that cannot be opened is logged and skipped.
///
/// Unlike libselinux, each [`run`](Self::run) returns only its own
/// entries; libselinux appends them to a list kept across calls.
#[derive(Debug)]
pub struct SehashScan<'a> {
    label: &'a LabelFile,
    path: PathBuf,
    recursive: bool,
    delete: SehashDelete,
    excludes: Vec<PathBuf>,
    skip_non_seclabel: bool,
    input: SehashInput,
}

impl<'a> SehashScan<'a> {
    pub(super) fn new(label: &'a LabelFile, path: PathBuf) -> Self {
        SehashScan {
            label,
            path,
            recursive: false,
            delete: SehashDelete::None,
            excludes: Vec::new(),
            skip_non_seclabel: true,
            input: SehashInput::default(),
        }
    }

    /// Walk the directories below the path too. Default off
    /// (`SELINUX_RESTORECON_XATTR_RECURSE`).
    pub fn recursive(mut self, v: bool) -> Self {
        self.recursive = v;
        self
    }

    /// Which of the xattrs found to remove. Default
    /// [`SehashDelete::None`].
    pub fn delete(mut self, v: SehashDelete) -> Self {
        self.delete = v;
        self
    }

    /// Skip this path and everything below it. Calls accumulate.
    pub fn exclude(mut self, path: impl Into<PathBuf>) -> Self {
        self.excludes.push(path.into());
        self
    }

    /// Skip filesystems mounted without `seclabel`. Default on; `false`
    /// is `SELINUX_RESTORECON_XATTR_IGNORE_MOUNTS`.
    pub fn skip_non_seclabel(mut self, v: bool) -> Self {
        self.skip_non_seclabel = v;
        self
    }

    /// Compare stored values with digests of `input`. Default
    /// [`SehashInput::default`].
    pub fn sehash_input(mut self, input: SehashInput) -> Self {
        self.input = input;
        self
    }

    /// Walk and return the entries in walk order (a directory before
    /// its subdirectories, siblings in `readdir` order). A path that
    /// does not exist gives an empty list, as in libselinux.
    pub fn run(self) -> Result<Vec<SehashEntry>> {
        let mut walk = WalkState {
            unlabeled: if self.skip_non_seclabel {
                mounts::unlabeled_devices()
            } else {
                HashSet::new()
            },
            fs_kinds: HashMap::new(),
        };
        let mut out = Vec::new();

        let (pinned, st) = match pin(rustix::fs::CWD, &*self.path, &self.path) {
            Ok(v) => v,
            Err(e) if e.errno() == Some(rustix::io::Errno::NOENT) => return Ok(out),
            Err(e) => return Err(e),
        };
        let dev = dev_of(&st);
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || self.skipped(&self.path, dev, &walk)
        {
            return Ok(out);
        }
        let fd = rustix::fs::openat(&pinned, ".", DIR_FLAGS, Mode::empty())
            .map_err(|e| Error::from_io_path("open directory", &self.path, e.into()))?;
        self.examine(fd.as_fd(), dev, &mut walk, &self.path, &mut out);
        if !self.recursive {
            return Ok(out);
        }
        let dir = Dir::new(fd).map_err(|e| Error::from_io_path("opendir", &self.path, e.into()))?;

        let mut stack = vec![(dir, self.path.clone())];
        while let Some((dir, logical)) = stack.last_mut() {
            let entry = match dir.read() {
                None => {
                    stack.pop();
                    continue;
                }
                Some(Err(e)) => {
                    log::warn!("sehash scan: readdir {}: {e}", logical.display());
                    stack.pop();
                    continue;
                }
                Some(Ok(entry)) => entry,
            };
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..")
                || !matches!(entry.file_type(), FileType::Directory | FileType::Unknown)
            {
                continue;
            }
            let child = logical.join(OsStr::from_bytes(name.to_bytes()));
            let parent = dir.fd().expect("Dir::fd is infallible on Linux");
            if let Some(frame) = self.enter(parent, name, child, &mut walk, &mut out) {
                stack.push(frame);
            }
        }
        Ok(out)
    }

    /// Open the subdirectory `name` of `parent` and examine it. Returns
    /// the frame to walk it with, or `None` when it is skipped.
    fn enter(
        &self,
        parent: BorrowedFd<'_>,
        name: &std::ffi::CStr,
        logical: PathBuf,
        walk: &mut WalkState,
        out: &mut Vec<SehashEntry>,
    ) -> Option<(Dir, PathBuf)> {
        let warn = |what: &str, e: &dyn std::fmt::Display| {
            log::warn!("sehash scan: {what} {}: {e}", logical.display());
        };
        let (pinned, st) = pin(parent, name, &logical)
            .map_err(|e| warn("open", &e))
            .ok()?;
        let dev = dev_of(&st);
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || self.skipped(&logical, dev, walk)
        {
            return None;
        }
        let fd = rustix::fs::openat(&pinned, ".", DIR_FLAGS, Mode::empty())
            .map_err(|e| warn("open directory", &e))
            .ok()?;
        self.examine(fd.as_fd(), dev, walk, &logical, out);
        let dir = Dir::new(fd).map_err(|e| warn("opendir", &e)).ok()?;
        Some((dir, logical))
    }

    fn skipped(&self, logical: &std::path::Path, dev: u64, walk: &WalkState) -> bool {
        self.excludes.iter().any(|e| logical.starts_with(e)) || walk.unlabeled.contains(&dev)
    }

    /// Report `dir`, on device `dev`, with its xattr if it has one, and
    /// remove the xattr if asked.
    fn examine(
        &self,
        dir: BorrowedFd<'_>,
        dev: u64,
        walk: &mut WalkState,
        logical: &std::path::Path,
        out: &mut Vec<SehashEntry>,
    ) {
        if walk.fs_kind(dev, dir) == RootFs::Memory {
            return;
        }
        // libselinux reads into a buffer of its digest's size and
        // ignores any other length; this reads both sizes.
        let mut buf = [0u8; 32];
        let Some((stored, algorithm)) = rustix::fs::fgetxattr(dir, SEHASH_XATTR, &mut buf)
            .ok()
            .and_then(|n| Some((&buf[..n], SehashAlgorithm::of_len(n)?)))
        else {
            return;
        };
        let matches = self
            .label
            .partial_match_digest(logical, SehashFormat::new(self.input, algorithm))
            .is_ok_and(|expected| expected == stored);
        let remove = match self.delete {
            SehashDelete::None => false,
            SehashDelete::NonMatching => !matches,
            SehashDelete::All => true,
        };
        let removal = if !remove {
            SehashRemoval::Kept
        } else {
            match rustix::fs::fremovexattr(dir, SEHASH_XATTR) {
                Ok(()) => SehashRemoval::Deleted,
                Err(e) => {
                    log::error!(
                        "sehash scan: removing {SEHASH_XATTR} from {}: {e}",
                        logical.display()
                    );
                    SehashRemoval::Failed(Error::from_errno("fremovexattr(security.sehash)", e))
                }
            }
        };
        out.push(SehashEntry {
            path: logical.to_path_buf(),
            digest: stored.to_vec(),
            matches,
            removal,
        });
    }
}
