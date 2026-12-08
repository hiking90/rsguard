// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Which filesystems carry SELinux labels, read from
//! `/proc/self/mountinfo`.
//!
//! The kernel lists `seclabel` among a mount's options when its
//! superblock supports labels. That is a superblock property, so the
//! result is keyed by the `major:minor` field, which equals `st_dev` of
//! every inode on the superblock. libselinux keys it by mount point
//! path instead; see `exclude_non_seclabel_mounts`.

use std::collections::HashSet;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

const MOUNTINFO: &str = "/proc/self/mountinfo";

/// One line of `/proc/self/mountinfo`, reduced to what restorecon uses.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Mount {
    pub dev: u64,
    pub mount_point: PathBuf,
    pub seclabel: bool,
}

/// The mounts of superblocks that no line lists with `seclabel`; an
/// entry whose `st_dev` is one of theirs is skipped.
///
/// Empty when SELinux is disabled, where no mount shows `seclabel`, as
/// libselinux skips the check then. A device that appears in no line
/// (a btrfs subvolume's anonymous device, for one) is never among them,
/// so an entry is excluded only when a mount says so.
pub(super) fn unlabeled_mounts() -> Vec<Mount> {
    if !crate::Selinux::is_enabled() {
        return Vec::new();
    }
    let mounts = read();
    let labeled: HashSet<u64> = mounts
        .iter()
        .filter(|m| m.seclabel)
        .map(|m| m.dev)
        .collect();
    mounts
        .into_iter()
        .filter(|m| !labeled.contains(&m.dev))
        .collect()
}

/// Whether one of `mounts` is mounted on a non-directory (a file bind
/// mount), the only place where a non-directory's `st_dev` differs
/// from its directory's. A mount point that cannot be stat-ed counts as
/// one. One `statat` per mount.
pub(super) fn any_on_non_directory(mounts: &[Mount]) -> bool {
    let flags = rustix::fs::AtFlags::SYMLINK_NOFOLLOW | rustix::fs::AtFlags::NO_AUTOMOUNT;
    mounts.iter().any(|m| {
        rustix::fs::statat(rustix::fs::CWD, &m.mount_point, flags).map_or(true, |st| {
            rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::Directory
        })
    })
}

/// One mount per superblock that has `seclabel`, the first listed.
/// Empty when SELinux is disabled.
pub(super) fn labeled_mounts() -> Vec<Mount> {
    if !crate::Selinux::is_enabled() {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    read()
        .into_iter()
        .filter(|m| m.seclabel && seen.insert(m.dev))
        .collect()
}

fn read() -> Vec<Mount> {
    match std::fs::read(MOUNTINFO) {
        Ok(text) => parse(&text),
        Err(e) => {
            log::warn!("restorecon: cannot read {MOUNTINFO}: {e}; no filesystem is excluded");
            Vec::new()
        }
    }
}

fn parse(text: &[u8]) -> Vec<Mount> {
    text.split(|&b| b == b'\n')
        .filter(|line| !line.is_empty())
        .filter_map(|line| {
            let mount = parse_line(line);
            if mount.is_none() {
                log::warn!(
                    "restorecon: malformed {MOUNTINFO} line: {}",
                    line.escape_ascii()
                );
            }
            mount
        })
        .collect()
}

/// Parse `id parent major:minor root mount_point mount_options
/// [optional fields] - fstype source super_options`.
///
/// `seclabel` is looked for in both option lists: the kernel prints it
/// among the superblock options, and `/proc/mounts` merges the two.
fn parse_line(line: &[u8]) -> Option<Mount> {
    let mut fields = line.split(|&b| b == b' ');
    let _id = fields.next()?;
    let _parent = fields.next()?;
    let dev = fields.next()?;
    let _root = fields.next()?;
    let mount_point = fields.next()?;
    let mount_options = fields.next()?;
    // Optional fields (`shared:1`, `master:2`, ...) end at a lone `-`.
    while fields.next()? != b"-" {}
    let _fstype = fields.next()?;
    let _source = fields.next()?;
    let super_options = fields.next()?;

    let dev = std::str::from_utf8(dev).ok()?;
    let (major, minor) = dev.split_once(':')?;
    let dev = rustix::fs::makedev(major.parse().ok()?, minor.parse().ok()?);
    let has_seclabel = |opts: &[u8]| opts.split(|&b| b == b',').any(|o| o == b"seclabel");
    #[allow(clippy::unnecessary_cast)] // `Dev` is not `u64` on every target
    Some(Mount {
        dev: dev as u64,
        mount_point: unescape(mount_point),
        seclabel: has_seclabel(mount_options) || has_seclabel(super_options),
    })
}

/// Undo the kernel's `\ooo` octal escapes (space, tab, newline and
/// backslash in a mount point).
fn unescape(field: &[u8]) -> PathBuf {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while i < field.len() {
        let octal = field
            .get(i + 1..i + 4)
            .filter(|d| field[i] == b'\\' && d.iter().all(|c| (b'0'..=b'7').contains(c)))
            .map(|d| d.iter().fold(0u32, |acc, c| acc * 8 + u32::from(c - b'0')));
        match octal.and_then(|v| u8::try_from(v).ok()) {
            Some(byte) => {
                out.push(byte);
                i += 4;
            }
            None => {
                out.push(field[i]);
                i += 1;
            }
        }
    }
    PathBuf::from(OsString::from_vec(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(major: u32, minor: u32) -> u64 {
        #[allow(clippy::unnecessary_cast)]
        let d = rustix::fs::makedev(major, minor) as u64;
        d
    }

    #[test]
    fn parses_fields_around_optional_ones() {
        let text = b"\
29 1 253:0 / / rw,relatime shared:1 - btrfs /dev/vda4 rw,seclabel,compress=zstd:1\n\
40 29 0:36 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw\n\
41 29 0:40 / /boot/efi rw,relatime - vfat /dev/vda2 rw,fmask=0077\n\
42 29 0:41 / /mnt/a\\040b rw master:3 shared:7 - tmpfs tmpfs rw,seclabel\n";
        let mounts = parse(text);
        assert_eq!(
            mounts,
            vec![
                Mount {
                    dev: dev(253, 0),
                    mount_point: "/".into(),
                    seclabel: true
                },
                Mount {
                    dev: dev(0, 36),
                    mount_point: "/proc".into(),
                    seclabel: false
                },
                Mount {
                    dev: dev(0, 40),
                    mount_point: "/boot/efi".into(),
                    seclabel: false
                },
                Mount {
                    dev: dev(0, 41),
                    mount_point: "/mnt/a b".into(),
                    seclabel: true
                },
            ]
        );
    }

    #[test]
    fn seclabel_in_mount_options_counts() {
        let m = parse_line(b"1 0 8:1 / /x rw,seclabel - ext4 /dev/sda1 rw").unwrap();
        assert!(m.seclabel);
        // `seclabelx` is another option.
        let m = parse_line(b"1 0 8:1 / /x rw - ext4 /dev/sda1 rw,seclabelx").unwrap();
        assert!(!m.seclabel);
    }

    #[test]
    fn rejects_truncated_lines() {
        assert!(parse_line(b"1 0 8:1 / /x rw shared:1").is_none());
        assert!(parse_line(b"1 0 8:1 / /x rw - ext4 /dev/sda1").is_none());
        assert!(parse_line(b"1 0 8-1 / /x rw - ext4 /dev/sda1 rw").is_none());
    }

    #[test]
    fn unescape_handles_octal_and_stray_backslashes() {
        assert_eq!(
            unescape(b"/a\\011b\\012c\\134d"),
            PathBuf::from("/a\tb\nc\\d")
        );
        assert_eq!(unescape(b"/a\\9z\\"), PathBuf::from("/a\\9z\\"));
        // `\777` does not fit a byte and stays as written.
        assert_eq!(unescape(b"/\\777"), PathBuf::from("/\\777"));
    }

    #[test]
    fn reads_this_host() {
        // Every Linux host has a root mount; whether it has `seclabel`
        // depends on SELinux.
        assert!(read()
            .iter()
            .any(|m| m.mount_point == std::path::Path::new("/")));
    }
}
