// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Loading the installed policy: libselinux's `selinux_mkload_policy`
//! ([`Selinux::load_policy_file`](crate::Selinux::load_policy_file)) and
//! `selinux_init_load_policy` ([`init_load_policy`]), as in 3.11.
//!
//! Neither converts a policy to an older version. libselinux does that
//! through libsepol when the installed `policy.<N>` is newer than the
//! kernel takes; rsguard looks only at versions the kernel takes, as
//! libselinux does when it cannot load libsepol. Boolean values need no
//! handling here: the kernel carries them over to a reloaded policy.
//!
//! Not on Android, where libselinux leaves both out and `init` loads
//! the policy itself.

use std::{
    ffi::OsString,
    fs,
    io::{self, BufRead as _, Read as _},
    path::{Path, PathBuf},
};

use rustix::{
    io::Errno,
    mount::{MountFlags, UnmountFlags},
};

use crate::{
    errors::*,
    init::{page_size, write_selinuxfs, SELINUXMNT},
    text::is_c_space,
    PolicyRoot,
};

const SELINUXFS: &str = "selinuxfs";

/// libselinux's `selinuxfs_exists`: whether `/proc/filesystems` lists
/// selinuxfs, or `true` when it cannot be opened.
fn selinuxfs_exists() -> bool {
    let Ok(file) = fs::File::open("/proc/filesystems") else {
        return true;
    };
    io::BufReader::new(file)
        .lines()
        .map_while(|r| r.ok())
        .any(|line| line.split_whitespace().any(|field| field == SELINUXFS))
}

/// libselinux's `DEFAULT_POLICY_VERSION`: the lowest version searched,
/// and the kernel's version when selinuxfs has no `policyvers`.
const DEFAULT_POLICY_VERSION: u32 = 15;

/// `security_policyvers` on `mount`: `policyvers`, or
/// [`DEFAULT_POLICY_VERSION`] when the file is missing.
fn kernel_policy_version(mount: &Path) -> Result<u32> {
    let path = mount.join("policyvers");
    match fs::read_to_string(&path) {
        Ok(s) => s
            .trim()
            .parse()
            .map_err(|_| Error::invalid_data("policyvers: malformed integer")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(DEFAULT_POLICY_VERSION),
        Err(e) => Err(Error::from_io_path("read", path, e)),
    }
}

/// `<base>.<vers>`, as libselinux's `"%s.%d"`.
fn versioned(base: &Path, vers: u32) -> PathBuf {
    let mut path = OsString::from(base);
    path.push(format!(".{vers}"));
    PathBuf::from(path)
}

/// Open the policy file `selinux_mkload_policy` would load for a kernel
/// that takes at most `kernvers`: `<root>/policy/policy.<vers>` from
/// `kernvers` down to [`DEFAULT_POLICY_VERSION`], going on only past
/// files that do not exist.
pub(crate) fn find_policy_file(root: &PolicyRoot, kernvers: u32) -> Result<(PathBuf, fs::File)> {
    let base = root.paths().binary_policy();
    let mut vers = kernvers;
    loop {
        let path = versioned(base, vers);
        match fs::File::open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::NotFound && vers > DEFAULT_POLICY_VERSION => {
                vers -= 1;
            }
            Err(e) => {
                log::error!(
                    "SELinux:  Could not open policy file <= {}:  {e}",
                    versioned(base, kernvers).display()
                );
                if e.kind() != io::ErrorKind::NotFound {
                    return Err(Error::from_io_path("open", path, e));
                }
                let (path, message) = match newest_policy_above(base, kernvers) {
                    Some(newer) => (
                        versioned(base, newer),
                        format!(
                            "only this newer policy is installed; the kernel takes at most \
                             version {kernvers}, and rsguard does not convert policies to an \
                             older version"
                        ),
                    ),
                    None => (
                        versioned(base, kernvers),
                        format!("no policy file at this version or below, down to {vers}"),
                    ),
                };
                return Err(Error::from_io_path(
                    "open",
                    path,
                    io::Error::new(io::ErrorKind::NotFound, message),
                ));
            }
        }
    }
}

/// The highest `N > kernvers` with a `<base>.<N>` file, for the error
/// when only policies newer than the kernel takes are installed.
fn newest_policy_above(base: &Path, kernvers: u32) -> Option<u32> {
    let dir = base.parent()?;
    let prefix = format!("{}.", base.file_name()?.to_str()?);
    fs::read_dir(dir)
        .ok()?
        .filter_map(|entry| {
            let name = entry.ok()?.file_name();
            name.to_str()?.strip_prefix(&prefix)?.parse::<u32>().ok()
        })
        .filter(|&vers| vers > kernvers)
        .max()
}

/// `selinux_mkload_policy` on the selinuxfs at `mount`: load the file
/// [`find_policy_file`] picks and return its path.
pub(crate) fn mkload_at(mount: &Path, root: &PolicyRoot) -> Result<PathBuf> {
    let kernvers = kernel_policy_version(mount)?;
    let (path, mut file) = find_policy_file(root, kernvers)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|e| Error::from_io_path("read", &path, e))?;
    if let Err(e) = write_selinuxfs(mount, "load", &data) {
        log::error!(
            "SELinux:  Could not load policy file {}:  {e}",
            path.display()
        );
        return Err(e);
    }
    Ok(path)
}

/// What [`init_load_policy`] did.
#[derive(Debug)]
#[non_exhaustive]
pub enum InitPolicyLoad {
    /// The policy is loaded. `enforcing` is the mode the kernel command
    /// line or the config asked for. The kernel was switched to it
    /// unless switching to permissive failed, which is logged and not
    /// an error.
    Loaded {
        /// The mode asked for.
        enforcing: bool,
    },
    /// Nothing was loaded: the kernel has no selinuxfs (built without
    /// SELinux, or booted with `selinux=0`), or the config says
    /// `SELINUX=disabled`. In the second case SELinux stays on unless
    /// the kernel disables it at run time, which current kernels no
    /// longer do: with no policy on a first call, or with the policy
    /// an earlier call loaded, switched to permissive when the kernel
    /// refused the disable. An init goes on.
    Disabled,
    /// Nothing was loaded. An init halts when `enforcing` is true, as
    /// one using libselinux does when `*enforce > 0`.
    Failed {
        /// The mode asked for.
        enforcing: bool,
        /// Why nothing was loaded.
        error: Error,
    },
}

/// `SELINUX=` in the config, as `selinux_getenforcemode` gives it.
#[derive(Debug, Clone, Copy, PartialEq)]
enum ConfigMode {
    /// No config, or no `SELINUX=` line it knows (libselinux's -2).
    Unset,
    Disabled,
    Permissive,
    Enforcing,
}

impl ConfigMode {
    fn of(root: &PolicyRoot) -> ConfigMode {
        match root.enforce_mode() {
            "enforcing" => ConfigMode::Enforcing,
            "permissive" => ConfigMode::Permissive,
            "disabled" => ConfigMode::Disabled,
            _ => ConfigMode::Unset,
        }
    }
}

/// The mode asked for: the kernel command line's `enforcing=`, else the
/// config, else permissive. `SELINUX=disabled` counts as permissive.
fn desired_mode(config: ConfigMode, cmdline: Option<bool>) -> bool {
    match (cmdline, config) {
        (Some(enforcing), _) => enforcing,
        (None, ConfigMode::Enforcing) => true,
        (None, _) => false,
    }
}

/// `enforcing=` in the kernel command line, as
/// `selinux_init_load_policy` reads it from the first `page_size - 1`
/// bytes of `/proc/cmdline` (`fgets`).
///
/// Only an `enforcing=` at the start or after a C whitespace byte
/// counts, and the last one wins. The value is read by `strtol(…, 0)`:
/// a nonzero number is enforcing, and zero, a value without a number,
/// or one out of `long`'s range is permissive.
fn cmdline_enforcing(cmdline: &[u8], page_size: usize) -> Option<bool> {
    const KEY: &[u8] = b"enforcing=";
    let mut buf = &cmdline[..cmdline.len().min(page_size.saturating_sub(1))];
    if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
        buf = &buf[..=nl];
    }
    if let Some(nul) = buf.iter().position(|&b| b == 0) {
        buf = &buf[..nul];
    }
    let mut found = None;
    let mut from = 0;
    while let Some(at) = buf[from..].windows(KEY.len()).position(|w| w == KEY) {
        let at = from + at;
        if at == 0 || is_c_space(buf[at - 1]) {
            found = Some(matches!(strtol(&buf[at + KEY.len()..]), Some(v) if v != 0));
        }
        from = at + KEY.len();
    }
    found
}

/// `strtol(s, &end, 0)` as `selinux_init_load_policy` uses it: the
/// value when a number was read with `errno` left 0, `None` when no
/// digit was read or the value is out of `long`'s range (`ERANGE`).
fn strtol(s: &[u8]) -> Option<libc::c_long> {
    let mut i = s.iter().take_while(|&&b| is_c_space(b)).count();
    let negative = match s.get(i) {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    let radix = match (s.get(i), s.get(i + 1), s.get(i + 2)) {
        (Some(b'0'), Some(b'x' | b'X'), Some(c)) if c.is_ascii_hexdigit() => {
            i += 2;
            16
        }
        (Some(b'0'), _, _) => 8,
        _ => 10,
    };
    let limit = if negative {
        libc::c_long::MIN.unsigned_abs() as u128
    } else {
        libc::c_long::MAX as u128
    };
    let mut magnitude: u128 = 0;
    let mut digits = 0;
    let mut overflow = false;
    while let Some(d) = s.get(i).and_then(|&b| (b as char).to_digit(radix)) {
        if !overflow {
            magnitude = magnitude * u128::from(radix) + u128::from(d);
            overflow = magnitude > limit;
        }
        digits += 1;
        i += 1;
    }
    if digits == 0 || overflow {
        return None;
    }
    let value = magnitude as i128;
    Some((if negative { -value } else { value }) as libc::c_long)
}

/// Mount selinuxfs on `/sys/fs/selinux`; `EBUSY` (mounted already)
/// counts as done. libselinux 3.12 no longer falls back to `/selinux`
/// (77ce3696).
fn mount_selinuxfs() -> std::result::Result<(), Errno> {
    // MS_NODEV can't be set: Android uses the selinuxfs `null` device.
    let flags = MountFlags::NOEXEC | MountFlags::NOSUID;
    match rustix::mount::mount(SELINUXFS, SELINUXMNT, SELINUXFS, flags, None) {
        Ok(()) | Err(Errno::BUSY) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Mount selinuxfs, set the kernel's mode and load the installed
/// policy, as libselinux 3.11's `selinux_init_load_policy` does for an
/// init process.
///
/// In order:
///
/// 1. Read `/etc/selinux/config` afresh ([`PolicyRoot::under`]`("/")`),
///    so a call after a chroot or a switch_root sees the new root.
/// 2. Mount `/proc`, read `enforcing=` from `/proc/cmdline`, and decide
///    the mode: the command line, else the config's `SELINUX=`, else
///    permissive.
/// 3. Mount `/sys`, then selinuxfs on `/sys/fs/selinux`; libselinux
///    3.12 no longer tries `/selinux`. Unmount the `/proc` mounted in 2.
/// 4. With `SELINUX=disabled`, write `disable` and, if that succeeds,
///    unmount selinuxfs and load nothing. Kernels since the removal
///    of runtime disable take the write and do nothing, so SELinux
///    stays on without a policy, as with libselinux. If the write
///    fails (a kernel that still has runtime disable, with a policy
///    loaded already), switch the kernel to permissive, unmount
///    selinuxfs and load nothing.
/// 5. Switch the kernel to the mode asked for, and load the policy as
///    [`Selinux::load_policy_file`](crate::Selinux::load_policy_file)
///    does.
///
/// The mounts are made in the caller's mount namespace and left in
/// place, apart from `/proc`, and selinuxfs when the config says
/// `SELINUX=disabled`. Call this before
/// [`Selinux::as_self`](crate::Selinux::as_self): that caches the
/// selinuxfs it finds, or its absence, for the life of the process.
/// An init normally re-executes itself after the load anyway, to enter
/// its domain.
pub fn init_load_policy() -> InitPolicyLoad {
    let root = PolicyRoot::under("/");
    let config = ConfigMode::of(&root);

    let proc_mounted =
        rustix::mount::mount("proc", "/proc", "proc", MountFlags::empty(), None).is_ok();
    let cmdline = fs::read("/proc/cmdline")
        .ok()
        .and_then(|data| cmdline_enforcing(&data, page_size()));
    let mut enforcing = desired_mode(config, cmdline);
    let unmount_proc = || {
        if proc_mounted {
            let _ = rustix::mount::unmount("/proc", UnmountFlags::DETACH);
        }
    };

    let _ = rustix::mount::mount("sysfs", "/sys", "sysfs", MountFlags::empty(), None);
    match mount_selinuxfs() {
        Ok(()) => {}
        Err(errno) => {
            let outcome = if errno == Errno::NODEV || !selinuxfs_exists() {
                InitPolicyLoad::Disabled
            } else {
                log::error!("Mount failed for selinuxfs on {SELINUXMNT}:  {errno}");
                InitPolicyLoad::Failed {
                    enforcing,
                    error: Error::from_errno("mount(selinuxfs)", errno),
                }
            };
            unmount_proc();
            return outcome;
        }
    }
    unmount_proc();
    let mount_path = Path::new(SELINUXMNT);
    let unmount_selinuxfs = || {
        let _ = rustix::mount::unmount(SELINUXMNT, UnmountFlags::empty());
    };

    if config == ConfigMode::Disabled {
        if write_selinuxfs(mount_path, "disable", b"1").is_ok() {
            unmount_selinuxfs();
            return if enforcing {
                InitPolicyLoad::Failed {
                    enforcing,
                    error: Error::operation_failed(
                        "init_load_policy: the config disables SELinux but the kernel \
                         command line asks for enforcing",
                    ),
                }
            } else {
                InitPolicyLoad::Disabled
            };
        }
        // The policy may be loaded already, so SELinux can no longer be
        // disabled; permissive is the closest.
        enforcing = false;
    }

    let current = match fs::read_to_string(mount_path.join("enforce")) {
        Ok(s) => s.trim() == "1",
        Err(e) => {
            return InitPolicyLoad::Failed {
                enforcing,
                error: Error::from_io_path("read", mount_path.join("enforce"), e),
            }
        }
    };
    if current != enforcing {
        let value: &[u8] = if enforcing { b"1" } else { b"0" };
        if let Err(error) = write_selinuxfs(mount_path, "enforce", value) {
            log::error!(
                "SELinux:  Unable to switch to {} mode:  {error}",
                if enforcing { "enforcing" } else { "permissive" }
            );
            if enforcing {
                return InitPolicyLoad::Failed { enforcing, error };
            }
        }
    }

    if config == ConfigMode::Disabled {
        unmount_selinuxfs();
        return InitPolicyLoad::Disabled;
    }

    match mkload_at(mount_path, &root) {
        Ok(_) => InitPolicyLoad::Loaded { enforcing },
        Err(error) => InitPolicyLoad::Failed { enforcing, error },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmdline_is_read_as_libselinux_does() {
        let read = |s: &[u8]| cmdline_enforcing(s, 4096);
        assert_eq!(read(b"ro quiet\n"), None);
        assert_eq!(read(b"enforcing=1\n"), Some(true));
        assert_eq!(read(b"ro enforcing=0 quiet\n"), Some(false));
        assert_eq!(read(b"ro\tenforcing=2\n"), Some(true));
        // `strtol(…, 0)`: hex, octal, a sign, leading whitespace.
        assert_eq!(read(b"enforcing=0x10"), Some(true));
        assert_eq!(read(b"enforcing=0x"), Some(false));
        assert_eq!(read(b"enforcing=010"), Some(true));
        assert_eq!(read(b"enforcing=08"), Some(false));
        assert_eq!(read(b"enforcing=-1"), Some(true));
        assert_eq!(read(b"enforcing= 1"), Some(true));
        // No number, or out of range: permissive.
        assert_eq!(read(b"enforcing=abc"), Some(false));
        assert_eq!(read(b"enforcing="), Some(false));
        assert_eq!(read(b"enforcing=99999999999999999999999"), Some(false));
        // The key must start the line or follow whitespace.
        assert_eq!(read(b"xenforcing=1"), None);
        assert_eq!(read(b"selinux.enforcing=1 enforcing=0"), Some(false));
        // The last one wins.
        assert_eq!(read(b"enforcing=0 enforcing=1"), Some(true));
        assert_eq!(read(b"enforcing=1 enforcing=0"), Some(false));
        // Only the first line, cut at NUL and at `page_size - 1` bytes.
        assert_eq!(read(b"ro\nenforcing=1"), None);
        assert_eq!(read(b"ro\0enforcing=1"), None);
        assert_eq!(cmdline_enforcing(b"enforcing=1", 11), Some(false));
        assert_eq!(cmdline_enforcing(b"enforcing=1", 12), Some(true));
    }

    #[test]
    fn strtol_overflows_at_the_c_long_range() {
        let max = libc::c_long::MAX.to_string();
        assert_eq!(strtol(max.as_bytes()), Some(libc::c_long::MAX));
        let min = libc::c_long::MIN.to_string();
        assert_eq!(strtol(min.as_bytes()), Some(libc::c_long::MIN));
        let above = (libc::c_long::MAX as i128 + 1).to_string();
        assert_eq!(strtol(above.as_bytes()), None);
        let below = (libc::c_long::MIN as i128 - 1).to_string();
        assert_eq!(strtol(below.as_bytes()), None);
    }

    #[test]
    fn the_command_line_comes_before_the_config() {
        use ConfigMode::*;
        for config in [Unset, Disabled, Permissive, Enforcing] {
            assert!(desired_mode(config, Some(true)));
            assert!(!desired_mode(config, Some(false)));
        }
        assert!(desired_mode(Enforcing, None));
        assert!(!desired_mode(Permissive, None));
        assert!(!desired_mode(Disabled, None));
        assert!(!desired_mode(Unset, None));
    }

    /// A scratch directory removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// `<scratch>/targeted/policy/<file>` for each of `files`.
    fn policy_dir(files: &[&str]) -> (Scratch, PolicyRoot) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let base = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = Scratch(base.join(format!(
            "rsguard-load-policy-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        )));
        let policy = dir.path().join("targeted/policy");
        fs::create_dir_all(&policy).unwrap();
        for f in files {
            fs::write(policy.join(f), f).unwrap();
        }
        let root = PolicyRoot::at(dir.path().join("targeted")).unwrap();
        (dir, root)
    }

    fn found(root: &PolicyRoot, kernvers: u32) -> String {
        let (path, _) = find_policy_file(root, kernvers).unwrap();
        path.file_name().unwrap().to_str().unwrap().to_owned()
    }

    #[test]
    fn the_newest_version_the_kernel_takes_is_loaded() {
        let (_dir, root) = policy_dir(&["policy.31", "policy.33", "policy.35"]);
        assert_eq!(found(&root, 35), "policy.35");
        assert_eq!(found(&root, 34), "policy.33");
        assert_eq!(found(&root, 32), "policy.31");
    }

    #[test]
    fn a_policy_newer_than_the_kernel_is_named_in_the_error() {
        let (_dir, root) = policy_dir(&["policy.34", "policy.35", "policy.x"]);
        let err = find_policy_file(&root, 33).err().unwrap().to_string();
        assert!(err.contains("policy.35"), "{err}");
        assert!(err.contains("at most version 33"), "{err}");

        let (_dir, root) = policy_dir(&[]);
        let err = find_policy_file(&root, 33).err().unwrap().to_string();
        assert!(err.contains("policy.33"), "{err}");
    }

    /// Below the lowest version the search stops.
    #[test]
    fn the_search_stops_at_the_default_policy_version() {
        let (_dir, root) = policy_dir(&["policy.14"]);
        assert!(find_policy_file(&root, 20).is_err());
        let (_dir, root) = policy_dir(&["policy.15"]);
        assert_eq!(found(&root, 20), "policy.15");
    }

    /// An error other than a missing file stops the search, as in 3.11.
    #[test]
    fn an_unreadable_policy_stops_the_search() {
        if rustix::process::geteuid().is_root() {
            eprintln!("SKIP an_unreadable_policy_stops_the_search: root reads any file");
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, root) = policy_dir(&["policy.31", "policy.33"]);
        let newer = dir.path().join("targeted/policy/policy.33");
        fs::set_permissions(&newer, fs::Permissions::from_mode(0o000)).unwrap();
        let err = find_policy_file(&root, 33).err().unwrap();
        assert_eq!(err.errno(), Some(Errno::ACCESS), "{err}");
    }
}
