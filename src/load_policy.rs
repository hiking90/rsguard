// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Loading the installed policy: libselinux's `selinux_mkload_policy`
//! ([`Selinux::load_policy_file`](crate::Selinux::load_policy_file)), as
//! in 3.11.
//!
//! It does not convert a policy to an older version. libselinux does
//! that through libsepol when the installed `policy.<N>` is newer than
//! the kernel takes; rsguard looks only at versions the kernel takes, as
//! libselinux does when it cannot load libsepol. Boolean values need no
//! handling here: the kernel carries them over to a reloaded policy.
//!
//! Not on Android, where libselinux leaves it out and `init` loads the
//! policy itself.

use std::{
    ffi::OsString,
    fs,
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use crate::{errors::*, init::write_selinuxfs, PolicyRoot};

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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(err.errno(), Some(rustix::io::Errno::ACCESS), "{err}");
    }
}
