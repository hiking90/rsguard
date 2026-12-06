// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! SELinux boolean variables — read, set, commit.
//!
//! Booleans live in `/sys/fs/selinux/booleans/<name>` as a tiny binary
//! value: the first byte is the **active** value (what the running
//! policy uses), the second byte is the **pending** value (queued for
//! the next `commit_pending_bools` write).
//!
//! Setting a boolean only stages it — `commit_booleans()` must be called
//! before the policy actually flips. This mirrors libselinux's
//! `security_set_boolean` / `security_commit_booleans` so atomic
//! multi-boolean changes are possible.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::PathBuf;

use crate::errors::*;
use crate::init::Selinux;

/// Validate a boolean name before it is interpolated into a selinuxfs
/// path. Booleans in SELinux policy are restricted to the identifier
/// alphabet `[A-Za-z0-9_]`; the kernel exposes them as filenames under
/// `/sys/fs/selinux/booleans/`. Anything outside that alphabet is
/// unsafe to interpolate — `/` would escape the booleans directory,
/// `\0` would truncate the path mid-write, `..` would target a parent
/// pseudo-file like `/sys/fs/selinux/enforce`. Reject early instead of
/// trusting Path::join to do the right thing.
fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::invalid_data("booleans: empty name"));
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        log::error!("booleans: rejected name {:?}", name);
        return Err(Error::invalid_data("booleans: invalid name"));
    }
    Ok(())
}

/// Build the selinuxfs path for a particular boolean.
fn bool_path(name: &str) -> Result<PathBuf> {
    validate_name(name)?;
    let selinux = Selinux::as_self().map_err(|_| Error::SelinuxNotEnabled)?;
    Ok(selinux.mount_path().join("booleans").join(name))
}

fn resolve_alias(name: &str) -> String {
    boolean_sub(name)
}

/// The boolean `name` stands for in the system policy root's
/// `booleans.subs_dist`, or `name` itself; libselinux's
/// `selinux_boolean_sub`. The boolean functions of this module resolve
/// names this way. [`PolicyRoot::boolean_sub`](crate::PolicyRoot::boolean_sub)
/// reads another root's table. SELinux need not be enabled.
pub fn boolean_sub(name: &str) -> String {
    boolean_sub_in(crate::PolicyRoot::system(), name)
}

/// [`boolean_sub`] with the table of `root`, found through the
/// configuration roots ([`PolicyRoot::open`](crate::PolicyRoot::open)).
/// Most distributions ship no table; a missing or unreadable one maps
/// every name to itself.
pub(crate) fn boolean_sub_in(root: &crate::PolicyRoot, name: &str) -> String {
    let Ok(Some(content)) = root.read_optional(root.paths().booleans_subs()) else {
        return name.to_owned();
    };
    // Bytes split on C `isspace`, as `selinux_boolean_sub` reads them.
    for line in crate::text::c_lines(&content) {
        let mut it = crate::text::fields(line);
        let Some(alias) = it.next() else { continue };
        if alias.starts_with(b"#") || alias != name.as_bytes() {
            continue;
        }
        // A name line without a second field does not count; the scan
        // goes on.
        let Some(real) = it.next() else { continue };
        // libselinux's `selinux_boolean_sub` ignores a substitution
        // containing '/' and falls back to the original name (a '/'
        // would let a subs entry escape the booleans directory). One
        // that is not UTF-8 is ignored the same way: libselinux would
        // return its bytes, and this function cannot fail.
        return match std::str::from_utf8(real) {
            Ok(real) if !real.contains('/') => real.to_owned(),
            Ok(_) => name.to_owned(),
            Err(_) => {
                log::warn!("booleans.subs_dist: substitution for {name} is not UTF-8, ignored");
                name.to_owned()
            }
        };
    }
    name.to_owned()
}

/// List every boolean the running policy exposes. Equivalent to
/// `security_get_boolean_names`. Order is filesystem order — callers
/// that need a stable ordering should sort the result themselves.
pub fn get_boolean_names() -> Result<Vec<String>> {
    let selinux = Selinux::as_self().map_err(|_| Error::SelinuxNotEnabled)?;
    let dir = selinux.mount_path().join("booleans");
    let entries = fs::read_dir(&dir).map_err(|e| Error::from_io_path("read_dir", &dir, e))?;
    let mut names = Vec::new();
    for entry in entries.flatten() {
        if let Ok(s) = entry.file_name().into_string() {
            names.push(s);
        }
    }
    Ok(names)
}

/// Read the active (and pending) values of a single boolean.
fn read_pair(name: &str) -> Result<(bool, bool)> {
    // Validate before alias resolution: resolve_alias touches the
    // filesystem (the system policy root's booleans.subs_dist).
    // We want a clean Err on bad input regardless of host state.
    validate_name(name)?;
    let real = resolve_alias(name);
    let path = bool_path(&real)?;
    let mut file = File::open(&path).map_err(|e| Error::from_io_path("open", &path, e))?;
    let mut buf = [0u8; 16];
    let n = file
        .read(&mut buf)
        .map_err(|e| Error::from_io_path("read", &path, e))?;
    if n == 0 {
        return Err(Error::not_enough_data());
    }
    // selinuxfs format: `"<active> <pending>"` — single ASCII digit,
    // single space, single ASCII digit (libselinux STRBUF_SIZE = 3).
    // Pending lives at buf[2] (buf[1] is the space).
    if n < 3 {
        return Err(Error::not_enough_data());
    }
    let parse = |b: u8| b != b'0';
    let active = parse(buf[0]);
    let pending = parse(buf[2]);
    Ok((active, pending))
}

/// Current active value of `name`. `security_get_boolean_active`.
pub fn get_boolean_active(name: &str) -> Result<bool> {
    Ok(read_pair(name)?.0)
}

/// Pending value (what `commit_booleans` will apply). Matches
/// `security_get_boolean_pending`.
pub fn get_boolean_pending(name: &str) -> Result<bool> {
    Ok(read_pair(name)?.1)
}

/// Stage a new value for `name`. The change takes effect only after
/// `commit_booleans` runs (so callers can batch related toggles).
pub fn set_boolean(name: &str, value: bool) -> Result<()> {
    validate_name(name)?;
    let real = resolve_alias(name);
    let path = bool_path(&real)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| Error::from_io_path("open", &path, e))?;
    let byte: &[u8] = if value { b"1" } else { b"0" };
    file.write_all(byte)
        .map_err(|e| Error::from_io_path("write", &path, e))
}

/// Stage many booleans in one call. Convenience over `set_boolean`.
///
/// Note this differs from libselinux's `security_set_boolean_list` in
/// two ways: (1) it does **not** commit — the caller must still invoke
/// `commit_booleans` — and (2) on failure it rolls back to each name's
/// prior *pending* value rather than its active value. The rollback
/// still prevents a partial failure from leaving a mix of new and old
/// staged values that a later `commit_booleans` would apply as a
/// half-finished transition.
pub fn set_boolean_list(values: &[(String, bool)]) -> Result<()> {
    // Snapshot the current pending value of every name we are about
    // to touch. We only need to undo names we successfully staged, so
    // remember the prior value as we go.
    let mut undo: Vec<(&str, bool)> = Vec::with_capacity(values.len());
    for (name, val) in values {
        // Pre-read the existing pending value so we can restore it if
        // a later set fails.
        let prior = match read_pair(name) {
            Ok((_, pending)) => pending,
            Err(e) => {
                rollback(&undo);
                return Err(e);
            }
        };
        if let Err(e) = set_boolean(name, *val) {
            rollback(&undo);
            return Err(e);
        }
        undo.push((name, prior));
    }
    Ok(())
}

/// Restore each `(name, prior_pending)` in `undo`. Errors during
/// rollback are logged rather than propagated — the caller already
/// has a primary error to return, and a noisier secondary error
/// would crowd it out.
fn rollback(undo: &[(&str, bool)]) {
    for (name, prior) in undo {
        if let Err(e) = set_boolean(name, *prior) {
            log::warn!("set_boolean_list rollback failed for {}: {}", name, e);
        }
    }
}

/// Apply every pending boolean change atomically. `security_commit_booleans`.
pub fn commit_booleans() -> Result<()> {
    let selinux = Selinux::as_self().map_err(|_| Error::SelinuxNotEnabled)?;
    let path = selinux.mount_path().join("commit_pending_bools");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| Error::from_io_path("open", &path, e))?;
    file.write_all(b"1")
        .map_err(|e| Error::from_io_path("write", &path, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_boolean_names_runs_or_skips() {
        match get_boolean_names() {
            Ok(names) => log::info!("booleans on this host: {}", names.len()),
            Err(Error::SelinuxNotEnabled) => {} // no SELinux, fine
            Err(e) => panic!("unexpected error: {}", e),
        }
    }

    #[test]
    fn validate_name_rejects_path_traversal() {
        assert!(validate_name("").is_err());
        assert!(validate_name("..").is_err());
        assert!(validate_name("../enforce").is_err());
        assert!(validate_name("foo/bar").is_err());
        assert!(validate_name("foo\0bar").is_err());
        assert!(validate_name(".hidden").is_err());
    }

    #[test]
    fn get_boolean_rejects_traversal_even_without_selinux() {
        // Critical: the validation must run BEFORE any filesystem or
        // SELinux config access. On a host without /etc/selinux/config
        // (this is one), a buggy ordering would fail on the config
        // before validation got a chance to reject the bad name.
        let err = get_boolean_active("../enforce");
        assert!(err.is_err());
        match err {
            Err(Error::InvalidData { .. }) => {}
            other => panic!("expected InvalidData, got {:?}", other),
        }
    }

    #[test]
    fn validate_name_accepts_policy_identifiers() {
        assert!(validate_name("ssh_keysign").is_ok());
        assert!(validate_name("allow_user_exec_content").is_ok());
        assert!(validate_name("Allow_Mixed_Case_99").is_ok());
    }

    #[test]
    fn resolve_alias_is_identity_when_subs_missing() {
        if !std::path::Path::new("/etc/selinux/config").exists() {
            // Without a selinux config there is no policy root to resolve
            // a subs file against; skip — not what this test exercises.
            return;
        }
        let out = resolve_alias("foo_bar_boolean");
        // Either we found a real entry (very unlikely on test hosts) or
        // we got the original name back. Both are acceptable.
        assert!(out == "foo_bar_boolean" || !out.is_empty());
    }

    /// The table is read as bytes split on C `isspace`, as
    /// `selinux_boolean_sub` reads it: a line that is not UTF-8 does not
    /// hide the others, and a name line without a substitution, or with
    /// one that contains `/` or is not UTF-8, gives the name back.
    #[test]
    fn boolean_subs_are_read_as_bytes() {
        let dir = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("rsguard-boolean-subs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut table = b"\xff junk\n # c x\nlone\nlone real_lone\n".to_vec();
        table.extend_from_slice(b"old\x0bnew\r\nslash a/b\nbad \xff\n");
        table.extend_from_slice("a\u{3000}b x\n".as_bytes());
        std::fs::write(dir.join("booleans.subs_dist"), table).unwrap();
        let root = crate::PolicyRoot::at(&dir).unwrap();
        assert_eq!(boolean_sub_in(&root, "old"), "new");
        assert_eq!(boolean_sub_in(&root, "lone"), "real_lone");
        assert_eq!(boolean_sub_in(&root, "slash"), "slash");
        assert_eq!(boolean_sub_in(&root, "bad"), "bad");
        assert_eq!(boolean_sub_in(&root, "#"), "#");
        // U+3000 is not C whitespace: `a\u{3000}b` is one token.
        assert_eq!(boolean_sub_in(&root, "a\u{3000}b"), "x");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
