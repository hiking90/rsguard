// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Linux user → SELinux user mapping via `/etc/selinux/<type>/seusers`.
//!
//! libselinux's `getseuserbyname` answers "what SELinux user (and
//! optional MLS level) does the policy assign to this Linux user
//! name?" — the lookup that login-adjacent tools (su, runuser, login
//! flow) consult before deciding what `setexeccon` value to use for
//! a child process. `getseuser` first consults a per-user, per-service
//! file under `<policy_root>/logins/`.
//!
//! Both follow libselinux's `seusers.c`:
//!
//! - A line is `<luser>:<seuser>[:<level>]`. The level is read only
//!   when the policy is MLS (`Selinux::is_mls_enabled`), and a line with
//!   an empty seuser, or an empty level on an MLS system, is skipped.
//! - The first line naming the user wins; otherwise the first `%group`
//!   line for a group the user belongs to; otherwise the first
//!   `__default__` line; otherwise the user maps to itself without a
//!   level, unless `REQUIRESEUSERS` is set in `/etc/selinux/config`.
//! - Group membership comes from the system's NSS (`getpwnam_r`,
//!   `getgrnam_r`, `getgrouplist`), as in libselinux, so users and
//!   groups from sssd or LDAP count too.

use std::ffi::CString;
use std::path::Path;

use crate::config::{FilePathIndex, PolicyRoot};
use crate::errors::*;

/// SELinux user mapping returned by [`getseuserbyname`] and
/// [`getseuser`].
///
/// `level` is `None` when the entry has no MLS field, when the policy
/// is not MLS, and for the identity fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeUserEntry {
    /// The SELinux user name; the Linux user name itself for the
    /// identity fallback.
    pub seuser: String,
    /// The MLS level or range from the matching line.
    pub level: Option<String>,
}

/// Look up the SELinux user that the loaded policy maps `linux_user`
/// to. Parses `/etc/selinux/<type>/seusers`. Equivalent to libselinux's
/// `getseuserbyname`; see the [module docs](self) for the rules.
///
/// Fails only when no line applies (or the file is missing) and
/// `REQUIRESEUSERS` is set.
///
/// ```no_run
/// # fn run() -> rsguard::Result<()> {
/// let mapping = rsguard::getseuserbyname("alice")?;
/// println!("alice → {} (level {:?})", mapping.seuser, mapping.level);
/// # Ok(()) }
/// ```
pub fn getseuserbyname(linux_user: &str) -> Result<SeUserEntry> {
    getseuserbyname_in(PolicyRoot::system(), linux_user)
}

/// [`getseuserbyname`] with the `seusers` and `REQUIRESEUSERS` of `cfg`.
pub(crate) fn getseuserbyname_in(cfg: &PolicyRoot, linux_user: &str) -> Result<SeUserEntry> {
    let mls = crate::init::Selinux::is_mls_enabled();
    let gid = nss::primary_gid(linux_user);
    let in_group = |group: &str| nss::in_group(group, linux_user, gid);
    let seusers = cfg.path(FilePathIndex::Seusers);
    let found = lookup_in_file(cfg, seusers, linux_user, mls, in_group)?;
    resolve(found, linux_user, cfg.require_seusers())
}

/// [`getseuserbyname`] refined by service: reads
/// `<policy_root>/logins/<linux_user>`, whose lines are
/// `<service>:<seuser>:<level>`, with `*` matching any service.
/// Equivalent to libselinux's `getseuser`.
///
/// The line for `service` wins; otherwise the last `*` line. With no
/// such file or line, or a line without both a seuser and a level, the
/// answer is [`getseuserbyname`]'s.
///
/// A name that starts with `.` or contains `/` skips the logins file,
/// as in libselinux 3.12 (1f8db318): such a name, which NSS can return
/// from LDAP, would otherwise name a file outside `logins/`.
pub fn getseuser(linux_user: &str, service: Option<&str>) -> Result<SeUserEntry> {
    getseuser_in(PolicyRoot::system(), linux_user, service)
}

/// [`getseuser`] with the `logins/` and `seusers` of `cfg`.
pub(crate) fn getseuser_in(
    cfg: &PolicyRoot,
    linux_user: &str,
    service: Option<&str>,
) -> Result<SeUserEntry> {
    if is_file_name(linux_user) {
        let path = cfg.dir().join("logins").join(linux_user);
        if let Ok(Some(data)) = cfg.read_optional(&path) {
            if let Some(entry) = login_entry(&data, service)? {
                return Ok(entry);
            }
        }
    }
    getseuserbyname_in(cfg, linux_user)
}

/// `true` when `name` can be joined to a directory as one file name of
/// that directory: not empty, no `/`, and not starting with `.` (which
/// also rules out `.` and `..`). libselinux 3.12 applies the same test
/// to the logins file.
pub(crate) fn is_file_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('.') && !name.contains('/')
}

fn resolve(found: Option<SeUserEntry>, linux_user: &str, require: bool) -> Result<SeUserEntry> {
    match found {
        Some(entry) => Ok(entry),
        None if require => Err(Error::operation_failed(
            "getseuserbyname: no seusers entry applies and REQUIRESEUSERS is set",
        )),
        None => Ok(identity(linux_user)),
    }
}

/// Scan the seusers file `seusers_path`, found through the
/// configuration roots of `root` ([`PolicyRoot::open`]), for
/// `linux_user`; `None` when nothing applies (the file missing
/// included). `in_group(group)` answers whether the user belongs to
/// `group`; it is asked only until a group line matches.
fn lookup_in_file(
    root: &PolicyRoot,
    seusers_path: &Path,
    linux_user: &str,
    mls: bool,
    mut in_group: impl FnMut(&str) -> bool,
) -> Result<Option<SeUserEntry>> {
    let Some(data) = root.read_optional(seusers_path)? else {
        return Ok(None);
    };

    // Entries stay bytes until one is chosen; only that one must be
    // UTF-8 (libselinux returns whatever bytes it holds).
    let mut group: Option<RawEntry<'_>> = None;
    let mut default: Option<RawEntry<'_>> = None;
    for (lineno, line) in crate::text::c_lines(&data).enumerate() {
        let (luser, entry) = match parse_seusers_line(line, mls) {
            ParsedLine::Entry { luser, entry } => (luser, entry),
            ParsedLine::Skip => continue,
            ParsedLine::Malformed => {
                log::error!(
                    "{}: error on line {}, skipping",
                    seusers_path.display(),
                    lineno + 1
                );
                continue;
            }
        };

        if luser == linux_user.as_bytes() {
            return entry.to_entry().map(Some);
        }
        if let Some(name) = luser.strip_prefix(b"%") {
            // A group name that is not UTF-8 names no group NSS knows
            // under a `&str`; libselinux's `getgrnam_r` would not find
            // it either.
            if group.is_none() && std::str::from_utf8(name).is_ok_and(&mut in_group) {
                group = Some(entry);
            }
        } else if luser == b"__default__" && default.is_none() {
            default = Some(entry);
        }
    }

    group.or(default).map(|e| e.to_entry()).transpose()
}

/// A seusers entry as the line holds it.
struct RawEntry<'a> {
    seuser: &'a [u8],
    level: Option<&'a [u8]>,
}

impl RawEntry<'_> {
    /// The chosen entry as strings; an error when it is not UTF-8.
    fn to_entry(&self) -> Result<SeUserEntry> {
        Ok(SeUserEntry {
            seuser: crate::text::utf8(self.seuser, "getseuserbyname: seuser")?.to_owned(),
            level: self
                .level
                .map(|l| crate::text::utf8(l, "getseuserbyname: level").map(str::to_owned))
                .transpose()?,
        })
    }
}

fn identity(linux_user: &str) -> SeUserEntry {
    SeUserEntry {
        seuser: linux_user.to_owned(),
        level: None,
    }
}

/// Outcome of parsing one seusers line.
enum ParsedLine<'a> {
    Entry {
        luser: &'a [u8],
        entry: RawEntry<'a>,
    },
    Skip,
    Malformed,
}

/// libselinux's `process_seusers`. The luser runs from the first
/// non-blank character to the first `:`, untrimmed and possibly empty.
/// The seuser runs to the next `:`, or without one to the first blank,
/// and must not be empty. With `mls` and that `:`, the level runs to the
/// next blank and must not be empty; otherwise there is no level.
fn parse_seusers_line(line: &[u8], mls: bool) -> ParsedLine<'_> {
    use crate::text::{split_token, trim_start};

    /// `s` split at its first `:`, without the `:`.
    fn split_colon(s: &[u8]) -> Option<(&[u8], &[u8])> {
        let i = s.iter().position(|&b| b == b':')?;
        Some((&s[..i], &s[i + 1..]))
    }

    let start = trim_start(line);
    if start.is_empty() || start[0] == b'#' {
        return ParsedLine::Skip;
    }

    let Some((luser, rest)) = split_colon(start) else {
        return ParsedLine::Malformed;
    };

    let (seuser, level_part) = match split_colon(rest) {
        Some((seuser, after)) => (seuser, Some(after)),
        None => (split_token(rest).0, None),
    };
    if seuser.is_empty() {
        return ParsedLine::Malformed;
    }

    let level = match level_part {
        Some(after) if mls => {
            let level = split_token(after).0;
            if level.is_empty() {
                return ParsedLine::Malformed;
            }
            Some(level)
        }
        _ => None,
    };

    ParsedLine::Entry {
        luser,
        entry: RawEntry { seuser, level },
    }
}

/// The entry a `logins/<user>` file gives for `service`, as libselinux's
/// `getseuser` picks it: the first line starting `<service>:`, else the
/// last line starting `*:`. The line is `<key>:<seuser>:<level>`; the
/// level loses one trailing newline. `None` when no line applies or the
/// chosen one lacks a second `:`; an error when its seuser or level is
/// not UTF-8, which libselinux would return as bytes.
fn login_entry(data: &[u8], service: Option<&str>) -> Result<Option<SeUserEntry>> {
    let mut chosen: Option<&[u8]> = None;
    for line in data.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b"*:") {
            chosen = Some(line);
            continue;
        }
        let Some(service) = service else { continue };
        if line.starts_with(service.as_bytes()) && line.get(service.len()) == Some(&b':') {
            chosen = Some(line);
            break;
        }
    }
    // The record is a C string: it ends at its first NUL.
    let Some(line) = chosen.and_then(|l| l.split(|&b| b == 0).next()) else {
        return Ok(None);
    };
    let mut parts = line.splitn(3, |&b| b == b':');
    let (Some(_), Some(seuser), Some(level)) = (parts.next(), parts.next(), parts.next()) else {
        return Ok(None);
    };
    let level = level.strip_suffix(b"\n").unwrap_or(level);
    Ok(Some(SeUserEntry {
        seuser: crate::text::utf8(seuser, "getseuser: seuser")?.to_owned(),
        level: Some(crate::text::utf8(level, "getseuser: level")?.to_owned()),
    }))
}

/// NSS lookups for `%group` lines, as libselinux's `get_default_gid`
/// and `check_group` make them.
mod nss {
    use super::CString;

    /// Buffer size the `_r` functions start from. libselinux asks
    /// `sysconf(_SC_GETPW_R_SIZE_MAX)` / `_SC_GETGR_R_SIZE_MAX`, falling
    /// back to 1024; glibc and bionic both answer 1024. The callers
    /// double the buffer on `ERANGE`, so the start only sets how many
    /// retries a large entry takes.
    const INITIAL_BUFLEN: usize = 1024;

    /// The user's primary gid, `gid_t::MAX` (`(gid_t)-1`) when unknown.
    pub(super) fn primary_gid(user: &str) -> libc::gid_t {
        let Ok(user) = CString::new(user) else {
            return libc::gid_t::MAX;
        };
        let mut buf = vec![0u8; INITIAL_BUFLEN];
        loop {
            // SAFETY: zeroed is a valid `passwd` (pointers null); the
            // call fills it with pointers into `buf`, which outlives the
            // read of `pw_gid` below.
            let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            let rc = unsafe {
                libc::getpwnam_r(
                    user.as_ptr(),
                    &mut pwd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut result,
                )
            };
            if rc == libc::ERANGE && buf.len() < usize::MAX / 4 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            return if rc == 0 && !result.is_null() {
                pwd.pw_gid
            } else {
                libc::gid_t::MAX
            };
        }
    }

    /// Whether `user`, with primary gid `gid`, belongs to `group`.
    pub(super) fn in_group(group: &str, user: &str, gid: libc::gid_t) -> bool {
        let (Ok(group), Ok(user)) = (CString::new(group), CString::new(user)) else {
            return false;
        };
        let Some(group_gid) = group_gid(&group) else {
            return false;
        };

        // First call sizes the list; libselinux treats a first call that
        // succeeds (no groups at all) as no match.
        let mut ng: libc::c_int = 0;
        // SAFETY: with `*ngroups == 0` and a null buffer, getgrouplist
        // writes only the needed count to `ng`.
        let rc = unsafe { libc::getgrouplist(user.as_ptr(), gid, std::ptr::null_mut(), &mut ng) };
        if rc >= 0 || ng <= 0 {
            return false;
        }
        let mut groups: Vec<libc::gid_t> = vec![0; ng as usize];
        // SAFETY: `groups` holds `ng` elements, as `ng` tells the call.
        let rc = unsafe { libc::getgrouplist(user.as_ptr(), gid, groups.as_mut_ptr(), &mut ng) };
        if rc < 0 {
            return false;
        }
        groups.truncate(ng.max(0) as usize);
        groups.contains(&group_gid)
    }

    /// bionic adds `getgrnam_r` only at API level 24, below the NDK's
    /// minimum of 21 that rsguard builds for, so the link fails there.
    /// bionic's `getgrnam` returns a pointer into a buffer of the calling
    /// thread (`__get_bionic_tls().group`), so it is safe across threads;
    /// the gid is copied out before anything else runs on this thread.
    #[cfg(target_os = "android")]
    fn group_gid(group: &std::ffi::CStr) -> Option<libc::gid_t> {
        // SAFETY: `group` is NUL-terminated; the result is null or points
        // into this thread's buffer, read once right away.
        let grp = unsafe { libc::getgrnam(group.as_ptr()) };
        // SAFETY: non-null `grp` points to a valid `group` until the next
        // group lookup on this thread.
        (!grp.is_null()).then(|| unsafe { (*grp).gr_gid })
    }

    #[cfg(not(target_os = "android"))]
    fn group_gid(group: &std::ffi::CStr) -> Option<libc::gid_t> {
        let mut buf = vec![0u8; INITIAL_BUFLEN];
        loop {
            // SAFETY: as for `getpwnam_r` above.
            let mut grp: libc::group = unsafe { std::mem::zeroed() };
            let mut result: *mut libc::group = std::ptr::null_mut();
            let rc = unsafe {
                libc::getgrnam_r(
                    group.as_ptr(),
                    &mut grp,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut result,
                )
            };
            if rc == libc::ERANGE && buf.len() < usize::MAX / 4 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            return (rc == 0 && !result.is_null()).then_some(grp.gr_gid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn new(contents: impl AsRef<[u8]>) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static N: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::var_os("CARGO_TARGET_TMPDIR")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let path = dir.join(format!(
                "rsguard-seusers-{}-{}.fixture",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, contents).expect("write fixture");
            Fixture(path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// [`lookup_in_file`] on `path` alone, through a root that searches
    /// nowhere else.
    fn lookup_at(
        path: &Path,
        linux_user: &str,
        mls: bool,
        in_group: impl FnMut(&str) -> bool,
    ) -> Result<Option<SeUserEntry>> {
        let root = PolicyRoot::at(path.parent().unwrap()).unwrap();
        lookup_in_file(&root, path, linux_user, mls, in_group)
    }

    /// Names that would leave `logins/` are not file names.
    #[test]
    fn file_names_stay_in_their_directory() {
        for ok in ["alice", "a.b", "user@example.com", "x-1"] {
            assert!(is_file_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "../../etc/x",
            "/etc/passwd",
            "a/b",
        ] {
            assert!(!is_file_name(bad), "{bad}");
        }
    }

    fn entry(line: &str, mls: bool) -> Option<(String, String, Option<String>)> {
        match parse_seusers_line(line.as_bytes(), mls) {
            ParsedLine::Entry { luser, entry } => {
                let entry = entry.to_entry().expect("UTF-8 entry");
                let luser = String::from_utf8(luser.to_vec()).expect("UTF-8 luser");
                Some((luser, entry.seuser, entry.level))
            }
            ParsedLine::Skip => None,
            ParsedLine::Malformed => Some(("!".into(), "!".into(), None)),
        }
    }

    fn some(l: &str, s: &str, lvl: Option<&str>) -> Option<(String, String, Option<String>)> {
        Some((l.into(), s.into(), lvl.map(Into::into)))
    }

    const SKIPPED: Option<(String, String, Option<String>)> = None;

    #[test]
    fn lines_parse_as_libselinux_does() {
        let bad = Some(("!".to_owned(), "!".to_owned(), None));
        assert_eq!(entry("alice:staff_u", true), some("alice", "staff_u", None));
        // MLS levels contain ':'; the level runs to the first blank.
        assert_eq!(
            entry("alice:staff_u:s0-s0:c0.c1023 # c", true),
            some("alice", "staff_u", Some("s0-s0:c0.c1023"))
        );
        // Without MLS the level is not read at all.
        assert_eq!(
            entry("alice:staff_u:s0", false),
            some("alice", "staff_u", None)
        );
        // The seuser ends at a blank when no ':' follows.
        assert_eq!(
            entry("  alice:staff_u trailing", true),
            some("alice", "staff_u", None)
        );
        // The luser is not trimmed and may be empty.
        assert_eq!(
            entry("alice :staff_u", true),
            some("alice ", "staff_u", None)
        );
        assert_eq!(entry(":staff_u", true), some("", "staff_u", None));
        // Empty seuser, or empty level on MLS, is an error.
        assert_eq!(entry("alice:", true), bad);
        assert_eq!(entry("alice::s0", true), bad);
        assert_eq!(entry("alice:staff_u:", true), bad);
        assert_eq!(
            entry("alice:staff_u:", false),
            some("alice", "staff_u", None)
        );
        assert_eq!(entry("alice", true), bad);
        for s in ["", "   ", "# c", "  # c", "\t"] {
            assert_eq!(entry(s, true), SKIPPED, "{s:?}");
        }
    }

    fn lookup(body: &str, user: &str, groups: &[&str]) -> Option<SeUserEntry> {
        let f = Fixture::new(body);
        lookup_at(&f.0, user, true, |g| groups.contains(&g)).expect("lookup")
    }

    fn su(seuser: &str, level: &str) -> Option<SeUserEntry> {
        Some(SeUserEntry {
            seuser: seuser.into(),
            level: Some(level.into()),
        })
    }

    #[test]
    fn user_line_then_group_line_then_default() {
        let body = "__default__:user_u:s0\n\
                    %wheel:sysadm_u:s0\n\
                    %staff:staff_u:s0\n\
                    alice:unconfined_u:s0\n";
        assert_eq!(lookup(body, "alice", &["wheel"]), su("unconfined_u", "s0"));
        // The first group line the user belongs to wins.
        assert_eq!(
            lookup(body, "bob", &["staff", "wheel"]),
            su("sysadm_u", "s0")
        );
        assert_eq!(lookup(body, "bob", &["staff"]), su("staff_u", "s0"));
        assert_eq!(lookup(body, "bob", &[]), su("user_u", "s0"));
        assert_eq!(lookup("%wheel:sysadm_u:s0\n", "bob", &[]), None);
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let body = "this_is_garbage\nalice:\nalice:staff_u:s0\n";
        assert_eq!(lookup(body, "alice", &[]), su("staff_u", "s0"));
    }

    #[test]
    fn a_missing_file_is_no_match_and_require_turns_it_into_an_error() {
        let missing = Path::new("/nonexistent/rsguard/seusers");
        let found = lookup_at(missing, "alice", true, |_| false).unwrap();
        assert_eq!(found, None);
        assert_eq!(
            resolve(None, "alice", false).unwrap(),
            SeUserEntry {
                seuser: "alice".into(),
                level: None
            }
        );
        assert!(resolve(None, "alice", true).is_err());
    }

    #[test]
    fn login_files_pick_the_service_then_the_last_wildcard() {
        let login = |data: &[u8], service| login_entry(data, service).unwrap();
        let data = b"*:user_u:s0\nsshd:staff_u:s0-s0:c0.c1023\n*:guest_u:s0\n";
        assert_eq!(login(data, Some("sshd")), su("staff_u", "s0-s0:c0.c1023"));
        // `sshd` stops the scan, so the later `*` line is not reached.
        assert_eq!(login(data, Some("login")), su("guest_u", "s0"));
        assert_eq!(login(data, None), su("guest_u", "s0"));
        // A service is matched as a whole word before ':'.
        assert_eq!(login(b"sshd2:x_u:s0\n", Some("sshd")), None);
        // Without a level the line does not count.
        assert_eq!(login(b"*:user_u\n", None), None);
        assert_eq!(login(b"", Some("sshd")), None);
        // Bytes that are not UTF-8 on another line do not matter; the
        // record ends at a NUL.
        assert_eq!(
            login(b"*:\xff_u:s0\nsshd:staff_u:s0\0junk\n", Some("sshd")),
            su("staff_u", "s0")
        );
        // The chosen record must be UTF-8: libselinux returns its bytes.
        assert!(login_entry(b"*:\xff_u:s0\n", None).is_err());
    }

    /// Lines are bytes split on C `isspace`, as `process_seusers` reads
    /// them: a line that is not UTF-8 is skipped as a non-match, and only
    /// the entry chosen must be UTF-8.
    #[test]
    fn seusers_lines_are_read_as_bytes() {
        let mut body = b"\xff:x_u:s0\n__default__:user_u:s0\n".to_vec();
        body.extend_from_slice("alice\u{3000}:a_u:s0\n".as_bytes());
        let f = Fixture::new(body);
        let none = |_: &str| false;
        let found = lookup_at(&f.0, "bob", true, none).unwrap();
        assert_eq!(found, Some(su("user_u", "s0").unwrap()));
        // U+3000 is not C whitespace: it is part of the luser.
        let found = lookup_at(&f.0, "alice\u{3000}", true, none).unwrap();
        assert_eq!(found, Some(su("a_u", "s0").unwrap()));
        // `\v` ends the seuser, as `isspace` does.
        let f = Fixture::new("bob:b_u\x0bjunk\n");
        let found = lookup_at(&f.0, "bob", false, none).unwrap();
        assert_eq!(found.map(|e| e.seuser).as_deref(), Some("b_u"));
        // The chosen entry is not UTF-8.
        let f = Fixture::new(b"bob:\xff_u:s0\n");
        assert!(lookup_at(&f.0, "bob", true, none).is_err());
    }

    #[test]
    fn nss_knows_root() {
        // root exists with gid 0 on Linux and Android hosts alike.
        assert_eq!(nss::primary_gid("root"), 0);
        assert_eq!(nss::primary_gid("rsguard-no-such-user"), libc::gid_t::MAX);
        assert!(!nss::in_group("rsguard-no-such-group", "root", 0));
    }
}
