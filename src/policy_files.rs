// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Simple text parsers for SELinux's `<policy_root>/contexts/` files.
//!
//! Covers the four line-oriented files that libselinux reads via
//! one-shot `getline()` loops:
//!
//! | rsguard | libselinux upstream |
//! |---|---|
//! | `is_customizable_type` | `is_context_customizable` ([is_customizable_type.c](https://github.com/SELinuxProject/selinux/blob/main/libselinux/src/is_customizable_type.c)) |
//! | `is_securetty_type`    | `selinux_check_securetty_context` ([selinux_check_securetty_context.c](https://github.com/SELinuxProject/selinux/blob/main/libselinux/src/selinux_check_securetty_context.c)) |
//! | [`default_type_for_role`] | `get_default_type` ([get_default_type.c](https://github.com/SELinuxProject/selinux/blob/main/libselinux/src/get_default_type.c)) |
//! | [`context_for_media`]     | `matchmediacon` ([matchmediacon.c](https://github.com/SELinuxProject/selinux/blob/main/libselinux/src/matchmediacon.c)) |
//!
//! The "ordered context list" (`get_ordered_context_list` /
//! `get_default_context`) is
//! [`SecurityContext::ordered_contexts_for_se_user`] and
//! [`SecurityContext::default_for_se_user`]; the per-line helpers they
//! use (`parse_context_line`, `build_user_context`,
//! `process_ordered_context_file`) live in this module.
//!
//! ## Identity fallback
//!
//! When the backing file is absent (a policy that simply doesn't ship
//! one — common on Android), every entry point returns the "no match"
//! variant rather than an error, matching the selinux crate's
//! treatment. This intentionally diverges from libselinux's raw
//! `errno = ENOENT` so callers don't have to special-case the file's
//! absence.

use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::sync::{Arc, RwLock};

use crate::config::{FilePathIndex, PolicyRoot};
use crate::errors::*;
use crate::SecurityContext;

/// Cache for the two parsers on the AVC hot path
/// (`is_customizable_type`, `is_securetty_type`). The list itself is
/// copy-on-policy-reload: readers borrow an `Arc<Vec<String>>` so a
/// concurrent [`invalidate_caches`] swap can race a long lookup
/// without freeing memory the lookup still holds.
struct Caches {
    customizable: RwLock<Option<Arc<Vec<String>>>>,
    securetty: RwLock<Option<Arc<Vec<String>>>>,
}

impl Caches {
    const fn new() -> Self {
        Self {
            customizable: RwLock::new(None),
            securetty: RwLock::new(None),
        }
    }
}

fn caches() -> &'static Caches {
    static CACHES: Caches = Caches::new();
    &CACHES
}

/// Drop both cached lists. Called from
/// [`crate::avc::Avc::process_policyload`] so a `semodule -B` / policy
/// reload re-reads the on-disk files on the next lookup.
pub(crate) fn invalidate_caches() {
    if let Ok(mut g) = caches().customizable.write() {
        *g = None;
    }
    if let Ok(mut g) = caches().securetty.write() {
        *g = None;
    }
}

/// Open `path` for reading. ENOENT collapses to `Ok(None)` — the
/// "policy ships no such file, treat as empty" fallback. Other IO
/// errors propagate.
fn open_optional(path: &Path) -> Result<Option<File>> {
    match File::open(path) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::from_io_path("policy_files::open", path, e)),
    }
}

/// Drop a trailing `\r` left behind by `BufReader::lines()` (which
/// only strips `\n`). libselinux's `buf[strlen-1]=0` has the same
/// off-by-one in reverse — it removes the `\n` but leaves the `\r`.
/// Stripping here means a CRLF-encoded policy file produces the same
/// answers as the canonical LF form, which is the user's intent.
fn strip_cr(mut s: String) -> String {
    if s.ends_with('\r') {
        s.pop();
    }
    s
}

/// Read every line, mapping IO errors back to the source path. Used
/// by the cached parsers where we want the whole file in memory.
fn read_lines(path: &Path) -> Result<Option<Vec<String>>> {
    let Some(file) = open_optional(path)? else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for line in BufReader::new(file).lines() {
        match line {
            Ok(l) => out.push(strip_cr(l)),
            Err(e) => return Err(Error::from_io_path("policy_files::read", path, e)),
        }
    }
    Ok(Some(out))
}

/// libselinux's "skip leading whitespace, take the first whitespace-
/// delimited token" idiom — used by `securetty_types` and `media_context`.
/// Returns `None` for blank-after-strip lines.
fn first_token(line: &str) -> Option<&str> {
    let start = line.trim_start();
    if start.is_empty() {
        return None;
    }
    let end = start
        .find(char::is_whitespace)
        .map(|i| &start[..i])
        .unwrap_or(start);
    Some(end)
}

/// Parse `customizable_types`: one type name per line, no whitespace
/// stripping. Matches libselinux's `customizable_init` exactly.
fn parse_customizable(lines: Vec<String>) -> Vec<String> {
    lines.into_iter().filter(|l| !l.is_empty()).collect()
}

/// Parse `securetty_types`: leading-WS strip + first token, skipping
/// blank lines.
fn parse_securetty(lines: Vec<String>) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| first_token(l).map(str::to_owned))
        .collect()
}

fn customizable_list(path: &Path) -> Result<Arc<Vec<String>>> {
    if let Ok(g) = caches().customizable.read() {
        if let Some(list) = g.as_ref() {
            return Ok(Arc::clone(list));
        }
    }
    let list = match read_lines(path)? {
        Some(lines) => Arc::new(parse_customizable(lines)),
        None => Arc::new(Vec::new()),
    };
    if let Ok(mut g) = caches().customizable.write() {
        *g = Some(Arc::clone(&list));
    }
    Ok(list)
}

fn securetty_list(path: &Path) -> Result<Arc<Vec<String>>> {
    if let Ok(g) = caches().securetty.read() {
        if let Some(list) = g.as_ref() {
            return Ok(Arc::clone(list));
        }
    }
    let list = match read_lines(path)? {
        Some(lines) => Arc::new(parse_securetty(lines)),
        None => Arc::new(Vec::new()),
    };
    if let Ok(mut g) = caches().securetty.write() {
        *g = Some(Arc::clone(&list));
    }
    Ok(list)
}

/// `true` iff `type_name` appears verbatim in the policy's
/// `customizable_types` file. Missing file → `Ok(false)`.
///
/// Equivalent to libselinux's `is_context_customizable` after a
/// successful context-type extraction. `SecurityContext::is_customizable`
/// is the public entry point.
pub(crate) fn is_customizable_type(type_name: &str) -> Result<bool> {
    let list = customizable_types(PolicyRoot::system())?;
    Ok(list.iter().any(|t| t == type_name))
}

/// The `customizable_types` of `root`. The system root's list is read
/// once and kept until a policy load, as libselinux keeps its own;
/// another root's is read on every call.
pub(crate) fn customizable_types(root: &PolicyRoot) -> Result<Arc<Vec<String>>> {
    let path = root.path(FilePathIndex::CustomizableTypes);
    if std::ptr::eq(root, PolicyRoot::system()) {
        return customizable_list(path);
    }
    Ok(Arc::new(
        read_lines(path)?.map_or_else(Vec::new, parse_customizable),
    ))
}

/// `true` iff `type_name` appears in `securetty_types`. Missing file
/// → `Ok(false)`. Equivalent to libselinux's
/// `selinux_check_securetty_context` after type extraction.
/// `SecurityContext::check_securetty` is the public entry point.
pub(crate) fn is_securetty_type(type_name: &str) -> Result<bool> {
    let list = securetty_types(PolicyRoot::system())?;
    Ok(list.iter().any(|t| t == type_name))
}

/// The `securetty_types` of `root`, kept like [`customizable_types`].
pub(crate) fn securetty_types(root: &PolicyRoot) -> Result<Arc<Vec<String>>> {
    let path = root.path(FilePathIndex::SecurettyTypes);
    if std::ptr::eq(root, PolicyRoot::system()) {
        return securetty_list(path);
    }
    Ok(Arc::new(
        read_lines(path)?.map_or_else(Vec::new, parse_securetty),
    ))
}

/// Resolve a default type for `role` from the policy's `default_type`
/// file. Returns `Ok(None)` when the file is missing or has no match —
/// libselinux returns `-1` in the latter case, but the selinux crate
/// surfaces it as the no-match variant.
///
/// Equivalent to libselinux's `get_default_type`.
pub fn default_type_for_role(role: &str) -> Result<Option<String>> {
    default_type_for_role_in(PolicyRoot::system().path(FilePathIndex::DefaultType), role)
}

pub(crate) fn default_type_for_role_in(path: &Path, role: &str) -> Result<Option<String>> {
    let Some(file) = open_optional(path)? else {
        return Ok(None);
    };
    for line in BufReader::new(file).lines() {
        let line = strip_cr(line.map_err(|e| Error::from_io_path("policy_files::read", path, e))?);
        let start = line.trim_start();
        if start.is_empty() {
            continue;
        }
        if let Some(rest) = start.strip_prefix(role) {
            if let Some(ty) = rest.strip_prefix(':') {
                return Ok(Some(ty.to_owned()));
            }
        }
    }
    Ok(None)
}

/// Resolve a default context for `media` (e.g. `cdrom`, `floppy`)
/// from the policy's `media_context` file. The file stores contexts
/// in raw form; the returned [`SecurityContext`] keeps that raw form
/// and computes the trans form lazily.
///
/// Returns `Ok(None)` when the file is missing or no entry matches.
/// Equivalent to libselinux's `matchmediacon`.
pub fn context_for_media(media: &str) -> Result<Option<SecurityContext>> {
    context_for_media_in(
        PolicyRoot::system().path(FilePathIndex::MediaContexts),
        media,
    )
}

pub(crate) fn context_for_media_in(path: &Path, media: &str) -> Result<Option<SecurityContext>> {
    let Some(file) = open_optional(path)? else {
        return Ok(None);
    };
    for line in BufReader::new(file).lines() {
        let line = strip_cr(line.map_err(|e| Error::from_io_path("policy_files::read", path, e))?);
        let start = line.trim_start();
        if start.is_empty() {
            continue;
        }
        // First whitespace-separated token = media key.
        let Some(ws) = start.find(char::is_whitespace) else {
            continue;
        };
        let (key, rest) = (&start[..ws], &start[ws..]);
        if key != media {
            continue;
        }
        let ctx = rest.trim_start();
        if ctx.is_empty() {
            return Ok(None);
        }
        // The on-disk form is raw — let SecurityContext materialize
        // the trans form on demand.
        return Ok(Some(SecurityContext::from_raw(ctx.to_owned())));
    }
    Ok(None)
}

/// Parse one line of `users/<linux_user>` or `default_contexts`.
///
/// Returns `Some(partials)` when the line's leading token has the
/// form `<linerole>:<linetype>` and matches `(fromrole, fromtype)`.
/// `partials` is the remaining whitespace-separated tokens, each of
/// which is a partial context the caller will combine with the
/// SELinux user.
///
/// Returns `None` when the line is blank, malformed, or does not
/// match. Mirrors the per-line behavior of libselinux's
/// `get_context_user` in `get_context_list.c`.
pub(crate) fn parse_context_line<'a>(
    line: &'a str,
    fromrole: &str,
    fromtype: &str,
) -> Option<Vec<&'a str>> {
    let trimmed = line.trim_start();
    // libselinux skips a line with nothing after its first token.
    let end = trimmed.find(char::is_whitespace)?;
    let (first, rest) = trimmed.split_at(end);
    // The role runs to the first ':' and the type from there to the
    // next ':', so a level in the first field (`system_r:sshd_t:s0`, as
    // MLS policies write it) is not compared.
    let (linerole, after) = first.split_once(':')?;
    let linetype = after.split(':').next().unwrap_or(after);
    if linerole != fromrole || linetype != fromtype {
        return None;
    }
    Some(rest.split_whitespace().collect())
}

/// Build a full SELinux context from a `role:type[:level]` partial,
/// prefixing the SELinux user and overriding the level with
/// `fromlevel` when present.
///
/// Returns `None` for partials missing the type component. Matches
/// libselinux's `snprintf("%s:%s") → context_range_set` composition
/// in `get_context_user`.
pub(crate) fn build_user_context(
    linux_user: &str,
    partial: &str,
    fromlevel: Option<&str>,
) -> Option<String> {
    let (role, rest) = partial.split_once(':')?;
    if role.is_empty() {
        return None;
    }
    let ty = match rest.split_once(':') {
        Some((t, _ignored_level)) => t,
        None => rest,
    };
    if ty.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(linux_user.len() + role.len() + ty.len() + 3);
    out.push_str(linux_user);
    out.push(':');
    out.push_str(role);
    out.push(':');
    out.push_str(ty);
    if let Some(lvl) = fromlevel {
        if !lvl.is_empty() {
            out.push(':');
            out.push_str(lvl);
        }
    }
    Some(out)
}

/// Process one file in the `get_ordered_context_list` algorithm.
///
/// Scans `path` for the first line whose leading token matches
/// `<fromrole>:<fromtype>`, then for each remaining whitespace-
/// separated partial context on that same line:
/// 1. Builds the full context via [`build_user_context`].
/// 2. Skips it if it's already in `reachable` (libselinux dedups).
/// 3. Validates it via `Selinux::check_context_raw` and appends on
///    success.
///
/// Missing file → `Ok(())` (libselinux silently moves on). Other IO
/// errors propagate. Each file's first match wins — subsequent lines
/// in the same file are *not* inspected. Mirrors libselinux's
/// `get_context_user` exactly.
pub(crate) fn process_ordered_context_file(
    path: &Path,
    fromrole: &str,
    fromtype: &str,
    fromlevel: Option<&str>,
    linux_user: &str,
    selinux: &crate::init::Selinux,
    reachable: &mut Vec<String>,
) -> Result<()> {
    let Some(file) = open_optional(path)? else {
        return Ok(());
    };
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| Error::from_io_path("policy_files::read", path, e))?;
        let Some(partials) = parse_context_line(&line, fromrole, fromtype) else {
            continue;
        };
        for partial in partials {
            let Some(usercon) = build_user_context(linux_user, partial, fromlevel) else {
                continue;
            };
            if reachable.iter().any(|c| c == &usercon) {
                continue;
            }
            if selinux.check_context_raw(&usercon).is_ok() {
                reachable.push(usercon);
            }
        }
        // Match libselinux: only the first matching line in each file
        // contributes.
        break;
    }
    Ok(())
}

/// libselinux's `get_failsafe_context`: `<user>:<first line of the
/// failsafe_context file>`, checked against the policy. Used when no
/// ordered context is reachable, so that at least root can log in for
/// recovery.
///
/// A check failing with `ENOENT` (no selinuxfs to ask) is accepted, as
/// in libselinux.
///
/// `level`, from a lookup that requests one, replaces the range (or is
/// appended to a context without one) before the check, as libselinux
/// 3.12's `get_failsafe_context` does (fb81f2f5).
pub(crate) fn failsafe_context(
    path: &Path,
    user: &str,
    level: Option<&str>,
    selinux: &crate::init::Selinux,
) -> Result<String> {
    let data = std::fs::read(path).map_err(|e| Error::from_io_path("failsafe_context", path, e))?;
    let line = failsafe_line(&data)
        .ok_or_else(|| Error::invalid_data("failsafe_context: empty or not UTF-8"))?;
    let ctx = with_level(format!("{user}:{line}"), level)?;
    match selinux.check_context_raw(&ctx) {
        Err(e) if e.errno() != Some(rustix::io::Errno::NOENT) => Err(e),
        _ => Ok(ctx),
    }
}

/// `ctx` with its range set to `level`, as `context_range_set` does;
/// `ctx` unchanged without a level.
fn with_level(ctx: String, level: Option<&str>) -> Result<String> {
    match level {
        Some(level) => Ok(crate::SecurityContext::from_raw(ctx)
            .with_range(level)?
            .raw()
            .to_owned()),
        None => Ok(ctx),
    }
}

/// What libselinux's `fgets(buf, 255, fp)` and newline strip leave of
/// the file: at most 254 bytes of the first line, without its `\n`.
/// `None` for an empty file (where `fgets` returns NULL) or a line that
/// is not UTF-8.
fn failsafe_line(data: &[u8]) -> Option<&str> {
    if data.is_empty() {
        return None;
    }
    let head = &data[..data.len().min(254)];
    let line = match head.iter().position(|&b| b == b'\n') {
        Some(nl) => &head[..nl],
        None => head,
    };
    std::str::from_utf8(line).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_fixture(tag: &str, contents: &str) -> std::path::PathBuf {
        let dir = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let path = dir.join(format!(
            "rsguard-policy-files-{}-{}-{}.fixture",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        ));
        let mut f = std::fs::File::create(&path).expect("create fixture");
        f.write_all(contents.as_bytes()).expect("write fixture");
        path
    }

    /// A requested level replaces the failsafe range, or is appended to
    /// a failsafe context without one; no level leaves it unchanged.
    #[test]
    fn failsafe_takes_the_requested_level() {
        let ctx = "root:sysadm_r:sysadm_t:s0-s0:c0.c1023".to_owned();
        assert_eq!(with_level(ctx.clone(), None).unwrap(), ctx);
        assert_eq!(
            with_level(ctx, Some("s0")).unwrap(),
            "root:sysadm_r:sysadm_t:s0"
        );
        assert_eq!(
            with_level("root:sysadm_r:sysadm_t".to_owned(), Some("s0:c1")).unwrap(),
            "root:sysadm_r:sysadm_t:s0:c1"
        );
    }

    #[test]
    fn first_token_strips_and_takes_first_word() {
        assert_eq!(first_token("user_t\n"), Some("user_t"));
        assert_eq!(first_token("   user_t   trailing\n"), Some("user_t"));
        assert_eq!(first_token("\t\t  type_a"), Some("type_a"));
        assert_eq!(first_token("   "), None);
        assert_eq!(first_token(""), None);
    }

    #[test]
    fn parse_customizable_keeps_exact_lines() {
        let raw = vec!["type_a".to_owned(), "".to_owned(), "type_b".to_owned()];
        assert_eq!(parse_customizable(raw), vec!["type_a", "type_b"]);
    }

    #[test]
    fn parse_securetty_strips_whitespace() {
        // `securetty_types` has no comment syntax — libselinux only
        // takes the first whitespace-separated token on each line and
        // drops the rest, regardless of what's in it. We test that
        // directly: the trailing word here is dropped because it
        // follows the first token, not because `#` means anything.
        let raw = vec![
            "  user_tty_t".to_owned(),
            "".to_owned(),
            "sysadm_tty_t   trailing_word_is_dropped".to_owned(),
            "   ".to_owned(),
        ];
        assert_eq!(parse_securetty(raw), vec!["user_tty_t", "sysadm_tty_t"],);
    }

    #[test]
    fn default_type_for_role_matches_first_hit() {
        let p = write_fixture(
            "default-type",
            "\n   \nuser_r:user_t\nstaff_r:staff_t\nuser_r:other_t\n",
        );
        let v = default_type_for_role_in(&p, "user_r").unwrap();
        assert_eq!(v.as_deref(), Some("user_t"));
        let v = default_type_for_role_in(&p, "staff_r").unwrap();
        assert_eq!(v.as_deref(), Some("staff_t"));
        let v = default_type_for_role_in(&p, "no_such_r").unwrap();
        assert_eq!(v, None);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn strip_cr_drops_only_trailing_cr() {
        assert_eq!(strip_cr("foo\r".to_owned()), "foo");
        assert_eq!(strip_cr("foo".to_owned()), "foo");
        assert_eq!(strip_cr("\r".to_owned()), "");
        // Only trailing — embedded \r is preserved (no policy file
        // uses one, but defensively we don't munge data we don't own).
        assert_eq!(strip_cr("a\rb".to_owned()), "a\rb");
    }

    #[test]
    fn default_type_for_role_handles_crlf_fixture() {
        let p = write_fixture("default-type-crlf", "user_r:user_t\r\nstaff_r:staff_t\r\n");
        let v = default_type_for_role_in(&p, "user_r").unwrap();
        assert_eq!(v.as_deref(), Some("user_t"));
        let v = default_type_for_role_in(&p, "staff_r").unwrap();
        assert_eq!(v.as_deref(), Some("staff_t"));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn context_for_media_handles_crlf_fixture() {
        let p = write_fixture(
            "media-crlf",
            "cdrom    system_u:object_r:removable_t:s0\r\n",
        );
        let v = context_for_media_in(&p, "cdrom").unwrap();
        // The trailing \r MUST be stripped — otherwise the resulting
        // SecurityContext carries garbage the kernel will reject.
        assert_eq!(
            v.as_ref().map(SecurityContext::raw),
            Some("system_u:object_r:removable_t:s0"),
        );
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn default_type_for_role_missing_file_is_none() {
        let v =
            default_type_for_role_in(Path::new("/nonexistent/rsguard/default_type"), "x").unwrap();
        assert_eq!(v, None);
    }

    #[test]
    fn context_for_media_parses_media_then_context() {
        let p = write_fixture(
            "media",
            "\n# matchmediacon has no comment syntax — this is just a non-matching line\n\
             cdrom    system_u:object_r:removable_t:s0\n\
             floppy   system_u:object_r:removable_t\n",
        );
        let v = context_for_media_in(&p, "cdrom").unwrap();
        assert_eq!(
            v.as_ref().map(SecurityContext::raw),
            Some("system_u:object_r:removable_t:s0"),
        );
        let v = context_for_media_in(&p, "floppy").unwrap();
        assert_eq!(
            v.as_ref().map(SecurityContext::raw),
            Some("system_u:object_r:removable_t"),
        );
        let v = context_for_media_in(&p, "dvd").unwrap();
        assert!(v.is_none());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn context_for_media_missing_file_is_none() {
        let v =
            context_for_media_in(Path::new("/nonexistent/rsguard/media_context"), "cdrom").unwrap();
        assert!(v.is_none());
    }

    #[test]
    fn parse_context_line_matches_role_type_prefix() {
        // A line whose leading token is "user_r:user_t" and matches.
        let partials = parse_context_line(
            "user_r:user_t  staff_r:staff_t sysadm_r:sysadm_t",
            "user_r",
            "user_t",
        )
        .expect("matches");
        assert_eq!(partials, vec!["staff_r:staff_t", "sysadm_r:sysadm_t"]);
    }

    /// `failsafe_line` keeps what `fgets(buf, 255)` plus the newline
    /// strip in libselinux's `get_failsafe_context` keep.
    #[test]
    fn failsafe_line_is_the_first_line_up_to_254_bytes() {
        assert_eq!(
            failsafe_line(b"sysadm_r:sysadm_t:s0\nignored\n"),
            Some("sysadm_r:sysadm_t:s0")
        );
        assert_eq!(failsafe_line(b"r:t:s0"), Some("r:t:s0"));
        // Only the newline goes; other whitespace stays, as in C.
        assert_eq!(failsafe_line(b"r:t:s0 \r\n"), Some("r:t:s0 \r"));
        assert_eq!(failsafe_line(b"\nr:t:s0\n"), Some(""));
        assert_eq!(failsafe_line(b""), None);
        let long = "a".repeat(300);
        assert_eq!(failsafe_line(long.as_bytes()), Some(&long[..254]));
        assert_eq!(failsafe_line(b"\xff\n"), None);
    }

    #[test]
    fn parse_context_line_ignores_blank_and_mismatch() {
        assert!(parse_context_line("", "u", "t").is_none());
        assert!(parse_context_line("   ", "u", "t").is_none());
        assert!(parse_context_line("foo_r:bar_t baz", "u", "t").is_none());
        // Missing colon in leading token.
        assert!(parse_context_line("foo_r staff_r:staff_t", "foo_r", "staff").is_none());
    }

    /// libselinux's `get_context_user` compares the role and the type of
    /// the first field only, and skips a line that has nothing after it.
    #[test]
    fn parse_context_line_reads_the_first_field_as_libselinux_does() {
        // A level in the first field, as Fedora's default_contexts has.
        let line = "system_r:sshd_t:s0\t\tuser_r:user_t:s0 staff_r:staff_t:s0";
        assert_eq!(
            parse_context_line(line, "system_r", "sshd_t").as_deref(),
            Some(["user_r:user_t:s0", "staff_r:staff_t:s0"].as_slice())
        );
        assert!(parse_context_line(line, "system_r", "sshd_t:s0").is_none());
        // Only a first field: skipped, so the next line can match.
        assert!(parse_context_line("system_r:sshd_t", "system_r", "sshd_t").is_none());
        // A first field followed by blanks matches with no partials.
        assert_eq!(
            parse_context_line("system_r:sshd_t ", "system_r", "sshd_t").as_deref(),
            Some([].as_slice())
        );
    }

    #[test]
    fn parse_context_line_with_leading_whitespace() {
        let partials = parse_context_line("\tuser_r:user_t  staff_r:staff_t", "user_r", "user_t");
        assert_eq!(partials.as_deref(), Some(["staff_r:staff_t"].as_slice()));
    }

    #[test]
    fn build_user_context_role_type_no_level() {
        let r = build_user_context("alice", "user_r:user_t", None);
        assert_eq!(r.as_deref(), Some("alice:user_r:user_t"));
    }

    #[test]
    fn build_user_context_adds_fromlevel_to_3tuple_partial() {
        let r = build_user_context("alice", "user_r:user_t", Some("s0"));
        assert_eq!(r.as_deref(), Some("alice:user_r:user_t:s0"));
    }

    #[test]
    fn build_user_context_overrides_partial_level() {
        // Partial already has a level (`s1`); fromlevel `s0` wins.
        let r = build_user_context("alice", "user_r:user_t:s1", Some("s0"));
        assert_eq!(r.as_deref(), Some("alice:user_r:user_t:s0"));
    }

    #[test]
    fn build_user_context_skips_partials_without_type() {
        assert!(build_user_context("alice", "lonely_role", None).is_none());
        assert!(build_user_context("alice", ":notype", None).is_none());
        assert!(build_user_context("alice", "role:", None).is_none());
    }

    #[test]
    fn build_user_context_fromlevel_empty_acts_as_none() {
        let r = build_user_context("alice", "user_r:user_t", Some(""));
        assert_eq!(r.as_deref(), Some("alice:user_r:user_t"));
    }
}
