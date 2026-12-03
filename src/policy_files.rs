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

use std::io;
use std::sync::{Arc, RwLock};

use crate::config::{FilePathIndex, PolicyRoot};
use crate::errors::*;
use crate::text;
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
/// [`crate::avc::Avc::sync_kernel_state`] so a `semodule -B` / policy
/// reload re-reads the on-disk files on the next lookup.
pub(crate) fn invalidate_caches() {
    if let Ok(mut g) = caches().customizable.write() {
        *g = None;
    }
    if let Ok(mut g) = caches().securetty.write() {
        *g = None;
    }
}

/// The bytes of `root`'s file `idx`, found through the configuration
/// roots as libselinux 3.12's `selinux_policy_fopen` finds it (see
/// [`PolicyRoot::open`]). A file no root has collapses to `Ok(None)` —
/// the "policy ships no such file, treat as empty" fallback. Other IO
/// errors propagate.
///
/// The readers below take the bytes apart as libselinux does (see
/// [`crate::text`]): only a `\n` ends a line, so a `\r` before it stays
/// part of the line, as after libselinux's newline strip.
fn read_optional(root: &PolicyRoot, idx: FilePathIndex) -> Result<Option<Vec<u8>>> {
    root.read_optional(root.path(idx))
}

/// Parse `customizable_types`: each line whole, as libselinux's
/// `customizable_init` keeps it. A line that is not UTF-8 cannot equal
/// a type name and is left out.
fn parse_customizable(data: &[u8]) -> Vec<String> {
    text::c_lines(data)
        .filter(|l| !l.is_empty())
        .filter_map(|l| std::str::from_utf8(l).ok().map(str::to_owned))
        .collect()
}

/// Parse `securetty_types`: the first token of each line that has
/// one, as `selinux_check_securetty_context` compares it.
fn parse_securetty(data: &[u8]) -> Vec<String> {
    text::c_lines(data)
        .map(|l| text::split_token(text::trim_start(l)).0)
        .filter(|t| !t.is_empty())
        .filter_map(|t| std::str::from_utf8(t).ok().map(str::to_owned))
        .collect()
}

fn customizable_list(root: &PolicyRoot) -> Result<Arc<Vec<String>>> {
    if let Ok(g) = caches().customizable.read() {
        if let Some(list) = g.as_ref() {
            return Ok(Arc::clone(list));
        }
    }
    let list = Arc::new(
        read_optional(root, FilePathIndex::CustomizableTypes)?
            .map_or_else(Vec::new, |d| parse_customizable(&d)),
    );
    if let Ok(mut g) = caches().customizable.write() {
        *g = Some(Arc::clone(&list));
    }
    Ok(list)
}

fn securetty_list(root: &PolicyRoot) -> Result<Arc<Vec<String>>> {
    if let Ok(g) = caches().securetty.read() {
        if let Some(list) = g.as_ref() {
            return Ok(Arc::clone(list));
        }
    }
    let list = Arc::new(
        read_optional(root, FilePathIndex::SecurettyTypes)?
            .map_or_else(Vec::new, |d| parse_securetty(&d)),
    );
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
    if std::ptr::eq(root, PolicyRoot::system()) {
        return customizable_list(root);
    }
    Ok(Arc::new(
        read_optional(root, FilePathIndex::CustomizableTypes)?
            .map_or_else(Vec::new, |d| parse_customizable(&d)),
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
    if std::ptr::eq(root, PolicyRoot::system()) {
        return securetty_list(root);
    }
    Ok(Arc::new(
        read_optional(root, FilePathIndex::SecurettyTypes)?
            .map_or_else(Vec::new, |d| parse_securetty(&d)),
    ))
}

/// Resolve a default type for `role` from the policy's `default_type`
/// file. Returns `Ok(None)` when the file is missing or has no match —
/// libselinux returns `-1` in the latter case, but the selinux crate
/// surfaces it as the no-match variant.
///
/// Equivalent to libselinux's `get_default_type`.
pub fn default_type_for_role(role: &str) -> Result<Option<String>> {
    default_type_for_role_in(PolicyRoot::system(), role)
}

pub(crate) fn default_type_for_role_in(root: &PolicyRoot, role: &str) -> Result<Option<String>> {
    match read_optional(root, FilePathIndex::DefaultType)? {
        Some(data) => find_default_type(&data, role),
        None => Ok(None),
    }
}

/// The type of the first `<role>:` line of a `default_type` file.
fn find_default_type(data: &[u8], role: &str) -> Result<Option<String>> {
    for line in text::c_lines(data) {
        // The rest of the first `<role>:` line, trailing blanks and all,
        // as `find_default_type` copies it.
        let start = text::trim_start(line);
        if let Some(rest) = start.strip_prefix(role.as_bytes()) {
            if let Some(ty) = rest.strip_prefix(b":") {
                return Ok(Some(text::utf8(ty, "default_type")?.to_owned()));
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
    context_for_media_in(PolicyRoot::system(), media)
}

pub(crate) fn context_for_media_in(
    root: &PolicyRoot,
    media: &str,
) -> Result<Option<SecurityContext>> {
    match read_optional(root, FilePathIndex::MediaContexts)? {
        Some(data) => find_media_context(&data, media),
        None => Ok(None),
    }
}

/// The context of the first `<media>` line of a `media` file.
fn find_media_context(data: &[u8], media: &str) -> Result<Option<SecurityContext>> {
    for line in text::c_lines(data) {
        // The first token is the media name; a line with nothing after
        // it is skipped, as in `matchmediacon`.
        let (key, rest) = text::split_token(text::trim_start(line));
        if key.is_empty() || rest.is_empty() || key != media.as_bytes() {
            continue;
        }
        let ctx = text::trim_start(rest);
        if ctx.is_empty() {
            return Ok(None);
        }
        // The on-disk form is raw — let SecurityContext materialize
        // the trans form on demand.
        let ctx = text::utf8(ctx, "context_for_media")?;
        return Ok(Some(SecurityContext::from_raw(ctx)));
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
    line: &'a [u8],
    fromrole: &str,
    fromtype: &str,
) -> Option<Vec<&'a [u8]>> {
    // libselinux skips a line with nothing after its first token.
    let (first, rest) = text::split_token(text::trim_start(line));
    if first.is_empty() || rest.is_empty() {
        return None;
    }
    // The role runs to the first ':' and the type from there to the
    // next ':', so a level in the first field (`system_r:sshd_t:s0`, as
    // MLS policies write it) is not compared.
    let colon = first.iter().position(|&b| b == b':')?;
    let (linerole, after) = (&first[..colon], &first[colon + 1..]);
    let linetype = after.split(|&b| b == b':').next().unwrap_or(after);
    if linerole != fromrole.as_bytes() || linetype != fromtype.as_bytes() {
        return None;
    }
    Some(text::fields(rest).collect())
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
/// Scans `data` for the first line whose leading token matches
/// `<fromrole>:<fromtype>`, then for each remaining whitespace-
/// separated partial context on that same line:
/// 1. Builds the full context via [`build_user_context`].
/// 2. Skips it if it's already in `reachable` (libselinux dedups).
/// 3. Validates it via `Selinux::check_context_raw` and appends on
///    success.
///
/// `data` is the file's bytes; the caller reads it, and a missing file
/// is skipped as libselinux silently moves on. Each file's first match
/// wins — subsequent lines in the same file are *not* inspected.
/// Mirrors libselinux's `get_context_user` exactly.
pub(crate) fn process_ordered_context_file(
    data: &[u8],
    fromrole: &str,
    fromtype: &str,
    fromlevel: Option<&str>,
    linux_user: &str,
    selinux: &crate::init::Selinux,
    reachable: &mut Vec<String>,
) {
    for line in text::c_lines(data) {
        let Some(partials) = parse_context_line(line, fromrole, fromtype) else {
            continue;
        };
        for partial in partials {
            // A partial that is not UTF-8 names nothing the policy
            // defines; libselinux's `security_check_context` rejects it.
            let Ok(partial) = std::str::from_utf8(partial) else {
                continue;
            };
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
    root: &PolicyRoot,
    user: &str,
    level: Option<&str>,
    selinux: &crate::init::Selinux,
) -> Result<String> {
    let path = root.path(FilePathIndex::FailsafeContext);
    let data = root.read_optional(path)?.ok_or_else(|| {
        Error::from_io_path("failsafe_context", path, io::ErrorKind::NotFound.into())
    })?;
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
    use std::path::Path;

    /// [`super::parse_context_line`] on a `&str` line, for the tests.
    fn parse_context_line<'a>(line: &'a str, role: &str, ty: &str) -> Option<Vec<&'a str>> {
        let partials = super::parse_context_line(line.as_bytes(), role, ty)?;
        Some(
            partials
                .into_iter()
                .map(|p| std::str::from_utf8(p).unwrap())
                .collect(),
        )
    }

    fn write_fixture(tag: &str, contents: impl AsRef<[u8]>) -> std::path::PathBuf {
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
        f.write_all(contents.as_ref()).expect("write fixture");
        path
    }

    /// [`find_default_type`] on the bytes of `path`.
    fn default_type_at(path: &Path, role: &str) -> Result<Option<String>> {
        find_default_type(&std::fs::read(path).unwrap(), role)
    }

    /// [`find_media_context`] on the bytes of `path`.
    fn media_context_at(path: &Path, media: &str) -> Result<Option<SecurityContext>> {
        find_media_context(&std::fs::read(path).unwrap(), media)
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
    fn parse_customizable_keeps_exact_lines() {
        // Each line whole, `\r` and blanks included, as
        // `customizable_init` keeps it; one that is not UTF-8, or the
        // part of a line after a NUL, cannot be a type name.
        let data = b"type_a\n\ntype_b\r\n type_c\n\xff_t\ntype_d\0x\n";
        assert_eq!(
            parse_customizable(data),
            vec!["type_a", "type_b\r", " type_c", "type_d"]
        );
    }

    #[test]
    fn parse_securetty_strips_whitespace() {
        // `securetty_types` has no comment syntax — libselinux only
        // takes the first whitespace-separated token on each line and
        // drops the rest, regardless of what's in it. We test that
        // directly: the trailing word here is dropped because it
        // follows the first token, not because `#` means anything.
        // Whitespace is C `isspace` (`\v`, `\r` yes, U+3000 no).
        let mut data = b"  user_tty_t\n\nsysadm_tty_t   trailing_word_is_dropped\n   \n".to_vec();
        data.extend_from_slice(b"\x0bvt_t\x0b\r\n\xff_t\n");
        data.extend_from_slice("a\u{3000}b_t\n".as_bytes());
        assert_eq!(
            parse_securetty(&data),
            vec!["user_tty_t", "sysadm_tty_t", "vt_t", "a\u{3000}b_t"],
        );
    }

    #[test]
    fn default_type_for_role_matches_first_hit() {
        let p = write_fixture(
            "default-type",
            "\n   \nuser_r:user_t\nstaff_r:staff_t\nuser_r:other_t\n",
        );
        let v = default_type_at(&p, "user_r").unwrap();
        assert_eq!(v.as_deref(), Some("user_t"));
        let v = default_type_at(&p, "staff_r").unwrap();
        assert_eq!(v.as_deref(), Some("staff_t"));
        let v = default_type_at(&p, "no_such_r").unwrap();
        assert_eq!(v, None);
        let _ = std::fs::remove_file(&p);
    }

    /// Only the `\n` ends a line, as after libselinux's newline strip: a
    /// CRLF file keeps the `\r` in the type, as `get_default_type`
    /// returns it.
    #[test]
    fn default_type_for_role_keeps_a_cr_as_libselinux_does() {
        let p = write_fixture("default-type-crlf", "user_r:user_t\r\nstaff_r:staff_t\r\n");
        let v = default_type_at(&p, "user_r").unwrap();
        assert_eq!(v.as_deref(), Some("user_t\r"));
        let _ = std::fs::remove_file(&p);
    }

    /// A line that is not UTF-8 is skipped as a non-match; a matched
    /// type that is not UTF-8 is an error. `\v` is C whitespace.
    #[test]
    fn default_type_for_role_reads_bytes() {
        let p = write_fixture("default-type-bytes", b"\xff_r:x_t\n\x0buser_r:user_t\n");
        let v = default_type_at(&p, "user_r").unwrap();
        assert_eq!(v.as_deref(), Some("user_t"));
        let _ = std::fs::remove_file(&p);
        let p = write_fixture("default-type-bad", b"user_r:\xff_t\n");
        assert!(default_type_at(&p, "user_r").is_err());
        let _ = std::fs::remove_file(&p);
    }

    /// The context runs to the end of the line, so a CRLF file keeps the
    /// `\r` in it, as `matchmediacon` does.
    #[test]
    fn context_for_media_keeps_a_cr_as_libselinux_does() {
        let p = write_fixture(
            "media-crlf",
            "cdrom    system_u:object_r:removable_t:s0\r\n",
        );
        let v = media_context_at(&p, "cdrom").unwrap();
        assert_eq!(
            v.as_ref().map(SecurityContext::raw),
            Some("system_u:object_r:removable_t:s0\r"),
        );
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn context_for_media_reads_bytes() {
        let mut body = b"\xff x\n".to_vec();
        body.extend_from_slice("cd\u{3000}rom u:r:a_t\ncdrom\x0bu:r:b_t\0junk\n".as_bytes());
        let p = write_fixture("media-bytes", body);
        let v = media_context_at(&p, "cdrom").unwrap();
        assert_eq!(v.as_ref().map(SecurityContext::raw), Some("u:r:b_t"));
        let v = media_context_at(&p, "cd\u{3000}rom").unwrap();
        assert_eq!(v.as_ref().map(SecurityContext::raw), Some("u:r:a_t"));
        let _ = std::fs::remove_file(&p);
        let p = write_fixture("media-bad", b"cdrom u:r:\xff_t\n");
        assert!(media_context_at(&p, "cdrom").is_err());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn default_type_for_role_missing_file_is_none() {
        let root = PolicyRoot::at("/nonexistent/rsguard/targeted").unwrap();
        let v = default_type_for_role_in(&root, "x").unwrap();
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
        let v = media_context_at(&p, "cdrom").unwrap();
        assert_eq!(
            v.as_ref().map(SecurityContext::raw),
            Some("system_u:object_r:removable_t:s0"),
        );
        let v = media_context_at(&p, "floppy").unwrap();
        assert_eq!(
            v.as_ref().map(SecurityContext::raw),
            Some("system_u:object_r:removable_t"),
        );
        let v = media_context_at(&p, "dvd").unwrap();
        assert!(v.is_none());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn context_for_media_missing_file_is_none() {
        let root = PolicyRoot::at("/nonexistent/rsguard/targeted").unwrap();
        let v = context_for_media_in(&root, "cdrom").unwrap();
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

    /// The line is bytes split on C `isspace`: a first field that is not
    /// UTF-8 cannot match, and partials come back as they are.
    #[test]
    fn parse_context_line_reads_bytes() {
        assert!(super::parse_context_line(b"\xffr:t a_r:a_t", "r", "t").is_none());
        let p = super::parse_context_line(b"r:t\x0ba_r:a_t \xff_r:b_t\r", "r", "t").unwrap();
        assert_eq!(p, [&b"a_r:a_t"[..], b"\xff_r:b_t"]);
        // U+3000 does not end the first field, so nothing follows it.
        assert!(parse_context_line("r:t\u{3000}a_r:a_t", "r", "t").is_none());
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
