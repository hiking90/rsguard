// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Compatibility layer for translating SELinux `file_contexts` patterns
//! (originally compiled with PCRE2) into patterns the Rust regex engines
//! can compile.
//!
//! The translation is conservative: ASCII-only + DOTALL semantics (`(?s-u)`), a
//! whole-key match (added by the DFA builder), and an upfront probe for PCRE2-only features
//! (`\\1` backreferences, `(?=)` lookaround, etc.) so the caller can fail
//! fast with a useful diagnostic instead of producing a silent mismatch.

use std::path::Path;

use crate::errors::*;

/// Translate a file_contexts regex string to a form compatible with
/// `regex-automata` (RE2-style).
///
/// - Forces ASCII semantics and DOTALL by prepending `(?s-u)`
///   (file_contexts paths are byte sequences, PCRE2 in libselinux runs
///   with NO_UTF, and libselinux sets `PCRE2_DOTALL` so `.` matches `\n`).
/// - Adds no anchors: the DFA builder places the whole parsed pattern
///   between start and end assertions, as libselinux 3.12 does.
/// - Returns an error if the pattern uses PCRE2-only features that the
///   RE2-style engines do not support (lookaround, backreferences,
///   possessive quantifiers, atomic and conditional groups).
pub(crate) fn compat_translate(pattern: &str, path: &Path, lineno: usize) -> Result<String> {
    detect_unsupported(pattern, path, lineno)?;

    // `(?s-u)`: enable DOTALL so `.` matches newline bytes, and disable
    // Unicode mode (paths are byte sequences). libselinux compiles every
    // file_contexts pattern with `PCRE2_DOTALL`, so omitting `s` here
    // would make `.` stop at a '\n' byte in a path and diverge.
    Ok(format!("(?s-u){pattern}"))
}

/// Scan the pattern for PCRE2-only features that RE2-style engines cannot
/// model. The scan is structurally aware: it tracks character-class
/// nesting (`[...]`) so the special meaning of `\\N`, `(?…)` etc. is
/// only enforced *outside* a class. Inside `[...]`, all of `(`, `?`,
/// `=`, `)` are literal and `\\1` is a numeric escape — none of which
/// is a PCRE-only feature.
fn detect_unsupported(pattern: &str, path: &Path, lineno: usize) -> Result<()> {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    let mut in_class = false;
    while i < bytes.len() {
        let b = bytes[i];
        // Inside a class, only `\` (skip next byte) and `]` (close
        // class) need special handling. Everything else is a literal
        // class member. `[` is *not* nestable in either PCRE or RE2.
        if in_class {
            match b {
                b'\\' if i + 1 < bytes.len() => i += 2,
                // A POSIX class (`[:alpha:]`, and `[.x.]`, `[=x=]`) ends
                // at its own `:]`, not at the bracket that closes the
                // enclosing class.
                b'[' if matches!(bytes.get(i + 1), Some(b':' | b'.' | b'=')) => {
                    let delim = bytes[i + 1];
                    let end = bytes[i + 2..]
                        .windows(2)
                        .position(|w| w[0] == delim && w[1] == b']');
                    i += end.map_or(1, |e| e + 4);
                }
                b']' => {
                    in_class = false;
                    i += 1;
                }
                _ => i += 1,
            }
            continue;
        }

        match b {
            b'\\' if i + 1 < bytes.len() => {
                let nxt = bytes[i + 1];
                if nxt.is_ascii_digit() && nxt != b'0' {
                    log::error!(
                        "{}:{} unsupported PCRE backreference \\{}",
                        path.display(),
                        lineno,
                        nxt as char,
                    );
                    return Err(Error::invalid_data("regex_compat: backreference"));
                }
                i += 2;
                // An escape with a braced argument (`\x{41}`, `\o{101}`,
                // `\p{L}`) ends at its `}`, which closes no repetition.
                if nxt.is_ascii_alphabetic() && bytes.get(i) == Some(&b'{') {
                    i += bytes[i..]
                        .iter()
                        .position(|&b| b == b'}')
                        .map_or(1, |e| e + 1);
                }
            }
            b'[' => {
                in_class = true;
                i += 1;
                // PCRE allows `[]…]` (the first `]` is literal when it
                // appears immediately after `[` or `[^`). Mirror that
                // so we don't prematurely exit the class.
                if i < bytes.len() && bytes[i] == b'^' {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b']' {
                    i += 1;
                }
            }
            b'(' if i + 2 < bytes.len() && bytes[i + 1] == b'?' => {
                let kind = bytes[i + 2];
                match kind {
                    b':' | b'!' | b'=' | b'<' | b'P' | b'#' | b'-' | b'i' | b'm' | b's' | b'x'
                    | b'U' => {
                        // Limited subset RE2 accepts: non-capture (?:), flag
                        // groups (?i)/(?-i), (?P<name>...) named captures.
                        // Reject lookaround (?=) / (?!) / (?<= / (?<! and
                        // atomic / conditional / branch-reset groups (?>),
                        // (?(cond), (?|, which RE2 cannot model.
                        let is_lookaround = matches!(kind, b'=' | b'!')
                            || (kind == b'<'
                                && i + 3 < bytes.len()
                                && matches!(bytes[i + 3], b'=' | b'!'));
                        if is_lookaround {
                            log::error!(
                                "{}:{} unsupported PCRE lookaround group",
                                path.display(),
                                lineno,
                            );
                            return Err(Error::invalid_data("regex_compat: lookaround"));
                        }
                        i += 3;
                    }
                    b'>' => {
                        log::error!(
                            "{}:{} unsupported PCRE atomic group (?>...)",
                            path.display(),
                            lineno,
                        );
                        return Err(Error::invalid_data("regex_compat: atomic-group"));
                    }
                    b'(' => {
                        log::error!(
                            "{}:{} unsupported PCRE conditional group (?(",
                            path.display(),
                            lineno,
                        );
                        return Err(Error::invalid_data("regex_compat: conditional"));
                    }
                    _ => i += 3,
                }
            }
            // A `+` right after a quantifier makes it possessive in
            // PCRE2. regex-syntax reads `x++` as `(x+)+` instead, which
            // matches where PCRE2 does not (`/a/x++x` matches `/a/xx`).
            b'*' | b'+' | b'?' if bytes.get(i + 1) == Some(&b'+') => {
                return Err(possessive(path, lineno));
            }
            b'{' => match counted_repetition_end(&bytes[i..]) {
                Some(len) if bytes.get(i + len) == Some(&b'+') => {
                    return Err(possessive(path, lineno));
                }
                Some(len) => i += len,
                None => i += 1,
            },
            _ => i += 1,
        }
    }
    Ok(())
}

fn possessive(path: &Path, lineno: usize) -> Error {
    log::error!(
        "{}:{} unsupported PCRE possessive quantifier",
        path.display(),
        lineno,
    );
    Error::invalid_data("regex_compat: possessive quantifier")
}

/// The length of the counted repetition (`{n}`, `{n,}`, `{n,m}` or
/// PCRE2 10.43's `{,m}`) at the start of `bytes`, or `None` when the `{`
/// starts no such repetition and PCRE2 takes it as a literal.
fn counted_repetition_end(bytes: &[u8]) -> Option<usize> {
    let digits = |from: usize| {
        bytes[from..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count()
    };
    let min = digits(1);
    let mut end = 1 + min;
    if bytes.get(end) == Some(&b',') {
        let max = digits(end + 1);
        if min == 0 && max == 0 {
            return None;
        }
        end += 1 + max;
    } else if min == 0 {
        return None;
    }
    (bytes.get(end) == Some(&b'}')).then_some(end + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_only() {
        let t = compat_translate("/bin/.*", Path::new("test"), 1).unwrap();
        assert_eq!(t, "(?s-u)/bin/.*");
    }

    #[test]
    fn explicit_anchors_are_kept() {
        let t = compat_translate("^/bin/.*$", Path::new("test"), 1).unwrap();
        assert_eq!(t, "(?s-u)^/bin/.*$");
    }

    #[test]
    fn rejects_backreference() {
        assert!(compat_translate(r"(foo)\1", Path::new("test"), 1).is_err());
    }

    #[test]
    fn rejects_lookahead() {
        assert!(compat_translate("(?=foo)bar", Path::new("test"), 1).is_err());
    }

    #[test]
    fn accepts_noncapture() {
        let t = compat_translate("(?:foo|bar)", Path::new("test"), 1).unwrap();
        assert_eq!(t, "(?s-u)(?:foo|bar)");
    }

    #[test]
    fn accepts_flag_group() {
        assert!(compat_translate("(?i)foo", Path::new("test"), 1).is_ok());
    }

    #[test]
    fn accepts_named_capture() {
        assert!(compat_translate("(?P<n>x)", Path::new("test"), 1).is_ok());
    }

    #[test]
    fn class_member_is_not_a_backreference() {
        // `\1` inside a class is a literal/octal escape, not a
        // backreference. The class-aware scanner must accept it.
        assert!(compat_translate(r"[\1]foo", Path::new("test"), 1).is_ok());
    }

    #[test]
    fn class_member_is_not_a_lookaround() {
        // `(?=)` inside a class is just literal `(`, `?`, `=`, `)`.
        assert!(compat_translate(r"[(?=)]foo", Path::new("test"), 1).is_ok());
    }

    #[test]
    fn class_first_close_bracket_is_literal() {
        // `[]abc]` matches `]`, `a`, `b`, or `c` — the first `]`
        // immediately after `[` is a literal class member, not the
        // class terminator. The scanner must not exit the class until
        // the second `]`.
        assert!(compat_translate(r"[]abc]", Path::new("test"), 1).is_ok());
    }

    #[test]
    fn rejects_possessive_quantifiers() {
        for p in [
            r"/a/x*+",
            r"/a/x++x",
            r"/a/x?+",
            r"/a/x{2}+",
            r"/a/x{2,}+",
            r"/a/\d++",
        ] {
            assert!(compat_translate(p, Path::new("test"), 1).is_err(), "{p}");
        }
    }

    #[test]
    fn accepts_plus_that_is_not_possessive() {
        // A lazy quantifier, an escaped `+`, a `+` in a class, a `+`
        // after a `}` that ends no counted repetition (a literal `}`, a
        // braced escape), and `++` inside a class after a POSIX class.
        for p in [
            r"/a/x+?",
            r"/a/\++",
            r"/a/[+]+",
            r"/a/x}+",
            r"/a/x{,}+",
            r"/a/x{a}+",
            r"/a/\x{41}+",
            r"/a/\p{L}+",
            r"/a/[[:alpha:]++]",
        ] {
            assert!(compat_translate(p, Path::new("test"), 1).is_ok(), "{p}");
        }
    }

    #[test]
    fn still_rejects_real_backreference_outside_class() {
        assert!(compat_translate(r"(foo)bar\1", Path::new("test"), 1).is_err());
    }
}
