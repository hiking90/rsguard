// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Lines and fields of the policy's text files, split as libselinux's C
//! readers split them: on bytes, with `isspace` in the C locale, and
//! with a line ending at its first NUL as a C string does.
//!
//! The readers compare these bytes with `&str` keys, so a line that is
//! not UTF-8 matches nothing, and only the fields a reader returns need
//! to be UTF-8.

use crate::errors::*;

/// `isspace` in the C locale: space, `\t`, `\n`, `\v`, `\f` and `\r`.
/// Unlike [`u8::is_ascii_whitespace`] it includes `\v`.
pub(crate) fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// The lines of `data` without their `\n`, each cut at its first NUL.
/// Nothing else is removed: a `\r` before the `\n` stays, as it does
/// after libselinux's `fgets` or `getline` and newline strip.
pub(crate) fn c_lines(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    data.split(|&b| b == b'\n')
        .map(|line| line.split(|&b| b == 0).next().unwrap_or_default())
}

/// `s` without its leading [`is_c_space`] bytes.
pub(crate) fn trim_start(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|&&b| is_c_space(b)).count();
    &s[n..]
}

/// `s` without its leading and trailing [`is_c_space`] bytes.
pub(crate) fn trim(s: &[u8]) -> &[u8] {
    let s = trim_start(s);
    let n = s.iter().rev().take_while(|&&b| is_c_space(b)).count();
    &s[..s.len() - n]
}

/// `s` split at its first [`is_c_space`] byte: the token before it and
/// the rest from it on (empty when there is none).
pub(crate) fn split_token(s: &[u8]) -> (&[u8], &[u8]) {
    let end = s.iter().position(|&b| is_c_space(b)).unwrap_or(s.len());
    s.split_at(end)
}

/// The non-empty runs of `s` between [`is_c_space`] bytes.
pub(crate) fn fields(s: &[u8]) -> impl Iterator<Item = &[u8]> {
    s.split(|&b| is_c_space(b)).filter(|f| !f.is_empty())
}

/// `s` without its trailing NUL bytes: a context the kernel hands back
/// from selinuxfs, an xattr or `SO_PEERSEC` ends in one.
pub(crate) fn trim_trailing_nuls(s: &[u8]) -> &[u8] {
    let end = s.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    &s[..end]
}

/// `bytes` as UTF-8, or an invalid-data error naming `what`. For a field
/// that a reader returns: libselinux hands back any bytes, a `String`
/// cannot hold them.
#[track_caller]
pub(crate) fn utf8<'a>(bytes: &'a [u8], what: &'static str) -> Result<&'a str> {
    std::str::from_utf8(bytes).map_err(|e| Error::not_utf8(what, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_as_c_does() {
        let lines: Vec<&[u8]> = c_lines(b"a\r\nb\0c\n\nd").collect();
        assert_eq!(lines, [&b"a\r"[..], b"b", b"", b"d"]);
        assert_eq!(trim_start(b" \t\x0b\x0cx y"), b"x y");
        // U+3000 is not C whitespace.
        assert_eq!(trim_start("\u{3000}x".as_bytes()), "\u{3000}x".as_bytes());
        assert_eq!(trim(b"\x0b a b\r\n\x0c"), b"a b");
        assert_eq!(trim(b" \t "), b"");
        assert_eq!(trim("x\u{a0}".as_bytes()), "x\u{a0}".as_bytes());
        assert_eq!(split_token(b"ab\tc d"), (&b"ab"[..], &b"\tc d"[..]));
        assert_eq!(split_token(b"ab"), (&b"ab"[..], &b""[..]));
        let f: Vec<&[u8]> = fields(b" a\x0bb  c\r").collect();
        assert_eq!(f, [&b"a"[..], b"b", b"c"]);
        assert_eq!(trim_trailing_nuls(b"a\0b\0\0"), b"a\0b");
        assert_eq!(trim_trailing_nuls(b"\0\0"), b"");
    }
}
