// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Bits shared between the v5 (flat, little-endian) and v6 (tree,
//! big-endian) compiled `file_contexts.bin` readers
//! ([`crate::fcontext_bin_v5`] and [`crate::fcontext_bin`]). The
//! format-agnostic pieces live here — the magic constant and the
//! length-prefixed NUL-terminated string reader. Each reader keeps its
//! own length framing (u32 LE vs u16 BE) and on-disk layout logic and
//! consumes the length itself, then hands the body length to
//! [`read_nul_terminated_field`].

use std::ffi::CStr;

use crate::bytes::Bytes;
use crate::errors::*;

/// libselinux compiled-fcontext magic. Identical 32-bit value for every
/// version; the v1–v5 writer emits it in host (little-endian on rsguard's
/// targets) order while the v6 writer uses `htobe32`, so each parser reads
/// it in its own byte order.
pub(crate) const SELINUX_MAGIC_COMPILED_FCONTEXT: u32 = 0xf97c_ff8a;

/// Read a length-prefixed-with-trailing-NUL string field, the shape that
/// pervades both the v5 and v6 `file_contexts.bin` formats. The caller has
/// already consumed the length framing (u32 LE for v5, u16 BE for v6) and
/// passes the body length in `len`. [`CStr::from_bytes_with_nul`] enforces
/// exactly one terminating NUL with no interior NUL — and, since an empty
/// slice has no terminator, rejects a zero-length body too — after which
/// UTF-8 is validated.
///
/// `reject_leading_nul` additionally rejects an otherwise-valid body that
/// is just a lone NUL (an empty string). The v6 reader requires this; v5
/// has no such rule. `what` labels every error for diagnostics.
pub(crate) fn read_nul_terminated_field(
    r: &mut Bytes<'_>,
    len: usize,
    reject_leading_nul: bool,
    what: &'static str,
) -> Result<String> {
    let bytes = r.read_bytes(len)?;
    if reject_leading_nul && bytes.first() == Some(&0) {
        return Err(Error::invalid_data(what));
    }
    let c = CStr::from_bytes_with_nul(bytes).map_err(|_| Error::invalid_data(what))?;
    Ok(c.to_str().map_err(|e| Error::not_utf8(what, e))?.to_owned())
}

/// Resolve a 1-based context id against the shared sid table. libselinux
/// reserves id 0 and `UINT32_MAX` as sentinels, so both are rejected along
/// with any id past the table end; a valid id maps to `sidtab[id - 1]`.
/// Generic over the entry type so the v6 reader (`String`) and the
/// `.bin.ra` reader (`Cow<str>`, which clones cheaply for mmap-borrowed
/// entries) share one bounds-check. `what` labels the error for
/// diagnostics.
pub(crate) fn lookup_sid<T: Clone>(sidtab: &[T], id: u32, what: &'static str) -> Result<T> {
    if id == 0 || id == u32::MAX || (id as usize) > sidtab.len() {
        return Err(Error::invalid_data(what));
    }
    Ok(sidtab[(id - 1) as usize].clone())
}
