// Copyright 2025 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::c_void;
use std::fs::File;
use std::ptr::NonNull;

use crate::errors::*;

/// A read-only, `MAP_PRIVATE` mapping of a whole file.
///
/// `MAP_PRIVATE` copies a page only when this process writes to it,
/// which it never does, so the pages follow in-place writes to the
/// file, and touching a page past the end of a truncated file raises
/// `SIGBUS`. The `&[u8]` this hands out therefore relies on the file
/// being replaced by rename, never rewritten or truncated in place.
/// rsguard maps two kinds of file. A `file_contexts` input that starts
/// with the compiled magic (v6, or v5 on a little-endian host), whatever
/// its name, is mapped for the parse; libselinux maps v6 the same way
/// and refuses v5. Text inputs are read into memory instead, as
/// libselinux reads them through stdio. rsguard's own
/// `.bin.ra` archives stay mapped for the `LabelFile`'s lifetime (the
/// `Arc<Mmap>` on `mmap_regions`, with slices laundered through
/// `launder_static`); libselinux has no such format, so that reliance
/// is rsguard's alone.
pub(crate) struct Mmap {
    ptr: NonNull<u8>,
    len: usize,
}

// Mmap owns a `PROT_READ` mapping and never writes through `ptr`;
// callers only borrow `&[u8]` via `as_slice`. Nothing in it is tied to
// the creating thread, so moving or sharing the handle is sound. Page
// stability is a separate reliance, stated on the type.
unsafe impl Send for Mmap {}
unsafe impl Sync for Mmap {}

impl Mmap {
    /// Map all of `file`, `None` when it is empty (`mmap` refuses a zero
    /// length). `path` names the file in errors.
    ///
    /// The length is what `fstat` reports for this open file, not a
    /// size the caller found earlier: a file replaced in between (an
    /// atomic rename) may be shorter, and a page past its end raises
    /// `SIGBUS` when read. libselinux 3.12 sizes its mapping the same
    /// way (b351eaf6).
    pub(crate) fn new(file: &File, path: &std::path::Path) -> Result<Option<Self>> {
        let size = file
            .metadata()
            .map_err(|e| Error::from_io_path("fstat", path, e))?
            .len();
        if size == 0 {
            return Ok(None);
        }
        // `as_slice` builds a slice of `len` bytes, which may not exceed
        // `isize::MAX`; on a 32-bit target a file can.
        let len = usize::try_from(size)
            .ok()
            .filter(|&len| len <= isize::MAX as usize)
            .ok_or_else(|| Error::invalid_data("Cannot mmap a file larger than isize::MAX"))?;

        // SAFETY: with a null hint and no MAP_FIXED the kernel picks an
        // address that overlaps no existing Rust memory. The `&[u8]`
        // that `as_slice` (and `launder_static` on top of it) hands out
        // needs the file not to change in place, the reliance stated on
        // the type. `Drop` unmaps exactly `len` bytes.
        let mapped = unsafe {
            rustix::mm::mmap(
                std::ptr::null_mut(),
                len,
                rustix::mm::ProtFlags::READ,
                rustix::mm::MapFlags::PRIVATE,
                file,
                0,
            )
        };
        let raw = match mapped {
            Ok(p) => p.cast::<u8>(),
            Err(e) => {
                log::error!("Failed to mmap file (fd: {:?}, len: {}): {}", file, len, e);
                return Err(Error::from_errno("Mmap::new", e));
            }
        };
        let ptr = NonNull::new(raw).ok_or_else(|| Error::invalid_data("mmap returned null"))?;

        Ok(Some(Self { ptr, len }))
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` is the non-null start of the mapping `new` made,
        // and its `len` bytes (1..=isize::MAX, checked there) all lie in
        // the file, whose size `new` took from `fstat`. The slice borrows
        // `&self`, so it ends before `Drop` unmaps, and its bytes stay
        // fixed under the reliance stated on the type.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

/// Launder a slice borrow to `'static`.
///
/// Used by the `.bin.ra` reader to graft slices that live inside an
/// `Arc<Mmap>` into types whose fields are typed `Cow<'static, …>`.
///
/// # Safety
///
/// `bytes` must remain valid for as long as any reference derived from
/// the returned slice is reachable. In rsguard this is guaranteed by
/// keeping the `Arc<Mmap>` storage in the *same* struct as the laundered
/// slices, **declared after** every field that borrows into it — Rust's
/// declaration-order drop semantics then tear the borrow down first.
///
/// This helper exists so the `unsafe { transmute }` appears in exactly
/// one place (here) — every caller site borrows the same SAFETY
/// invariant from this docstring rather than re-documenting it inline.
#[inline]
pub(crate) unsafe fn launder_static<'a>(bytes: &'a [u8]) -> &'static [u8] {
    // SAFETY: see function-level contract above.
    unsafe { std::mem::transmute::<&'a [u8], &'static [u8]>(bytes) }
}

impl Drop for Mmap {
    fn drop(&mut self) {
        // SAFETY: ptr / len come from a successful mmap call, and no
        // reference into the mapping outlives `self`: `as_slice`
        // borrows `&self`, and laundered slices are dropped before the
        // `Arc<Mmap>` per `launder_static`'s contract. munmap
        // can fail (EINVAL on a mangled handle, but that would
        // require external state corruption); we log and continue
        // rather than panic — double-panic in drop becomes abort and
        // would mask the real fault.
        let unmapped = unsafe { rustix::mm::munmap(self.ptr.as_ptr().cast::<c_void>(), self.len) };
        if let Err(e) = unmapped {
            log::error!("Mmap::drop: munmap failed: {}", e);
        }
    }
}
