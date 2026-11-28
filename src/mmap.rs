// Copyright 2025 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::c_void;
use std::fs::File;

use crate::errors::*;

pub(crate) struct Mmap {
    ptr: *mut u8,
    len: usize,
}

// Mmap maps a read-only file with `PROT_READ | MAP_PRIVATE`. The
// underlying pointer is never mutated through this handle (callers
// only borrow `&[u8]` via `as_slice`) and the kernel guarantees the
// pages are stable for the lifetime of the mapping. Owning the
// pointer in a thread-safe wrapper is sound under those rules.
unsafe impl Send for Mmap {}
unsafe impl Sync for Mmap {}

impl Mmap {
    pub(crate) fn new(file: &File, len: usize) -> Result<Self> {
        // Check for empty file
        if len == 0 {
            return Err(Error::invalid_data("Cannot mmap empty file"));
        }

        let ptr = unsafe {
            let ptr = rustix::mm::mmap(
                std::ptr::null_mut(),
                len,
                rustix::mm::ProtFlags::READ,
                rustix::mm::MapFlags::PRIVATE,
                file,
                0,
            );

            match ptr {
                Ok(p) => p as *mut u8,
                Err(e) => {
                    log::error!("Failed to mmap file (fd: {:?}, len: {}): {}", file, len, e);
                    return Err(Error::from_errno("Mmap::new", e));
                }
            }
        };

        Ok(Self { ptr, len })
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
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
        // SAFETY: ptr / len come from a successful mmap call. munmap
        // can fail (EINVAL on a mangled handle, but that would
        // require external state corruption); we log and continue
        // rather than panic — double-panic in drop becomes abort and
        // would mask the real fault.
        unsafe {
            if let Err(e) = rustix::mm::munmap(self.ptr as *mut c_void, self.len) {
                log::error!("Mmap::drop: munmap failed: {}", e);
            }
        }
    }
}
