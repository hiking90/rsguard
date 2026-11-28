// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Socket peer SELinux context — `getpeercon` equivalent.
//!
//! When two processes communicate over a Unix-domain socket (or any
//! socket family the LSM tracks), the kernel records the SELinux label
//! of each peer. A daemon that accepts a connection can read the
//! client's label by querying `SO_PEERSEC` on the connected socket;
//! the client can do the same for the server. This module wraps that
//! `getsockopt(SOL_SOCKET, SO_PEERSEC, …)` call.
//!
//! Equivalent libselinux function: `getpeercon` / `getpeercon_raw`.
//!
//! ## Buffer sizing
//!
//! Like other SELinux context xattrs, the kernel doesn't pre-disclose
//! how long the answer will be. We start at 256 bytes (covers every
//! refpolicy / targeted-policy context observed in the wild) and grow
//! up to 64 KiB on `ERANGE`, matching the upper bound used by xattr
//! reads in [`crate::xattr`].

use std::os::fd::{AsRawFd, BorrowedFd};

use crate::context::SecurityContext;
use crate::errors::*;

/// `SO_PEERSEC` from `<asm-generic/socket.h>`. The libc crate does not
/// re-export this constant on Linux (only Redox has it), so we define
/// the value directly. It has been `31` on every Linux arch since the
/// option was introduced in 2.6.4 (2004).
const SO_PEERSEC: libc::c_int = 31;

const INITIAL_BUF: usize = 256;
const MAX_BUF: usize = 64 * 1024;

/// Get the SELinux context of the peer connected through `fd`.
pub fn getpeercon(fd: BorrowedFd<'_>) -> Result<SecurityContext> {
    let raw = fetch_peer_label(fd.as_raw_fd())?;
    Ok(SecurityContext::from_raw(raw))
}

/// Issue `getsockopt(SOL_SOCKET, SO_PEERSEC, …)`. The kernel writes
/// the required buffer length back into `optlen` on `ERANGE`, so we
/// only need a single retry. libselinux's `getpeercon_raw` does the
/// same; our previous "double until 64 KiB" loop ignored the kernel
/// hint and could spuriously bail with the original ERANGE.
fn fetch_peer_label(fd: libc::c_int) -> Result<String> {
    let mut buf: Vec<u8> = vec![0; INITIAL_BUF];
    for attempt in 0..2 {
        let mut len: libc::socklen_t = buf.len() as libc::socklen_t;
        // SAFETY: `buf` points to `len` writable bytes; `len` is initialized.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_PEERSEC,
                buf.as_mut_ptr() as *mut libc::c_void,
                &mut len,
            )
        };
        if rc == 0 {
            buf.truncate(len as usize);
            // Kernel emits a single trailing NUL; trim exactly that.
            let end = buf.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            if end == 0 {
                return Err(Error::invalid_data("getsockopt(SO_PEERSEC): empty label"));
            }
            return std::str::from_utf8(&buf[..end])
                .map(str::to_owned)
                .map_err(|e| Error::not_utf8("getsockopt(SO_PEERSEC)", e));
        }
        let errno = std::io::Error::last_os_error();
        if errno.raw_os_error() == Some(libc::ERANGE) && attempt == 0 {
            // Kernel wrote the required size to `len`. Resize and
            // retry exactly once. Cap at MAX_BUF as a sanity guard.
            let needed = (len as usize).clamp(buf.len() + 1, MAX_BUF);
            if needed >= MAX_BUF && len as usize > MAX_BUF {
                return Err(Error::from_io("getsockopt(SO_PEERSEC)", errno));
            }
            buf.resize(needed, 0);
            continue;
        }
        return Err(Error::from_io("getsockopt(SO_PEERSEC)", errno));
    }
    Err(Error::invalid_data(
        "getsockopt(SO_PEERSEC): ERANGE after kernel-sized retry",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    /// Round-trip on a socketpair. On SELinux-enabled hosts both
    /// sockets share the calling process's context, so the returned
    /// label should match `SecurityContext::current()`. On non-SELinux
    /// hosts the kernel returns `ENOPROTOOPT` (or similar) and the
    /// call fails — we treat that as "skip" so the test still runs.
    #[test]
    fn getpeercon_on_socketpair_matches_self() {
        let Ok((a, b)) = UnixStream::pair() else {
            return;
        };
        let Ok(peer_label) = getpeercon(a.as_fd()) else {
            return; // host doesn't support SO_PEERSEC
        };
        let Ok(me) = crate::SecurityContext::current() else {
            return; // host has no SELinux
        };
        // Older kernels (4.14 on the API 29 Android emulator) leave the
        // peers of a socketpair unlabeled.
        if peer_label.raw().split(':').nth(2) == Some("unlabeled") {
            eprintln!(
                "SKIP getpeercon_on_socketpair_matches_self: the kernel does not label \
                 socketpair peers ({})",
                peer_label.raw()
            );
            return;
        }
        // Both ends should see each other as ourselves.
        let other_peer = getpeercon(b.as_fd()).expect("peer on second end");
        assert_eq!(peer_label.raw(), me.raw());
        assert_eq!(other_peer.raw(), me.raw());
    }

    /// On systems without SO_PEERSEC support (extremely rare; e.g.
    /// non-Linux kernels reusing this crate by mistake), the call
    /// must return a clean error rather than panic.
    #[test]
    fn getpeercon_on_invalid_fd_errors_cleanly() {
        // fd 1024 is plausibly unused; the kernel rejects the call
        // with EBADF, which must surface as a clean error.
        let bogus = unsafe { BorrowedFd::borrow_raw(1024) };
        let err = getpeercon(bogus);
        assert!(err.is_err());
    }
}
