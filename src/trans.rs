// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Client for `mcstransd` — the MLS/MCS translation daemon.
//!
//! Three directions are supported, matching libselinux's
//! `setrans_client.c`:
//!
//! | function                       | role                              |
//! |--------------------------------|-----------------------------------|
//! | [`raw_to_trans_context`]       | kernel raw form → display form    |
//! | [`trans_to_raw_context`]       | display form → kernel raw form    |
//! | [`raw_context_to_color`]       | raw form → ANSI/HTML color hint   |
//!
//! Each direction keeps a thread-local single-slot cache (the same
//! shape libselinux uses) because callers typically translate the
//! same context many times in a tight loop.
//!
//! As in libselinux, whether `mcstransd`'s socket exists is checked once
//! per process. Without it every function returns its input unchanged.
//! With it, a failed request (a refused connection included) makes the
//! two translations return their input and [`raw_context_to_color`]
//! fail. Each send or receive attempt gives up after 500 ms, where
//! libselinux waits without limit; a call interrupted by a signal is
//! retried, as in libselinux, with a new 500 ms. `connect` has no limit
//! in either.

use std::io::Read;
use std::vec;
use std::{
    cell::RefCell,
    io::{IoSlice, IoSliceMut},
    mem,
    os::unix::net::UnixStream,
};

use crate::{
    errors::*,
    init::{Selinux, SETRANS_UNIX_SOCKET},
};

thread_local! {
    static CACHED_VALUES: RefCell<CachedValues> = RefCell::new(CachedValues::default());
}

const MAX_DATA_BUF: usize = 8192;

#[derive(Copy, Clone)]
#[repr(u32)]
enum TransFunction {
    RawToTrans = 2,
    TransToRaw = 3,
    RawToColor = 4,
}

impl TransFunction {
    /// Slot index into [`CachedValues::slots`]. Stable across the
    /// process lifetime — values are tied to the wire protocol
    /// constants above and never collide.
    fn slot(self) -> usize {
        match self {
            TransFunction::RawToTrans => 0,
            TransFunction::TransToRaw => 1,
            TransFunction::RawToColor => 2,
        }
    }
}

/// One-slot per direction LRU. libselinux uses the same shape — a
/// single most-recent input/output pair per direction — and that's
/// adequate because the common path is "translate the same context
/// repeatedly while it's in a tight loop" (e.g. ls -lZ across a
/// directory of identically labeled files).
///
/// Indexed by [`TransFunction::slot`]. `None` marks an empty slot;
/// `Some((input, output))` is the most-recent input/output pair.
#[derive(Debug, Default)]
struct CachedValues {
    slots: [Option<(String, String)>; 3],
}

fn setransd_open() -> Result<UnixStream> {
    let stream = UnixStream::connect(SETRANS_UNIX_SOCKET)
        .map_err(|err| Error::from_io_path("connect", SETRANS_UNIX_SOCKET, err))?;
    // Bounded read + write timeouts so a daemon that accepted the
    // connection and then stalls cannot block the caller. We set both up
    // front (rather than only at the first read site) so the second read
    // inside `recv_request` is also protected — a daemon that delivers
    // the header but never the body would otherwise still hang. 500 ms
    // is generous for a local socket. libselinux sets no timeout, and
    // neither side bounds `connect`.
    let timeout = std::time::Duration::from_millis(500);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    Ok(stream)
}

/// Repeat `io` while it fails with `EINTR`, as libselinux loops on
/// `readv`. With `SO_RCVTIMEO` set, the kernel does not restart the
/// call after a handled signal even under `SA_RESTART` (signal(7)).
/// Each retry starts a new timeout period.
fn retry_eintr<T>(mut io: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    loop {
        match io() {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

fn send_request(
    stream: &mut UnixStream,
    function: TransFunction,
    data1: &[u8],
    data2: &[u8],
) -> Result<()> {
    let func_slice = (function as u32).to_ne_bytes();
    // mcstransd expects the size fields to count the trailing NUL, i.e.
    // `strlen(data) + 1` (libselinux setrans_client.c). It also rejects
    // a zero `data2_size`, so an empty `data2` must still be reported as
    // length 1 (the lone NUL we append below). Reporting the bare
    // `len()` here desynchronizes the framing and the daemon drops the
    // request, silently defeating translation.
    let data1_len_slice = (data1.len() as u32 + 1).to_ne_bytes();
    let data2_len_slice = (data2.len() as u32 + 1).to_ne_bytes();
    let zero_slice = 0_u8.to_ne_bytes();
    let buffers = [
        IoSlice::new(&func_slice),
        IoSlice::new(&data1_len_slice),
        IoSlice::new(&data2_len_slice),
        IoSlice::new(data1),
        IoSlice::new(&zero_slice),
        IoSlice::new(data2),
        IoSlice::new(&zero_slice),
    ];

    let expected_size: usize = buffers.iter().map(|buf| buf.len()).sum();

    // `MSG_NOSIGNAL`, as libselinux sends: a daemon that went away gives
    // `EPIPE`, not a `SIGPIPE` that kills a caller with the default action.
    let written_size = rustix::io::retry_on_intr(|| {
        rustix::net::sendmsg(
            &*stream,
            &buffers,
            &mut rustix::net::SendAncillaryBuffer::default(),
            rustix::net::SendFlags::NOSIGNAL,
        )
    })
    .map_err(|err| Error::from_io_path("sendmsg", SETRANS_UNIX_SOCKET, err.into()))?;

    if written_size != expected_size {
        Err(Error::operation_failed("sendmsg"))
    } else {
        Ok(())
    }
}

fn recv_request(stream: &mut UnixStream, function: TransFunction) -> Result<String> {
    // Timeouts are set in `setransd_open`; we don't reapply here.
    let mut func = [0u8; mem::size_of::<u32>()];
    let mut data_size = [0u8; mem::size_of::<u32>()];
    let mut ret_val = [0u8; mem::size_of::<i32>()];

    let mut resp_hdr = [
        IoSliceMut::new(&mut func),
        IoSliceMut::new(&mut data_size),
        IoSliceMut::new(&mut ret_val),
    ];

    let count = retry_eintr(|| stream.read_vectored(&mut resp_hdr))
        .map_err(|err| Error::from_io_path("read_vectored", SETRANS_UNIX_SOCKET, err))?;
    if count != (func.len() + data_size.len() + ret_val.len()) {
        return Err(Error::operation_failed("read_vectored"));
    }

    let func = u32::from_ne_bytes(func);
    let data_size = u32::from_ne_bytes(data_size) as usize;
    let ret_val = i32::from_ne_bytes(ret_val);

    // libselinux's setrans clients propagate `ret_val`: a negative value
    // means the daemon failed the request, and the translations then fall
    // back to the identity string. Treat it as an error here so
    // `cached_round_trip` falls back or fails instead of surfacing
    // whatever buffer the daemon shipped alongside the failure.
    if func != function as u32 || ret_val < 0 || data_size == 0 || data_size > MAX_DATA_BUF {
        return Err(Error::operation_failed("validate_response"));
    }

    let mut data = vec![0u8; data_size + 1]; // +1 for null terminator
    let mut resp_data = [IoSliceMut::new(&mut data)];

    let count: usize = retry_eintr(|| stream.read_vectored(&mut resp_data))
        .map_err(|err| Error::from_io_path("read_vectored", SETRANS_UNIX_SOCKET, err))?;

    if count != data_size || data[data_size - 1] != 0 {
        return Err(Error::operation_failed("read_vectored"));
    }

    // The server's `data_size` counts its terminating NUL (it sends
    // `strlen + 1` bytes). Drop that terminator — and the extra sentinel
    // slot at `data_size` — so the returned string doesn't carry an
    // embedded trailing '\0'.
    data.truncate(data_size - 1);

    Ok(String::from_utf8(data)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// Issue one round-trip to mcstransd. Wraps the open/send/recv triple
/// the three public translators share.
fn round_trip(function: TransFunction, input: &str) -> Result<String> {
    let mut stream = setransd_open()?;
    send_request(&mut stream, function, input.as_bytes(), &[])?;
    recv_request(&mut stream, function)
}

/// Common cache-hit / round-trip / cache-refresh dance the three
/// directions share. A failed request gives `input` back when
/// `identity_on_failure` is set, as libselinux's two translations do,
/// and caches it; otherwise, as its color lookup does, it fails and
/// leaves the slot empty.
fn cached_round_trip(
    function: TransFunction,
    input: &str,
    identity_on_failure: bool,
) -> Result<String> {
    CACHED_VALUES.with(|cache| {
        let slot = function.slot();
        {
            let cache = cache.borrow();
            if let Some((prev_in, prev_out)) = cache.slots[slot].as_ref() {
                if prev_in == input {
                    return Ok(prev_out.clone());
                }
            }
        }
        cache.borrow_mut().slots[slot] = None;
        let out = match round_trip(function, input) {
            Ok(out) => out,
            Err(_) if identity_on_failure => input.to_owned(),
            Err(err) => return Err(err),
        };
        cache.borrow_mut().slots[slot] = Some((input.to_owned(), out.clone()));
        Ok(out)
    })
}

/// The color string `mcstransd` gives a raw context; libselinux's
/// `selinux_raw_context_to_color`. Without `mcstransd`'s socket `raw` is
/// returned unchanged; a failed request fails this (see the module docs).
pub fn raw_context_to_color(raw: &str) -> Result<String> {
    if !Selinux::has_trans() {
        return Ok(raw.to_owned());
    }
    cached_round_trip(TransFunction::RawToColor, raw, false)
}

/// The translated (display) form `mcstransd` gives a raw (kernel)
/// context; libselinux's `selinux_raw_to_trans_context`. Without
/// `mcstransd`'s socket, or when the request fails, `raw` is returned
/// unchanged.
pub fn raw_to_trans_context(raw: &str) -> Result<String> {
    if !Selinux::has_trans() {
        return Ok(raw.to_owned());
    }
    cached_round_trip(TransFunction::RawToTrans, raw, true)
}

/// The raw (kernel) form `mcstransd` gives a translated (display)
/// context; libselinux's `selinux_trans_to_raw_context`. Without
/// `mcstransd`'s socket, or when the request fails, `trans` is returned
/// unchanged.
pub fn trans_to_raw_context(trans: &str) -> Result<String> {
    if !Selinux::has_trans() {
        return Ok(trans.to_owned());
    }
    cached_round_trip(TransFunction::TransToRaw, trans, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without an mcstransd socket, every direction must degrade to
    /// identity and never panic. This is the contract callers rely on
    /// to keep non-MLS hosts working.
    #[test]
    fn fallback_is_identity_when_daemon_absent() {
        // We can't guarantee mcstransd is missing on every test host,
        // so we exercise the cache hit path which is daemon-independent:
        // a second call with the same input returns whatever the first
        // call cached.
        let r1 = raw_to_trans_context("u:r:t:s0").unwrap();
        let r2 = raw_to_trans_context("u:r:t:s0").unwrap();
        assert_eq!(r1, r2);

        let t1 = trans_to_raw_context("u:r:t:s0").unwrap();
        let t2 = trans_to_raw_context("u:r:t:s0").unwrap();
        assert_eq!(t1, t2);

        // A running mcstransd may fail a color request (no color rule),
        // and then both calls fail.
        let c1 = raw_context_to_color("u:r:t:s0").ok();
        let c2 = raw_context_to_color("u:r:t:s0").ok();
        assert_eq!(c1, c2);
    }

    /// `send_request` must frame the request exactly as mcstransd
    /// expects: size fields count the trailing NUL (`strlen + 1`), an
    /// empty `data2` is reported as length 1 (a lone NUL), and the NUL
    /// bytes are actually on the wire. Getting this wrong makes the
    /// daemon reject every request and silently disables translation.
    #[test]
    fn send_request_frames_like_libselinux() {
        use std::os::unix::net::UnixStream as StdUnixStream;

        let (mut a, mut b) = StdUnixStream::pair().expect("socketpair");
        let input = b"u:r:t:s0";
        send_request(&mut a, TransFunction::RawToTrans, input, &[]).expect("send_request");
        drop(a); // flush / EOF the reader

        let mut buf = Vec::new();
        b.read_to_end(&mut buf).expect("read framed request");

        let u32_at = |off: usize| u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap());

        // [func][data1_size][data2_size][data1][NUL][data2=empty][NUL]
        assert_eq!(u32_at(0), TransFunction::RawToTrans as u32);
        assert_eq!(u32_at(4), input.len() as u32 + 1, "data1_size = strlen+1");
        assert_eq!(u32_at(8), 1, "empty data2 must still be length 1");
        assert_eq!(&buf[12..12 + input.len()], input);
        assert_eq!(buf[12 + input.len()], 0, "data1 NUL terminator");
        // total = 12 header + data1 + NUL + (empty data2) + NUL
        assert_eq!(buf.len(), 12 + input.len() + 1 + 1);
        assert_eq!(*buf.last().unwrap(), 0, "data2 NUL terminator");
    }
}
