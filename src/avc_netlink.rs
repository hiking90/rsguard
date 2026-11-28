// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! AVC netlink listener.
//!
//! Kernel SELinux announces two events over `NETLINK_SELINUX`:
//!
//! - **`SELNL_MSG_SETENFORCE`** — the global enforcing flag flipped
//! - **`SELNL_MSG_POLICYLOAD`** — a new policy was loaded
//!
//! The AVC does not need this socket. [`Avc::has_perm`] polls the
//! status page on every call and applies whatever changed since the
//! previous poll, as libselinux's `avc_has_perm` does. A
//! [`NetlinkListener`] is for callers that want [`Avc::add_callback`]
//! callbacks to run when the kernel emits the event, not at the next
//! access check.
//!
//! Nothing here spawns a thread. A thread the library starts on its own
//! changes the process: once a process has two threads, the kernel only
//! lets it `setcon` into a type bounded by the current one, and
//! `setns`/`unshare(CLONE_NEWUSER)` refuse it outright. The caller owns
//! the socket and drives it from its own event loop or thread.

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};

use rustix::io::Errno;
use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::{AddressFamily, RecvFlags, SocketAddrAny, SocketFlags, SocketType};

use crate::avc::{Avc, AvcEvent};
use crate::errors::*;
use crate::init::Selinux;

/// `SELNL_GRP_AVC` from `selinux_netlink.h` — the only multicast group
/// the kernel publishes.
const SELNL_GRP_AVC: u32 = 0x0000_0001;

/// `SELNL_MSG_BASE = 0x10`. The two message types we recognize:
const SELNL_MSG_SETENFORCE: u16 = 0x10;
const SELNL_MSG_POLICYLOAD: u16 = 0x11;

/// Netlink error type from `linux/netlink.h`. Used to detect ACK / kernel error frames.
const NLMSG_ERROR: u16 = 0x2;

/// Size of `struct nlmsghdr` from `linux/netlink.h`. Fixed across
/// every Linux arch (16 bytes, naturally aligned to 4).
const NLMSG_HDRLEN: usize = 16;

/// libselinux receives into a 1 KiB buffer. Both event payloads are 4
/// bytes; the slack tolerates header growth on the kernel side.
const RECV_BUF_LEN: usize = 1024;

/// Open a `NETLINK_SELINUX` socket subscribed to `SELNL_GRP_AVC`.
/// The socket is blocking so [`NetlinkListener::run`] can sleep in
/// `recvfrom`; [`NetlinkListener::process_pending`] passes
/// `MSG_DONTWAIT` per call instead.
///
/// `EPERM` can come from either `socket` (lacking `CAP_NET_RAW`) or
/// `bind` (lacking `CAP_NET_ADMIN`, required to subscribe to a netlink
/// multicast group since Linux 3.13). Each path emits a targeted
/// `log::info!` so an operator running an unprivileged daemon knows
/// *why* fine-grained AVC events are unavailable rather than seeing a
/// generic permission error and guessing.
fn open_socket() -> Result<OwnedFd> {
    let fd = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(netlink::SELINUX),
    )
    .map_err(|e| {
        if e == rustix::io::Errno::PERM {
            log::info!(
                "avc_netlink: socket(NETLINK_SELINUX) denied — process likely \
                 lacks CAP_NET_RAW or runs under a seccomp filter blocking \
                 AF_NETLINK"
            );
        }
        Error::from_errno("socket(NETLINK_SELINUX)", e)
    })?;

    let addr = SocketAddrNetlink::new(/* pid = */ 0, SELNL_GRP_AVC);
    rustix::net::bind(fd.as_fd(), &addr).map_err(|e| {
        if e == rustix::io::Errno::PERM {
            log::info!(
                "avc_netlink: bind(SELNL_GRP_AVC) denied — process needs \
                 CAP_NET_ADMIN to subscribe to a netlink multicast group. \
                 Falling back to status-page-only change notifications."
            );
        }
        Error::from_errno("bind(NETLINK_SELINUX)", e)
    })?;

    Ok(fd)
}

/// Decode a single inbound netlink frame.
///
/// Returns:
/// - `Ok(Some(event))` when the frame is a recognized AVC event
/// - `Ok(None)` for ACK frames (NLMSG_ERROR with err==0) and types we
///   don't care about — these are valid traffic, not failures
/// - `Err(...)` when the frame is malformed or carries a non-zero
///   kernel error
///
/// Decoupled from the socket so it can be unit-tested with handcrafted
/// byte buffers (no privileged network state required).
pub(crate) fn parse_message(buf: &[u8]) -> Result<Option<AvcEvent>> {
    if buf.len() < NLMSG_HDRLEN {
        return Err(Error::not_enough_data());
    }

    // nlmsghdr layout (native byte order — netlink does NOT byte-swap):
    //   u32 nlmsg_len
    //   u16 nlmsg_type
    //   u16 nlmsg_flags
    //   u32 nlmsg_seq
    //   u32 nlmsg_pid
    let nlmsg_len = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
    let nlmsg_type = u16::from_ne_bytes(buf[4..6].try_into().unwrap());
    // nlmsg_flags / nlmsg_seq / nlmsg_pid are unused for AVC events.

    if nlmsg_len < NLMSG_HDRLEN || nlmsg_len > buf.len() {
        return Err(Error::invalid_data("avc_netlink: bad nlmsg_len"));
    }
    let payload = &buf[NLMSG_HDRLEN..nlmsg_len];

    match nlmsg_type {
        NLMSG_ERROR => {
            // struct nlmsgerr { int32_t error; struct nlmsghdr msg; }.
            // error == 0 is an ACK we can ignore.
            if payload.len() < 4 {
                return Err(Error::invalid_data("avc_netlink: short NLMSG_ERROR"));
            }
            let err = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
            if err == 0 {
                Ok(None)
            } else {
                log::error!("avc_netlink: kernel error {}", err);
                Err(Error::operation_failed("avc_netlink: kernel error"))
            }
        }
        SELNL_MSG_SETENFORCE => {
            // struct selnl_msg_setenforce { int32_t val; }
            if payload.len() < 4 {
                return Err(Error::invalid_data("avc_netlink: short SETENFORCE"));
            }
            let val = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
            Ok(Some(AvcEvent::SetEnforcing(val != 0)))
        }
        SELNL_MSG_POLICYLOAD => {
            // struct selnl_msg_policyload { uint32_t seqno; }
            if payload.len() < 4 {
                return Err(Error::invalid_data("avc_netlink: short POLICYLOAD"));
            }
            let seqno = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            Ok(Some(AvcEvent::PolicyLoad(seqno)))
        }
        other => {
            log::debug!("avc_netlink: ignoring unknown nlmsg_type {}", other);
            Ok(None)
        }
    }
}

/// A `NETLINK_SELINUX` socket whose events are applied to the
/// [`Selinux::avc`] singleton: a `SETENFORCE` or `POLICYLOAD` message
/// updates the AVC and runs its [`Avc::add_callback`] callbacks on the
/// thread that processes the message.
///
/// The listener never starts a thread. Pick one way to drive it:
///
/// - **Event loop.** Register [`as_fd`](AsFd::as_fd) for readability
///   (epoll, `mio`, tokio's `AsyncFd`) and call
///   [`process_pending`](Self::process_pending) when it fires. Dropping
///   the listener closes the socket. This is libselinux's
///   `avc_netlink_acquire_fd` + `avc_netlink_check_nb`.
/// - **Dedicated thread.** `std::thread::spawn(move || listener.run())`.
///   [`run`](Self::run) blocks until the socket fails and cannot be
///   interrupted, as with libselinux's `avc_netlink_loop`.
///
/// Without a listener the AVC still learns of both events, at the next
/// [`Avc::has_perm`] (or [`crate::SecurityContext::check_access`], or
/// [`crate::Status::updated`]) call, which reads the status page. The
/// status page holds the latest state, so it also covers messages the
/// listener drops (`ENOBUFS`, truncated or non-kernel frames). Opening
/// several listeners is allowed; the AVC discards an event that repeats
/// the state it already holds.
///
/// ```no_run
/// let listener = rsguard::NetlinkListener::open()?;
/// rsguard::Selinux::as_self()?.avc().add_callback(|event| {
///     println!("{event:?}");
/// })?;
/// std::thread::spawn(move || listener.run());
/// # Ok::<(), rsguard::Error>(())
/// ```
pub struct NetlinkListener {
    fd: OwnedFd,
    avc: &'static Avc,
}

impl NetlinkListener {
    /// Open and bind the socket. Fails with the [`Selinux::as_self`]
    /// error when SELinux is not enabled, and with `EPERM` when the
    /// process may not open or bind `NETLINK_SELINUX` (see the log
    /// message for which).
    pub fn open() -> Result<Self> {
        let avc = Selinux::as_self()?.avc();
        Ok(Self {
            fd: open_socket()?,
            avc,
        })
    }

    /// Handle every message already queued on the socket, then return
    /// without waiting. Returns `Ok(())` once the queue is empty.
    pub fn process_pending(&self) -> Result<()> {
        loop {
            match self.recv_one(RecvFlags::DONTWAIT) {
                Ok(()) => {}
                Err(Errno::AGAIN) => return Ok(()),
                Err(e) => self.recv_error(e)?,
            }
        }
    }

    /// Wait for messages and handle them, forever. Returns only when
    /// `recvfrom` fails with an error other than `EINTR` or `ENOBUFS`.
    pub fn run(&self) -> Result<()> {
        loop {
            if let Err(e) = self.recv_one(RecvFlags::empty()) {
                self.recv_error(e)?;
            }
        }
    }

    /// Receive one datagram and apply it. Only socket errors are
    /// returned; a frame that fails validation is logged and dropped.
    fn recv_one(&self, flags: RecvFlags) -> rustix::io::Result<()> {
        let mut buf = [0u8; RECV_BUF_LEN];
        // recvfrom, not recv, so the sender can be checked.
        let (n, recv_len, addr) = rustix::net::recvfrom(self.fd.as_fd(), &mut buf[..], flags)?;
        handle_datagram(self.avc, &buf[..n], recv_len, addr.as_ref());
        Ok(())
    }

    /// `EINTR` and `ENOBUFS` are recoverable: the first interrupted the
    /// wait, the second means the kernel dropped messages because the
    /// receive queue was full. The status page still carries the state
    /// those messages announced, so the next `has_perm` catches up.
    fn recv_error(&self, e: Errno) -> Result<()> {
        match e {
            Errno::INTR => Ok(()),
            Errno::NOBUFS => {
                log::warn!("avc_netlink: receive queue overflowed; messages lost");
                Ok(())
            }
            e => Err(Error::from_errno("recvfrom(NETLINK_SELINUX)", e)),
        }
    }
}

impl AsFd for NetlinkListener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for NetlinkListener {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl std::fmt::Debug for NetlinkListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetlinkListener")
            .field("fd", &self.fd)
            .finish_non_exhaustive()
    }
}

/// Validate one received datagram and apply its event. `frame` is what
/// landed in the buffer, `recv_len` the datagram's full length.
fn handle_datagram(avc: &Avc, frame: &[u8], recv_len: usize, addr: Option<&SocketAddrAny>) {
    // A datagram longer than the buffer arrives cut short. libselinux
    // drops it rather than parse a partial header.
    if recv_len > frame.len() {
        log::warn!(
            "avc_netlink: dropping truncated message ({} > {} bytes)",
            recv_len,
            frame.len()
        );
        return;
    }
    if !sender_is_kernel(addr) {
        log::warn!("avc_netlink: dropping spoofed message from non-kernel sender");
        return;
    }
    match parse_message(frame) {
        Ok(Some(event)) => apply_event(avc, event),
        Ok(None) => {}
        Err(e) => log::warn!("avc_netlink: parse error: {}", e),
    }
}

/// Verify the netlink source. Real kernel messages have `nl_pid == 0`;
/// any other value means a userspace process spoofed onto the
/// multicast group (or a kernel quirk we don't recognize — treat as
/// untrusted either way).
///
/// `None` (recvfrom returned no address) and conversion failures both
/// mean we cannot prove kernel origin → conservatively drop the
/// message. A dropped genuine message only delays the update until the
/// next status-page poll, so being strict costs latency, not state.
fn sender_is_kernel(addr: Option<&SocketAddrAny>) -> bool {
    let Some(addr) = addr else {
        return false;
    };
    SocketAddrNetlink::try_from(addr.clone()).is_ok_and(|nl| nl.pid() == 0)
}

fn apply_event(avc: &Avc, event: AvcEvent) {
    // The netlink kernel channel only emits SetEnforcing and
    // PolicyLoad. Other AvcEvent variants (Reset/Grant/Deny) come
    // from the AVC itself and never appear here; they're ignored
    // defensively so a future kernel msg type doesn't crash the
    // listener.
    let result = match event {
        AvcEvent::SetEnforcing(v) => avc.process_set_enforcing(v),
        AvcEvent::PolicyLoad(seqno) => avc.process_policyload(seqno),
        _ => return,
    };
    if let Err(e) = result {
        log::warn!("avc_netlink: applying event failed: {}", e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic netlink frame (header + payload) so we can
    /// test `parse_message` without holding any socket.
    fn frame(nlmsg_type: u16, payload: &[u8]) -> Vec<u8> {
        let total = NLMSG_HDRLEN + payload.len();
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&(total as u32).to_ne_bytes()); // nlmsg_len
        buf.extend_from_slice(&nlmsg_type.to_ne_bytes()); // nlmsg_type
        buf.extend_from_slice(&0u16.to_ne_bytes()); // nlmsg_flags
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_seq
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn parses_setenforce_on() {
        let buf = frame(SELNL_MSG_SETENFORCE, &1i32.to_ne_bytes());
        let ev = parse_message(&buf).unwrap().expect("event");
        match ev {
            AvcEvent::SetEnforcing(true) => {}
            other => panic!("unexpected {:?}", other),
        }
    }

    #[test]
    fn parses_setenforce_off() {
        let buf = frame(SELNL_MSG_SETENFORCE, &0i32.to_ne_bytes());
        let ev = parse_message(&buf).unwrap().expect("event");
        match ev {
            AvcEvent::SetEnforcing(false) => {}
            other => panic!("unexpected {:?}", other),
        }
    }

    #[test]
    fn parses_policyload_with_seqno() {
        let buf = frame(SELNL_MSG_POLICYLOAD, &12345u32.to_ne_bytes());
        let ev = parse_message(&buf).unwrap().expect("event");
        match ev {
            AvcEvent::PolicyLoad(12345) => {}
            other => panic!("unexpected {:?}", other),
        }
    }

    #[test]
    fn ack_frames_yield_no_event() {
        // NLMSG_ERROR with err=0 is the kernel's ACK; treat as no-op.
        let buf = frame(NLMSG_ERROR, &0i32.to_ne_bytes());
        assert!(parse_message(&buf).unwrap().is_none());
    }

    #[test]
    fn nonzero_error_propagates() {
        let buf = frame(NLMSG_ERROR, &(-22i32).to_ne_bytes()); // -EINVAL
        assert!(parse_message(&buf).is_err());
    }

    #[test]
    fn unknown_msg_type_is_ignored() {
        let buf = frame(0xff, &[]);
        assert!(parse_message(&buf).unwrap().is_none());
    }

    #[test]
    fn truncated_header_errors() {
        let buf = vec![0u8; 8]; // < NLMSG_HDRLEN
        assert!(parse_message(&buf).is_err());
    }

    #[test]
    fn sender_pid_zero_is_kernel() {
        let nl = SocketAddrNetlink::new(0, SELNL_GRP_AVC);
        let any: rustix::net::SocketAddrAny = nl.into();
        assert!(sender_is_kernel(Some(&any)));
    }

    #[test]
    fn sender_nonzero_pid_is_spoof() {
        let nl = SocketAddrNetlink::new(1234, SELNL_GRP_AVC);
        let any: rustix::net::SocketAddrAny = nl.into();
        assert!(!sender_is_kernel(Some(&any)));
    }

    #[test]
    fn missing_address_is_dropped() {
        assert!(!sender_is_kernel(None));
    }

    #[test]
    fn nlmsg_len_overruns_buffer() {
        // Header claims 200 bytes, buffer only has 16 — must reject.
        let mut buf = vec![0u8; NLMSG_HDRLEN];
        buf[0..4].copy_from_slice(&200u32.to_ne_bytes());
        buf[4..6].copy_from_slice(&SELNL_MSG_POLICYLOAD.to_ne_bytes());
        assert!(parse_message(&buf).is_err());
    }
}
