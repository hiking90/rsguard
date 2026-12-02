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

use std::cell::Cell;
use std::marker::PhantomData;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::{AddressFamily, RecvFlags, SocketAddrAny, SocketFlags, SocketType};

use crate::avc::{Avc, AvcEvent};
use crate::errors::*;
use crate::init::Selinux;
use crate::status::Snapshot;

/// How long the listener waits for the status page to show a change
/// the kernel has announced. On a policy load the kernel updates the
/// page right after it sends the message, in the same call
/// (`selinux_notify_policy_change`).
const PAGE_WAIT: Duration = Duration::from_millis(50);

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

/// A `NETLINK_SELINUX` socket that makes the [`Selinux::avc`] singleton
/// apply a kernel change when the kernel announces it: after a
/// `SETENFORCE` or `POLICYLOAD` message the AVC reads the status page,
/// applies what changed, and runs its [`Avc::add_callback`] callbacks,
/// on the thread that processes the message unless another thread is
/// already applying that change.
///
/// The message's own value is not applied: the status page is the only
/// source of the AVC's kernel state, because its sequence orders the
/// changes and a message carries no order (see `Avc::sync_kernel_state`).
/// The kernel sends the message before it updates the page
/// (`sel_write_enforce`, `selinux_notify_policy_change`), so after
/// emptying the socket the listener waits, at most 50 ms, until the page
/// shows the last message's change. So a burst such as
/// `setenforce 0; setenforce 1` read after both changes produces no
/// `SetEnforcing` at all, and two changes read together are dispatched
/// enforcing first, then the policy load.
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
/// listener drops (`ENOBUFS`, truncated or non-kernel frames); after
/// `ENOBUFS` or a truncated frame the listener applies the page itself.
/// Opening several listeners is allowed; each one only makes the AVC
/// read the page. A listener is driven from one thread at a time: it is
/// `Send` but not `Sync`, since two threads sharing one socket would
/// each see only part of the messages and wait on the wrong one.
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
    /// Not `Sync`; see the type doc.
    _one_thread: PhantomData<Cell<()>>,
}

/// A change a kernel message announced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Announced {
    Enforcing(bool),
    PolicyLoad(u32),
}

impl Announced {
    /// Whether `snap` already holds this change or a later one. The
    /// policy load counter only grows; the comparison allows for wrap.
    fn shown_by(self, snap: Snapshot) -> bool {
        match self {
            Self::Enforcing(v) => snap.enforcing == v,
            Self::PolicyLoad(n) => n.wrapping_sub(snap.policyload) as i32 <= 0,
        }
    }
}

/// What one `recvfrom` delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Received {
    /// A kernel AVC event.
    Event(Announced),
    /// Nothing the AVC needs: an ACK, an unknown type, a spoofed or
    /// malformed frame.
    Nothing,
    /// A message was lost (`ENOBUFS`, a truncated frame).
    Lost,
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
            _one_thread: PhantomData,
        })
    }

    /// Handle every message already queued on the socket, then return
    /// without waiting for new ones. Returns `Ok(())` once the queue is
    /// empty. When a message announced a change, this first waits until
    /// the status page shows it, which takes as long as the kernel needs
    /// to finish the update it sent the message from, and at most 50 ms.
    pub fn process_pending(&self) -> Result<()> {
        self.finish(Batch::default())
    }

    /// Wait for messages and handle them, forever. Returns only when
    /// `recvfrom` fails with an error other than `EINTR` or `ENOBUFS`.
    pub fn run(&self) -> Result<()> {
        loop {
            let mut batch = Batch::default();
            match self.recv_one(RecvFlags::empty()) {
                Ok(received) => batch.add(received),
                Err(e) => batch.add(self.recv_error(e)?),
            }
            self.finish(batch)?;
        }
    }

    /// Empty the socket into `batch`, then have the AVC apply the page.
    /// Only the last announced change is waited for: the earlier ones
    /// precede it, and the kernel updated the page for them before it
    /// sent the last message. A message that arrives during the wait is
    /// received first and becomes the one waited for; the waits together
    /// last at most [`PAGE_WAIT`].
    fn finish(&self, mut batch: Batch) -> Result<()> {
        let deadline = Instant::now() + PAGE_WAIT;
        loop {
            let drained = self.drain(&mut batch);
            if drained.is_ok() && self.wait_for_page(&mut batch, deadline) {
                continue;
            }
            if batch.last.is_some() || batch.lost {
                self.avc.sync_kernel_state();
            }
            return drained;
        }
    }

    /// Receive until the socket is empty, collecting into `batch`.
    fn drain(&self, batch: &mut Batch) -> Result<()> {
        loop {
            match self.recv_one(RecvFlags::DONTWAIT) {
                Ok(received) => batch.add(received),
                Err(Errno::AGAIN) => return Ok(()),
                Err(e) => batch.add(self.recv_error(e)?),
            }
        }
    }

    /// Wait, until `deadline`, for the status page to show the batch's
    /// last announced change or to change at all. `true` when something
    /// arrived on the socket instead, so the caller receives it rather
    /// than waiting. The kernel sends a message before it updates the
    /// page, and only when the value changes (a `setenforce` to the
    /// current mode sends nothing). So a page that already shows a later
    /// change has that change's message queued, and the wait ends when it
    /// is seen. The wait runs to the deadline only when the kernel's page
    /// update is delayed past it, as when the writing task is preempted
    /// between the message and the update or waits on `status_lock`, or
    /// when the kernel sends no message for a change: `selnl_notify`
    /// drops it, without setting `ENOBUFS`, when it cannot allocate the
    /// skb. The page is applied at the deadline either way.
    fn wait_for_page(&self, batch: &mut Batch, deadline: Instant) -> bool {
        let Some(last) = batch.last else {
            return false;
        };
        let status = &self.avc.status;
        let start = status.read_sequence();
        loop {
            let snap = status.snapshot();
            if last.shown_by(snap) || snap.seqno != start {
                return false;
            }
            // A one-byte peek leaves a datagram queued for `drain`. A
            // pending socket error is reported to the peek and cleared
            // (`sock_error`), so a lost message is recorded here.
            let peeked = rustix::net::recv(
                self.fd.as_fd(),
                &mut [0u8; 1],
                RecvFlags::PEEK | RecvFlags::DONTWAIT,
            );
            match peeked {
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(Errno::NOBUFS) => {
                    batch.add(Received::Lost);
                    log::warn!("avc_netlink: receive queue overflowed; messages lost");
                    return true;
                }
                // A datagram, or another error; `drain` receives again.
                _ => return true,
            }
            if Instant::now() >= deadline {
                log::debug!("avc_netlink: status page did not show {last:?} within {PAGE_WAIT:?}");
                return false;
            }
            std::thread::yield_now();
        }
    }

    /// Receive one datagram. Only socket errors are returned; a frame
    /// that fails validation is logged and dropped.
    fn recv_one(&self, flags: RecvFlags) -> rustix::io::Result<Received> {
        let mut buf = [0u8; RECV_BUF_LEN];
        // recvfrom, not recv, so the sender can be checked.
        let (n, recv_len, addr) = rustix::net::recvfrom(self.fd.as_fd(), &mut buf[..], flags)?;
        Ok(handle_datagram(&buf[..n], recv_len, addr.as_ref()))
    }

    /// `EINTR` and `ENOBUFS` are recoverable: the first interrupted the
    /// wait, the second means the kernel dropped messages because the
    /// receive queue was full. The status page still carries the state
    /// those messages announced, and [`finish`](Self::finish) applies it.
    fn recv_error(&self, e: Errno) -> Result<Received> {
        match e {
            Errno::INTR => Ok(Received::Nothing),
            Errno::NOBUFS => {
                log::warn!("avc_netlink: receive queue overflowed; messages lost");
                Ok(Received::Lost)
            }
            e => Err(Error::from_errno("recvfrom(NETLINK_SELINUX)", e)),
        }
    }
}

/// What a run of `recvfrom` calls delivered.
#[derive(Debug, Default)]
struct Batch {
    /// The last announced change.
    last: Option<Announced>,
    /// Whether a message was lost.
    lost: bool,
}

impl Batch {
    fn add(&mut self, received: Received) {
        match received {
            Received::Event(announced) => self.last = Some(announced),
            Received::Lost => self.lost = true,
            Received::Nothing => {}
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

/// Validate one received datagram. `frame` is what landed in the
/// buffer, `recv_len` the datagram's full length.
fn handle_datagram(frame: &[u8], recv_len: usize, addr: Option<&SocketAddrAny>) -> Received {
    // A datagram longer than the buffer arrives cut short. libselinux
    // drops it rather than parse a partial header.
    if recv_len > frame.len() {
        log::warn!(
            "avc_netlink: dropping truncated message ({} > {} bytes)",
            recv_len,
            frame.len()
        );
        return Received::Lost;
    }
    if !sender_is_kernel(addr) {
        log::warn!("avc_netlink: dropping spoofed message from non-kernel sender");
        return Received::Nothing;
    }
    match parse_message(frame) {
        // The netlink kernel channel only emits SetEnforcing and
        // PolicyLoad; the other AvcEvent variants come from the AVC.
        Ok(Some(AvcEvent::SetEnforcing(v))) => Received::Event(Announced::Enforcing(v)),
        Ok(Some(AvcEvent::PolicyLoad(n))) => Received::Event(Announced::PolicyLoad(n)),
        Ok(_) => Received::Nothing,
        Err(e) => {
            log::warn!("avc_netlink: parse error: {}", e);
            Received::Nothing
        }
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

    fn snap(enforcing: bool, policyload: u32) -> Snapshot {
        Snapshot {
            seqno: 2,
            enforcing,
            policyload,
        }
    }

    #[test]
    fn page_shows_an_announced_change() {
        assert!(Announced::Enforcing(true).shown_by(snap(true, 0)));
        assert!(!Announced::Enforcing(true).shown_by(snap(false, 0)));
        assert!(Announced::PolicyLoad(3).shown_by(snap(false, 3)));
        assert!(
            Announced::PolicyLoad(3).shown_by(snap(false, 4)),
            "later load"
        );
        assert!(
            !Announced::PolicyLoad(3).shown_by(snap(false, 2)),
            "not yet"
        );
        assert!(
            Announced::PolicyLoad(u32::MAX).shown_by(snap(false, 1)),
            "counter wrapped past the message"
        );
        assert!(
            !Announced::PolicyLoad(1).shown_by(snap(false, u32::MAX)),
            "message past the wrap"
        );
    }

    /// The batch keeps the last announced change and whether one was
    /// lost; frames the AVC does not need leave it alone.
    #[test]
    fn batch_keeps_the_last_change() {
        let mut batch = Batch::default();
        batch.add(Received::Event(Announced::Enforcing(false)));
        batch.add(Received::Event(Announced::PolicyLoad(7)));
        batch.add(Received::Nothing);
        assert_eq!(batch.last, Some(Announced::PolicyLoad(7)));
        assert!(!batch.lost);
        batch.add(Received::Lost);
        assert!(batch.lost);
    }

    #[test]
    fn datagram_kinds() {
        let kernel: rustix::net::SocketAddrAny = SocketAddrNetlink::new(0, SELNL_GRP_AVC).into();
        let msg = frame(SELNL_MSG_SETENFORCE, &1i32.to_ne_bytes());
        assert_eq!(
            handle_datagram(&msg, msg.len(), Some(&kernel)),
            Received::Event(Announced::Enforcing(true))
        );
        assert_eq!(
            handle_datagram(&msg, msg.len() + 1, Some(&kernel)),
            Received::Lost,
            "truncated"
        );
        assert_eq!(handle_datagram(&msg, msg.len(), None), Received::Nothing);
        let load = frame(SELNL_MSG_POLICYLOAD, &9u32.to_ne_bytes());
        assert_eq!(
            handle_datagram(&load, load.len(), Some(&kernel)),
            Received::Event(Announced::PolicyLoad(9))
        );
    }
}
