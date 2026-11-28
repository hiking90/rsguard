// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Print SELinux kernel events (enforcing flips, policy loads) the
//! moment the kernel announces them.
//!
//! ```text
//! cargo run --example avc_netlink_monitor
//! # in another shell:
//! sudo setenforce 0; sudo setenforce 1; sudo load_policy
//! ```
//!
//! The listener runs on the main thread: rsguard never spawns one. An
//! event-loop program would instead register `listener.as_fd()` for
//! readability and call `listener.process_pending()` when it fires.

use std::os::fd::AsRawFd;

use rsguard::{NetlinkListener, Selinux};

fn main() -> rsguard::Result<()> {
    Selinux::as_self()?
        .avc()
        .add_callback(|event| println!("event: {event:?}"))?;

    let listener = NetlinkListener::open()?;
    println!(
        "listening on netlink fd {} (Ctrl+C to exit)",
        listener.as_raw_fd()
    );
    listener.run()
}
