// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! rsguard must not add threads to the calling process. Once a process
//! has a second thread, the kernel only lets it `setcon` into a type
//! bounded by its current one, so a library-spawned thread silently
//! breaks later transitions (it did: `Selinux::as_self` used to start a
//! netlink listener).
//!
//! Built with `harness = false`: libtest runs each test on a thread of
//! its own, which would make the count meaningless.

use rsguard::{NetlinkListener, SecurityContext, Selinux};

mod support;

fn thread_count() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    status
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .and_then(|n| n.trim().parse().ok())
        .expect("Threads: line")
}

fn assert_single_thread(after: &str) {
    let n = thread_count();
    assert_eq!(n, 1, "after {after}: process has {n} threads");
}

/// A default restorecon walk runs on the calling thread. Dry run with a
/// policy from memory, so this needs no SELinux.
fn check_restorecon() {
    let dir = support::target_tmpdir().join(format!("no_threads-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("sub")).expect("create scratch dir");
    std::fs::write(dir.join("sub/f"), b"").expect("write scratch file");
    let label =
        rsguard::LabelFile::from_bytes(b"/.*\tsystem_u:object_r:etc_t:s0\n").expect("load policy");
    let stats = label
        .restorecon([&dir])
        .dry_run(true)
        .use_digest(false)
        .run();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(stats.expect("restorecon dry run").examined, 3);
    assert_single_thread("LabelFile::restorecon");
}

fn main() {
    assert_single_thread("startup");

    check_restorecon();

    let enabled = Selinux::is_enabled();
    assert_single_thread("Selinux::is_enabled");
    if !enabled {
        println!("no_threads: SELinux not enabled, only the failed init was checked");
        return;
    }

    let me = SecurityContext::current().expect("current context");
    let parsed = SecurityContext::parse(&me.to_string()).expect("parse current context");
    assert_single_thread("SecurityContext::current/parse");

    me.check_access(&parsed, "process", "getattr")
        .expect("check_access");
    assert_single_thread("check_access");

    match NetlinkListener::open() {
        Ok(listener) => {
            listener
                .process_pending()
                .expect("process_pending on an idle socket");
            assert_single_thread("NetlinkListener::open/process_pending");
        }
        Err(e) => println!("no_threads: NetlinkListener::open failed ({e}), listener not checked"),
    }
    println!("no_threads: ok");
}
