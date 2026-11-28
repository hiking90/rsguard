// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! A class mapping turns the kernel's decision into the caller's bits.
//! Kept in its own test binary because `set_class_mapping` is process
//! wide and would change every other AVC test.

#![cfg(any(target_os = "linux", target_os = "android"))]

use rsguard::stringrep::{
    reset_class_mapping, set_class_mapping, string_to_av_perm, string_to_security_class,
};
use rsguard::{SecurityContext, Selinux};

#[test]
fn mapped_decision_uses_the_callers_bits() {
    let Ok(selinux) = Selinux::as_self() else {
        eprintln!("SKIP mapped_decision_uses_the_callers_bits: SELinux not enabled");
        return;
    };
    let me = SecurityContext::current().expect("current context");
    let sid = selinux.avc().context_to_sid(&me).expect("sid");

    // The kernel's own numbering first: `file` read and write are not
    // bits 0 and 1, so a decision left in kernel bits cannot pass for
    // the mapped one.
    let kclass = string_to_security_class("file").expect("file class");
    let kread = string_to_av_perm(kclass, "read").expect("read");
    let kwrite = string_to_av_perm(kclass, "write").expect("write");
    assert_ne!(
        (kwrite, kread),
        (1, 2),
        "the check needs other bit positions"
    );
    let kernel = selinux
        .avc()
        .has_perm(&sid, &sid, kclass, kread | kwrite)
        .expect("unmapped decision");

    set_class_mapping(&[("file", &["write", "read"])]).expect("install mapping");
    let class = string_to_security_class("file").expect("mapped class");
    let write = string_to_av_perm(class, "write").expect("mapped write");
    let read = string_to_av_perm(class, "read").expect("mapped read");
    assert_eq!((write, read), (1, 2), "user bits follow the mapping order");
    let mapped = selinux.avc().has_perm(&sid, &sid, class, write | read);
    reset_class_mapping();
    let mapped = mapped.expect("mapped decision");

    let mut want = 0;
    if kernel.allowed() & kwrite != 0 {
        want |= write;
    }
    if kernel.allowed() & kread != 0 {
        want |= read;
    }
    assert_eq!(mapped.allowed() & (write | read), want);
    // Every bit past the two mapped perms is audited on denial.
    assert_eq!(mapped.audit_deny() & !(write | read), !(write | read));
}
