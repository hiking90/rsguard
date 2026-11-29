// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! `Avc::set_mode` on the process AVC, against libselinux's `avc_open`
//! with `AVC_OPT_SETENFORCE`.
//!
//! The mode is the process AVC's, which every access check of this
//! binary uses, and libselinux's AVC is global to the process too, so
//! this binary holds a single test.

#![cfg(target_os = "linux")]

use rsguard::{AvcMode, SecurityContext, Selinux};

/// `AVC_OPT_SETENFORCE` from libselinux's `avc.h`.
const AVC_OPT_SETENFORCE: std::ffi::c_int = 1;

/// Denied without `dontaudit` by Fedora's targeted policy; see
/// `compute_av_matches_libselinux` in `diff_libselinux`.
const SOURCE: &str = "system_u:system_r:container_t:s0";

#[test]
fn permissive_mode_matches_avc_opt_setenforce() {
    let Ok(selinux) = Selinux::as_self() else {
        eprintln!("SKIP permissive_mode_matches_avc_opt_setenforce: SELinux is disabled");
        return;
    };
    if !selinux.is_enforcing().unwrap_or(false) {
        eprintln!("SKIP permissive_mode_matches_avc_opt_setenforce: the kernel is permissive");
        return;
    }
    let avc = selinux.avc();
    let target = SecurityContext::current().expect("current context");
    let Ok(source) = SecurityContext::parse_raw(SOURCE) else {
        eprintln!("SKIP permissive_mode_matches_avc_opt_setenforce: the policy has no {SOURCE}");
        return;
    };
    let ours = || source.check_access(&target, "process", "ptrace").unwrap();

    let c_source = std::ffi::CString::new(SOURCE).unwrap();
    let c_target = std::ffi::CString::new(target.raw()).unwrap();
    let their_source = selinux::SecurityContext::from_c_str(&c_source, true);
    let their_target = selinux::SecurityContext::from_c_str(&c_target, true);
    let theirs = || {
        their_source
            .check_access(&their_target, "process", "ptrace", std::ptr::null_mut())
            .expect("selinux_check_access")
    };

    assert_eq!(avc.mode(), AvcMode::Kernel);
    assert!(avc.is_enforcing());
    let allowed = ours();
    assert_eq!(allowed, theirs(), "the kernel's mode");
    if allowed {
        eprintln!("SKIP permissive_mode_matches_avc_opt_setenforce: the policy allows the query");
        return;
    }

    // `selinux_check_access` opened libselinux's AVC without options
    // above; an `avc_open` now only sets the option, and its first
    // call would have cleared it.
    let _their_avc =
        selinux::avc::AccessVectorCache::initialize(&[(AVC_OPT_SETENFORCE, std::ptr::null())])
            .expect("avc_open(AVC_OPT_SETENFORCE)");
    avc.set_mode(AvcMode::Permissive).unwrap();
    assert!(!avc.is_enforcing());
    let (ours_permissive, theirs_permissive) = (ours(), theirs());
    eprintln!("permissive: rsguard={ours_permissive} libselinux={theirs_permissive}");
    assert!(theirs_permissive, "libselinux under AVC_OPT_SETENFORCE=0");
    assert_eq!(ours_permissive, theirs_permissive);
    // The kernel's mode is unchanged.
    assert!(selinux.is_enforcing().unwrap());
    assert!(rsguard::Status::new().unwrap().is_enforcing());

    // Back to the kernel's mode: the permissive grant is not kept.
    avc.set_mode(AvcMode::Kernel).unwrap();
    assert!(avc.is_enforcing());
    assert!(!ours());
}
