// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! `LabelFileBuilder::validate_with` against libselinux's
//! `SELINUX_CB_VALIDATE` callback with the same rule: a context the
//! check replaces is what lookups return, and one it rejects fails the
//! load.
//!
//! The callback is global to libselinux, so this binary holds a single
//! test. The rule never asks the kernel, so it runs wherever libselinux
//! is installed, SELinux enabled or not.

#![cfg(target_os = "linux")]

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};

use rsguard::{ContextValidation, LabelFile};
use selinux::call_back::CallBack;

const FC: &[u8] = include_bytes!("corpus/typed_kinds.fc");

/// `selinux_opt` type values from `<selinux/label.h>`.
const SELABEL_OPT_VALIDATE: c_int = 1;
const SELABEL_OPT_BASEONLY: c_int = 2;
const SELABEL_OPT_PATH: c_int = 3;

/// Whether the rule rejects `blk_t`.
static REJECT: AtomicBool = AtomicBool::new(false);

/// The rule both sides apply: `dir_t` becomes `etc_t`, `blk_t` is
/// rejected under [`REJECT`], the rest is kept.
fn rule(ctx: &str) -> ContextValidation {
    if ctx.contains(":dir_t:") {
        ContextValidation::Replace(ctx.replace(":dir_t:", ":etc_t:"))
    } else if REJECT.load(Ordering::Relaxed) && ctx.contains(":blk_t:") {
        ContextValidation::Invalid
    } else {
        ContextValidation::Valid
    }
}

/// [`rule`] as libselinux's callback. A replacement is `strdup`ed, and
/// the old string freed, since libselinux frees the context it keeps.
unsafe extern "C" fn callback(ctx: *mut *mut c_char) -> c_int {
    // SAFETY: libselinux passes a valid pointer to a NUL-terminated,
    // malloc'ed string.
    let current = unsafe { CStr::from_ptr(*ctx) }
        .to_string_lossy()
        .into_owned();
    match rule(&current) {
        ContextValidation::Valid => 0,
        ContextValidation::Invalid => -1,
        ContextValidation::Replace(new) => {
            let new = CString::new(new).expect("no NUL");
            // SAFETY: `*ctx` came from malloc, and libselinux takes
            // ownership of the replacement, which strdup mallocs.
            unsafe {
                libc::free((*ctx).cast());
                *ctx = libc::strdup(new.as_ptr());
            }
            0
        }
    }
}

fn libselinux_load(
    path: &std::path::Path,
) -> Option<selinux::label::Labeler<selinux::label::back_end::File>> {
    static ON: u8 = 1;
    let on = std::ptr::from_ref(&ON).cast::<c_void>();
    let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
    let opts = [
        (SELABEL_OPT_PATH, cpath.as_ptr().cast()),
        (SELABEL_OPT_BASEONLY, on),
        (SELABEL_OPT_VALIDATE, on),
    ];
    selinux::label::Labeler::<selinux::label::back_end::File>::new(&opts, true).ok()
}

fn rsguard_load(path: &std::path::Path) -> Option<LabelFile> {
    LabelFile::builder()
        .path(path)
        .base_only(true)
        .validate_with(|ctx| Ok(rule(ctx)))
        .build()
        .ok()
}

#[test]
fn validate_with_matches_selinux_cb_validate() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("validate-callback-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("file_contexts");
    std::fs::write(&path, FC).unwrap();

    let previous = selinux::call_back::ContextValidation::get_call_back();
    selinux::call_back::ContextValidation::set_call_back(Some(callback));

    let theirs = libselinux_load(&path).expect("selabel_open with the callback");
    let ours = rsguard_load(&path).expect("validate_with");
    for (key, mode) in [
        ("/test/dir", libc::S_IFDIR),
        ("/test/reg", libc::S_IFREG),
        ("/test/blk", libc::S_IFBLK),
        ("/test/any", libc::S_IFREG),
    ] {
        let their_ctx = theirs
            .look_up(&CString::new(key).unwrap(), mode as c_int)
            .map(|c| String::from_utf8_lossy(c.as_bytes()).into_owned())
            .expect("libselinux lookup");
        let our_ctx = ours.lookup(key, mode).expect("rsguard lookup");
        eprintln!("{key}: libselinux={their_ctx} rsguard={}", our_ctx.raw());
        assert_eq!(our_ctx.raw(), their_ctx, "{key}");
    }
    assert_eq!(
        ours.lookup("/test/dir", libc::S_IFDIR).unwrap().raw(),
        "system_u:object_r:etc_t:s0"
    );

    REJECT.store(true, Ordering::Relaxed);
    assert!(libselinux_load(&path).is_none(), "libselinux rejects blk_t");
    assert!(rsguard_load(&path).is_none(), "rsguard rejects blk_t");

    selinux::call_back::ContextValidation::set_call_back(previous);
    std::fs::remove_dir_all(&dir).unwrap();
}
