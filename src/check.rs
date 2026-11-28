// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Context validation and canonicalization against the running policy.
//!
//! Wraps the `<selinuxfs>/context` kernel interface that libselinux
//! exposes as `security_check_context` and `security_canonicalize_context`.
//! Use these before passing user-supplied or externally-sourced context
//! strings into `setfilecon`/`setexeccon`/etc. — a successful return
//! means the kernel will accept the same string in any later API call.
//!
//! Each direction has two variants:
//!
//! - **trans** ([`check_context`], [`canonicalize_context`]) — accepts
//!   the display form (MCS-translated). The string is routed through
//!   `setrans` to its raw form before the kernel sees it.
//! - **raw** ([`check_context_raw`], [`canonicalize_context_raw`]) —
//!   passes the input to the kernel unchanged. Use when you already
//!   have the kernel-side form or when `setrans` is unavailable.
//!
//! The selinuxfs node these talk to (`<mnt>/context`) is the same one
//! the kernel uses to parse the value of `security.selinux` xattrs, so
//! validation here is exactly the validation the kernel applies later.

use crate::{errors::*, init::Selinux};

/// Validate that `ctx` (in trans / display form) is a syntactically
/// well-formed context that the loaded policy accepts. Equivalent to
/// libselinux's `security_check_context`.
///
/// Returns `Ok(())` on acceptance. Policy rejection surfaces as
/// [`Error::InvalidData`]; other failures (mount missing, I/O) are
/// passed through as their natural variants.
///
/// ```no_run
/// # fn run() -> rsguard::Result<()> {
/// rsguard::check_context("staff_u:staff_r:staff_t:s0")?;
/// # Ok(()) }
/// ```
pub fn check_context(ctx: &str) -> Result<()> {
    let raw = crate::trans::trans_to_raw_context(ctx)?;
    check_context_raw(&raw)
}

/// Validate that `ctx` (raw kernel form) is accepted by the loaded
/// policy. Equivalent to libselinux's `security_check_context_raw`.
///
/// See [`check_context`] for the trans-form variant. Most applications
/// want that one unless they already hold the raw form (e.g. read
/// straight off a `security.selinux` xattr).
pub fn check_context_raw(ctx: &str) -> Result<()> {
    Selinux::as_self()?.check_context_raw(ctx)
}

/// Return the canonical form of `ctx` (in trans / display form) as
/// produced by the loaded policy. Equivalent to libselinux's
/// `security_canonicalize_context`.
///
/// Two contexts that differ only in MCS category ordering (e.g.
/// `s0:c1,c2` vs `s0:c2,c1`) canonicalize to the same string, so this
/// is the safe basis for context equality comparisons.
///
/// The output is in the same trans/display form as the input.
pub fn canonicalize_context(ctx: &str) -> Result<String> {
    let raw = crate::trans::trans_to_raw_context(ctx)?;
    let canon_raw = canonicalize_context_raw(&raw)?;
    crate::trans::raw_to_trans_context(&canon_raw)
}

/// Raw-form counterpart of [`canonicalize_context`]. Equivalent to
/// libselinux's `security_canonicalize_context_raw`.
pub fn canonicalize_context_raw(ctx: &str) -> Result<String> {
    Selinux::as_self()?.canonicalize_context_raw(ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Smoke test: on hosts with SELinux enabled, the *current*
    /// process's context is by definition valid — round-tripping it
    /// through `check_context_raw` must succeed.
    #[test]
    fn current_context_validates() {
        // `current()` succeeds on no-LSM hosts too (the kernel exposes
        // `/proc/self/attr/current` even when nothing is enforcing), so
        // gate on selinuxfs being reachable before validating.
        if !crate::selinux_enabled_or_skip() {
            return;
        }
        let Ok(me) = crate::SecurityContext::current() else {
            return;
        };
        check_context_raw(me.raw()).expect("current ctx must validate against loaded policy");
    }

    /// Garbage strings must be rejected. Use a value the kernel
    /// definitely won't parse — too few colons, no user component.
    #[test]
    fn malformed_context_is_rejected() {
        if Selinux::as_self().is_err() {
            return;
        }
        let err = check_context_raw("not-a-context").unwrap_err();
        assert!(
            matches!(err, Error::InvalidData { .. }),
            "expected InvalidData, got {err:?}",
        );
    }

    /// Canonicalization is idempotent: feeding the output back in
    /// produces the same string. Holds whether or not the kernel
    /// supports the readback (fallback returns the input unchanged).
    #[test]
    fn canonicalize_is_idempotent() {
        if !crate::selinux_enabled_or_skip() {
            return;
        }
        let Ok(me) = crate::SecurityContext::current() else {
            return;
        };
        let once = canonicalize_context_raw(me.raw()).expect("first canonicalize");
        let twice = canonicalize_context_raw(&once).expect("second canonicalize");
        assert_eq!(once, twice);
    }
}
