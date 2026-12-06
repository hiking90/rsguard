// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! # rsguard — pure-Rust SELinux user-space library
//!
//! `rsguard` reimplements, without libselinux or PCRE2, the parts of
//! libselinux that applications and system tools use: security
//! contexts and access checks, the AVC, booleans, enforcing mode and
//! policy loading, `file_contexts` labeling and restorecon, Android's
//! context files, and the policy configuration files. PCRE2 is replaced
//! by `regex-automata`, and syscalls go through `rustix`. The system C
//! library still provides `fnmatch`, the user and group lookups,
//! `syslog` and, on Android, the system properties.
//!
//! It follows libselinux 3.12. On Android it keeps the behavior of
//! AOSP's libselinux, which is based on 3.7, in some places, such as
//! the order in which `file_contexts` lookups try specs. [Differences
//! from libselinux][differences] lists those places and every other
//! place where rsguard deliberately differs.
//!
//! [differences]: https://github.com/hiking90/rsguard/blob/main/docs/differences.md
//!
//! This crate supports Linux and Android only — building on any other
//! target is a hard compile error.
//!
//! ## Quick start
//!
//! ```no_run
//! use rsguard::{SecurityContext, Selinux};
//!
//! if Selinux::is_enabled() {
//!     let me = SecurityContext::current().unwrap();
//!     println!("running as {}", me);
//! }
//! ```
//!
//! ## File labeling
//!
//! ```no_run
//! use rsguard::prelude::*;
//!
//! let label = LabelFile::open_default().unwrap();
//! let rec = label.lookup("/etc/passwd", 0).unwrap();
//! println!("policy says /etc/passwd should be {}", rec.raw());
//! ```
//!
//! ## Permission check
//!
//! ```no_run
//! use rsguard::prelude::*;
//!
//! let me = SecurityContext::current().unwrap();
//! let target = SecurityContext::current().unwrap();
//! let allowed = me.check_access(&target, "process", "ptrace").unwrap();
//! ```
//!
//! See [`LabelFile`] for file-context lookup, [`Status`] for kernel-state
//! monitoring, and [`Avc`] for access-vector caching.
//!
//! Reading compiled `file_contexts.bin` (v5 and v6) alongside the text
//! form, and parallel restorecon walks
//! ([`RestoreconRun::threads`](restorecon::RestoreconRun::threads)), are
//! built in; the crate has no Cargo features.
//!
//! Items whose name starts with `__`, and items hidden from these docs,
//! exist for rsguard's own tests, benches and examples. They are not
//! part of the API, and any release may change or remove them.

#![warn(missing_docs, missing_debug_implementations, unnameable_types)]

#[cfg(not(any(target_os = "linux", target_os = "android")))]
compile_error!("This crate only supports Linux and Android operating systems");

/// Compiles the README's examples as doc tests, so they keep up with
/// the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub mod android_contexts;
pub mod avc;
mod avc_netlink;
pub mod booleans;
mod bytes;
pub mod check;
mod config;
mod context;
mod errors;
mod fcontext_bin;
mod fcontext_bin_common;
mod fcontext_bin_ra;
mod fcontext_bin_v5;

/// Hidden bench-only escape hatch — wrappers around internal
/// `.bin.ra` primitives so the `bin_ra_components` benchmark can
/// measure each parsing stage in isolation. Not part of the public
/// API; semver does not apply.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub mod __bench {
    use crate::errors::Result;
    use crate::fcontext_bin_ra::SHA256_LEN as INNER_SHA256_LEN;
    use regex_automata::dfa::dense::DFA;

    pub const SHA256_LEN: usize = INNER_SHA256_LEN;

    pub struct RaArchive {
        inner: crate::fcontext_bin_ra::RaArchive,
    }

    impl RaArchive {
        /// The serialized DFA of every regex spec, node by node.
        pub fn regex_blobs(&self) -> impl Iterator<Item = &[u8]> {
            self.inner
                .nodes
                .iter()
                .flat_map(|node| &node.regex_specs)
                .map(|rx| rx.dfa_bytes.as_ref())
        }

        /// The file_contexts regex of every regex spec, in the order of
        /// [`regex_blobs`](Self::regex_blobs).
        pub fn regex_patterns(&self) -> impl Iterator<Item = &str> {
            self.inner
                .nodes
                .iter()
                .flat_map(|node| &node.regex_specs)
                .map(|rx| rx.regex_str.as_ref())
        }
    }

    pub fn sha256_of(text: &[u8]) -> [u8; SHA256_LEN] {
        crate::fcontext_bin_ra::sha256_of(text)
    }

    pub fn read_archive(buf: &[u8], expected: Option<&[u8; SHA256_LEN]>) -> Result<RaArchive> {
        crate::fcontext_bin_ra::read(buf, expected).map(|inner| RaArchive { inner })
    }

    pub fn deserialize_dfa(bytes: &[u8]) -> Result<DFA<Vec<u32>>> {
        crate::fcontext_bin_ra::deserialize_dfa(bytes)
    }

    /// How many `.bin.ra` archives `label` grafted. An archive that was
    /// rejected and replaced by a text parse is not counted, so a test
    /// can tell the two loads apart when their lookups agree.
    pub fn grafted_archives(label: &crate::LabelFile) -> usize {
        label.grafted_archives()
    }

    /// Put a class in the discovered-class cache as if selinuxfs had
    /// listed it, `perms[i]` being permission bit `1 << i`.
    pub fn seed_class(name: &str, value: crate::SecurityClass, perms: &[&str]) {
        crate::stringrep::seed_class(name, value, perms)
    }

    /// The user-space part of the AVC ([`crate::Avc`] without the kernel
    /// status page), so the `avc_hit_path` benchmark can run
    /// `check_access`'s cache-hit path on a host without SELinux.
    #[derive(Default)]
    pub struct AvcHitPath {
        table: crate::avc::AvcTable,
    }

    impl AvcHitPath {
        pub fn new() -> Self {
            Self::default()
        }

        /// A context taken as is, without asking the policy.
        pub fn context(raw: &str) -> crate::SecurityContext {
            crate::SecurityContext::from_raw(raw)
        }

        pub fn sid(&self, context: &crate::SecurityContext) -> Result<crate::SecurityId> {
            self.table.context_to_sid(context)
        }

        /// Cache a decision that grants `allowed` and decides every bit.
        pub fn seed(
            &self,
            ssid: &crate::SecurityId,
            tsid: &crate::SecurityId,
            tclass: crate::SecurityClass,
            allowed: crate::AccessVector,
        ) -> Result<()> {
            let avd = crate::AvDecision {
                allowed,
                decided: crate::AccessVector::MAX,
                auditallow: 0,
                auditdeny: 0,
                seqno: 0,
                flags: 0,
            };
            let entry = crate::avc::AvcEntry::new(avd);
            self.table
                .insert(ssid, tsid, tclass, allowed, entry)
                .map(|_| ())
        }

        /// `Avc::has_perm`'s cache lookup. `None` on a miss.
        pub fn lookup(
            &self,
            ssid: &crate::SecurityId,
            tsid: &crate::SecurityId,
            tclass: crate::SecurityClass,
            requested: crate::AccessVector,
        ) -> Option<bool> {
            self.table
                .lookup(ssid, tsid, tclass, requested)
                .map(|(_, allowed, _, _)| allowed)
        }

        /// `SecurityContext::check_access` after `Selinux::as_self` and
        /// the status page check: both SIDs, the class and permission
        /// names, then the cache lookup.
        pub fn check(
            &self,
            scon: &crate::SecurityContext,
            tcon: &crate::SecurityContext,
            class: &str,
            perm: &str,
        ) -> Result<Option<bool>> {
            let ssid = self.table.context_to_sid(scon)?;
            let tsid = self.table.context_to_sid(tcon)?;
            let tclass = crate::SecurityClass::from_name(class)?;
            let av = tclass.perm_from_name(perm)?;
            Ok(self.lookup(&ssid, &tsid, tclass, av))
        }
    }
}
pub mod init;
pub mod label;
pub mod label_file;
#[cfg(not(target_os = "android"))]
mod load_policy;
mod mmap;
pub mod object_contexts;
pub mod path;
pub mod peer;
pub mod policy_files;
pub mod procattr;
mod published;
mod regex_compat;
pub mod restorecon;
pub mod seusers;
pub mod status;
pub mod stringrep;
mod sync_gate;
mod text;
pub mod trans;
pub mod xattr;

pub use avc::{
    AvDecision, Avc, AvcAccess, AvcCheck, AvcEvent, AvcMode, AvcStats, CallbackHandle, SecurityId,
};
pub use avc_netlink::NetlinkListener;
pub use check::{canonicalize_context, canonicalize_context_raw, check_context, check_context_raw};
pub use context::SecurityContext;
pub use errors::{Error, IoContext, IoSource, Result};
pub use init::Selinux;
pub use label::{LabelDigest, LookupRecord, VerifyResult};
pub use label_file::{
    canonicalize_spec_context, ContextValidation, FileKind, LabelFile, LabelFileBuilder, LabelStats,
};
#[cfg(not(target_os = "android"))]
pub use load_policy::{init_load_policy, InitPolicyLoad};
pub use path::{PolicyRoot, SelinuxPaths};
pub use peer::getpeercon;
pub use policy_files::{context_for_media, default_type_for_role};
pub use procattr::{getpidcon, getpidprevcon, getprevcon, setexecfilecon, ProcAttr};
pub use seusers::{getseuser, getseuserbyname, SeUserEntry};
pub use status::Status;
pub use stringrep::{
    flush_class_cache, fmt_access_vector, mode_to_security_class, reset_class_mapping,
    security_av_perm_to_string, security_av_string, security_class_to_string, set_class_mapping,
    string_to_av_perm, string_to_security_class, AccessVector, SecurityClass,
};
pub use trans::{raw_context_to_color, raw_to_trans_context, trans_to_raw_context};

/// Common imports for everyday rsguard use.
///
/// `use rsguard::prelude::*;` pulls in the types and traits an
/// application typically needs without having to enumerate them.
/// See the re-export list below for the exact set.
pub mod prelude {
    pub use crate::{
        AccessVector, AvDecision, Avc, Error, FileKind, LabelFile, LabelFileBuilder, LookupRecord,
        ProcAttr, Result, SecurityClass, SecurityContext, SecurityId, Selinux, Status,
    };
}

/// Test helper: gate a test on SELinux being usable on the host.
///
/// Returns `true` when SELinux is enabled. Otherwise it prints a
/// visible `SKIP <test> …` line (the test name comes from the libtest
/// thread name) and returns `false`. This replaces the silent
/// `if !Selinux::is_enabled() { return; }` idiom so `cargo test`
/// output can distinguish a test that actually ran from one that
/// no-op'd because the host has no SELinux — otherwise green tells us
/// nothing on a non-SELinux runner.
///
/// Usage: `if !crate::selinux_enabled_or_skip() { return; }`.
#[cfg(test)]
pub(crate) fn selinux_enabled_or_skip() -> bool {
    if crate::Selinux::is_enabled() {
        return true;
    }
    eprintln!(
        "SKIP {}: SELinux not enabled on this host",
        std::thread::current().name().unwrap_or("<test>")
    );
    false
}

/// Inverse of [`selinux_enabled_or_skip`], for tests that pin down the
/// behavior of hosts *without* SELinux.
#[cfg(test)]
pub(crate) fn selinux_disabled_or_skip() -> bool {
    if !crate::Selinux::is_enabled() {
        return true;
    }
    eprintln!(
        "SKIP {}: SELinux is enabled on this host",
        std::thread::current().name().unwrap_or("<test>")
    );
    false
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn test_current() {
        // SELinux-installed host: confirm the dev-dep can read the
        // current label. SELinux-absent host: nothing to read, skip.
        let current = match selinux::SecurityContext::current(true) {
            Ok(c) => c,
            Err(_) => return,
        };
        println!("{:?}", current.to_c_string().unwrap());
    }
}
