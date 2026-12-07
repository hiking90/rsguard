// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Differential test: rsguard's `Label::lookup` vs libselinux's
//! `selabel_lookup`, both bound to the **host's system policy**.
//!
//! This harness only runs on hosts where SELinux is installed
//! (`/etc/selinux/config` exists, the dev-dep `selinux` crate can
//! initialize a Labeler). On every other environment it's a clean
//! no-op so CI on non-SELinux runners stays green.
//!
//! The harness loads the same `file_contexts` from disk with both
//! implementations, sweeps a representative path corpus, and asserts
//! both engines return byte-identical raw contexts. Mismatches dump
//! `(path, mode, expected, actual)` for every failure so triage can
//! work from a single test output.
//!
//! If you change the regex compatibility layer, the SpecNode tree
//! shape, or the winner-selection algorithm, this is the test that
//! catches subtle drift from upstream semantics.

#![cfg(target_os = "linux")]

mod support;
use support::{init_logger, logged};

use std::path::Path;

/// Paths exercised against both engines. Picked to cover the rule
/// shapes most policies share: literals, longest-prefix winners,
/// subtree wildcards, regex-only matches, `<<none>>` negatives,
/// device files, and a few intentionally unmatched paths.
const PATH_CORPUS: &[(&str, u32)] = &[
    // Common literal-matched paths
    ("/etc/passwd", 0),
    ("/etc/shadow", 0),
    ("/etc/group", 0),
    ("/etc/hostname", 0),
    // Standard tree winners
    ("/bin/bash", 0),
    ("/bin/sh", 0),
    ("/usr/bin/ls", 0),
    ("/usr/bin/sudo", 0),
    ("/usr/sbin/sshd", 0),
    ("/sbin/init", 0),
    ("/lib/libc.so.6", 0),
    ("/usr/lib/systemd/systemd", 0),
    // Longest-prefix
    ("/usr/share/doc", 0),
    ("/usr/local/bin/somecmd", 0),
    ("/usr/local/share/x", 0),
    // var / log / spool
    ("/var/log/messages", 0),
    ("/var/log/secure", 0),
    ("/var/log/some.log", 0),
    ("/var/spool/mail/jeff", 0),
    ("/var/cache/man", 0),
    // /home regex
    ("/home/jeff", 0),
    ("/home/jeff/.bashrc", 0),
    // tmp + var/tmp
    ("/tmp/x", 0),
    ("/var/tmp/y", 0),
    // /dev devices
    ("/dev/null", 0),
    ("/dev/zero", 0),
    ("/dev/random", 0),
    ("/dev/sda1", 0),
    // <<none>> trees
    ("/proc/self/status", 0),
    ("/sys/fs/selinux/enforce", 0),
    // Edge: deep nesting / unmatched
    ("/usr/lib/firefox/firefox", 0),
    ("/etc/systemd/system/multi-user.target", 0),
    // File-kind-discriminated rules. `libc::S_IF*` is `u32` on Linux
    // (this whole file is `cfg(target_os = "linux")`-gated), which
    // matches `PATH_CORPUS`'s `u32` mode column directly.
    ("/var/log", libc::S_IFDIR),
    ("/var/log/messages", libc::S_IFREG),
    ("/tmp", libc::S_IFDIR),
    // Intentionally unmatched (most policies leave these to defaults)
    ("/nonexistent/path/that/no/policy/covers", 0),
];

/// Find the active file_contexts. SELinux policy ships per-distro;
/// rather than hard-code, walk `/etc/selinux/<policy>/contexts/files/`.
fn find_system_file_contexts() -> Option<std::path::PathBuf> {
    let cfg = std::fs::read_to_string("/etc/selinux/config").ok()?;
    let policy = cfg
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            l.strip_prefix("SELINUXTYPE=")
        })
        .next()?
        .trim()
        .to_owned();
    let p = std::path::PathBuf::from(format!(
        "/etc/selinux/{}/contexts/files/file_contexts",
        policy
    ));
    if p.exists() {
        Some(p)
    } else {
        None
    }
}

#[derive(Default, Debug)]
struct Stats {
    total: u32,
    match_: u32,
    rsguard_only_err: u32,
    libselinux_only_err: u32,
    both_err: u32,
    mismatch: Vec<String>,
}

#[test]
fn host_file_contexts_lookup_matches_libselinux() {
    init_logger();

    let fc_path = match find_system_file_contexts() {
        Some(p) => p,
        None => {
            log::warn!("no system file_contexts found; skipping diff harness");
            return;
        }
    };
    log::info!("comparing against {}", fc_path.display());

    let ours = match rsguard::LabelFile::open(fc_path.clone()) {
        Ok(l) => l,
        Err(e) => {
            log::warn!(
                "rsguard could not load {}: {}; skipping",
                fc_path.display(),
                e
            );
            return;
        }
    };

    // libselinux uses the *default* handle (loads from its own config
    // lookup chain). We could call `Labeler::new(&[(SELABEL_OPT_PATH,
    // path)])` for parity but selinux-0.6 exposes that only as a raw
    // pointer dance. restorecon_default reads from the same policy
    // we discovered above, so results align.
    let theirs = match selinux::label::Labeler::<selinux::label::back_end::File>::restorecon_default(
        /* raw_format = */ true,
    ) {
        Ok(l) => l,
        Err(e) => {
            log::warn!("libselinux Labeler init failed: {}; skipping", e);
            return;
        }
    };

    // Text load follows the full default chain (homedirs/.local), so
    // include every corpus entry.
    let stats = run_corpus_diff(&ours, &theirs, /* skip_chain_only = */ false);
    finish_diff(stats, "host text file_contexts");
}

/// Differential probe of `PATH_CORPUS` between an rsguard label store and
/// libselinux's default labeler. Shared by the text-fc test and the v6
/// `.bin` test so both exercise the identical comparison logic.
fn run_corpus_diff(
    ours: &rsguard::LabelFile,
    theirs: &selinux::label::Labeler<selinux::label::back_end::File>,
    skip_chain_only: bool,
) -> Stats {
    let mut stats = Stats::default();
    for &(path, mode) in PATH_CORPUS {
        // A single compiled `file_contexts.bin` carries only the base
        // specs; libselinux additionally merges `file_contexts.homedirs`
        // (genhomedircon output) and `.local`. `/home/*` resolves from
        // homedirs, so skip those when comparing a base-only `.bin`.
        if skip_chain_only && path.starts_with("/home") {
            continue;
        }
        stats.total += 1;
        let our_res = lookup_as_loaded(ours, path, mode);
        let mode_opt = if mode == 0 {
            None
        } else {
            // libc::mode_t == selinux_sys::mode_t on Linux (both `u32`),
            // and `PATH_CORPUS` is already `u32`, so this matches both
            // signatures without a sign-lossy cast or a selinux_sys
            // direct-dependency.
            selinux::FileAccessMode::new(mode)
        };
        let their_res = theirs.look_up_by_path(Path::new(path), mode_opt);

        match (our_res, their_res) {
            (Ok(our_rec), Ok(their_ctx)) => {
                let their_bytes = their_ctx.as_bytes();
                // libselinux strips trailing NUL inside `as_bytes`;
                // rsguard already trims trailing NUL on parse. Compare
                // directly.
                if their_bytes == our_rec.raw().as_bytes() {
                    stats.match_ += 1;
                } else {
                    stats.mismatch.push(format!(
                        "MISMATCH {} (mode={}):\n  rsguard:    {:?}\n  libselinux: {:?}",
                        path,
                        mode,
                        our_rec.raw(),
                        String::from_utf8_lossy(their_bytes),
                    ));
                }
            }
            (Err(_), Err(_)) => {
                stats.both_err += 1;
            }
            (Ok(our_rec), Err(_)) => {
                stats.rsguard_only_err += 1;
                stats.mismatch.push(format!(
                    "RSGUARD-EXTRA {} (mode={}): rsguard returned {:?}, libselinux returned Err",
                    path,
                    mode,
                    our_rec.raw()
                ));
            }
            (Err(e), Ok(their_ctx)) => {
                stats.libselinux_only_err += 1;
                stats.mismatch.push(format!(
                    "RSGUARD-MISS {} (mode={}): rsguard Err({}), libselinux returned {:?}",
                    path,
                    mode,
                    e,
                    String::from_utf8_lossy(their_ctx.as_bytes()),
                ));
            }
        }
    }

    stats
}

/// Log the diff summary and, under `RSGUARD_DIFF_STRICT=1`, promote any
/// mismatch to a hard failure.
fn finish_diff(stats: Stats, what: &str) {
    log::info!(
        "diff harness [{}]: total={} match={} both_err={} rsguard_only_err={} libselinux_only_err={} mismatch={}",
        what,
        stats.total,
        stats.match_,
        stats.both_err,
        stats.rsguard_only_err,
        stats.libselinux_only_err,
        stats.mismatch.len(),
    );

    if !stats.mismatch.is_empty() {
        for m in &stats.mismatch {
            eprintln!("{}", m);
        }
        // Strict mode promotes any mismatch into a hard test failure.
        // Opt in by setting `RSGUARD_DIFF_STRICT=1` in CI on hosts
        // where the diff against libselinux is expected to be empty.
        // On other hosts the warn-only path stays the default so the
        // synthetic corpus remains the single hard regression guard.
        if std::env::var("RSGUARD_DIFF_STRICT").as_deref() == Ok("1") {
            panic!(
                "RSGUARD_DIFF_STRICT=1: {} mismatches against host policy [{}]",
                stats.mismatch.len(),
                what,
            );
        }
        log::warn!(
            "{} mismatches against host policy [{}] — see eprintln output for triage \
             (set RSGUARD_DIFF_STRICT=1 to promote to a hard failure)",
            stats.mismatch.len(),
            what,
        );
    }
}

/// Differential test of rsguard's **v6 `file_contexts.bin` reader**
/// against libselinux, using the host's *real installed* policy.
///
/// Skipped unless `RSGUARD_V6_BIN` points at a v6 (TREE_LAYOUT,
/// big-endian) compiled binary. The SELinux VM harness sets this to a v6
/// recompilation of the host's own `file_contexts`, so this exercises
/// the `.bin`/`file_kind` decode path on real-world data and the real
/// libselinux — a path the text-fc diff and the `.bin.ra` round-trip
/// never reach. The SELinux VM harness recompiles the host's own
/// `file_contexts` to v6 with a v6-capable `sefcontext_compile` and
/// points `RSGUARD_V6_BIN`/`RSGUARD_V5_BIN` at it.
fn run_env_bin_diff(env_var: &str, what: &str) {
    init_logger();

    let Ok(bin) = std::env::var(env_var) else {
        log::warn!("{env_var} unset; skipping {what} diff");
        return;
    };

    let ours = match rsguard::LabelFile::open(std::path::PathBuf::from(&bin)) {
        Ok(l) => l,
        Err(e) => panic!("rsguard could not load {what} {bin}: {e}"),
    };
    let theirs = match selinux::label::Labeler::<selinux::label::back_end::File>::restorecon_default(
        /* raw_format = */ true,
    ) {
        Ok(l) => l,
        Err(e) => {
            log::warn!("libselinux Labeler init failed: {}; skipping", e);
            return;
        }
    };

    // A single `.bin` is base-only; skip homedirs-resolved paths.
    let stats = run_corpus_diff(&ours, &theirs, /* skip_chain_only = */ true);
    finish_diff(stats, what);
}

#[test]
fn host_v6_bin_lookup_matches_libselinux() {
    run_env_bin_diff("RSGUARD_V6_BIN", "host v6 file_contexts.bin");
}

#[test]
fn host_v5_bin_lookup_matches_libselinux() {
    run_env_bin_diff("RSGUARD_V5_BIN", "host v5 file_contexts.bin");
}

/// Phase 1a — simple text-file parsers (`customizable_types`,
/// `securetty_types`, `default_type`, `media_context`). On hosts
/// without SELinux the dev-dep returns `Err`; we just confirm rsguard
/// agrees the file is absent (returns the "no match" variant).
#[test]
fn phase1a_simple_parsers_match_libselinux() {
    init_logger();

    // is_customizable / check_securetty: feed the current process's
    // own context (always a valid 4-tuple on SELinux hosts).
    if rsguard::Selinux::is_enabled() {
        if let (Ok(ours), Ok(theirs)) = (
            rsguard::SecurityContext::current(),
            selinux::SecurityContext::current(/* raw = */ true),
        ) {
            // is_customizable — both `Result<bool>`; treat IO failure
            // on either side as "skip this assertion".
            match (ours.is_customizable(), theirs.is_customizable()) {
                (Ok(a), Ok(b)) => {
                    assert_eq!(a, b, "is_customizable disagreement for {}", ours.raw())
                }
                (Err(_), Err(_)) => {}
                (a, b) => log::warn!(
                    "is_customizable diverged: rsguard={:?} selinux={:?}",
                    a,
                    b.map_err(|e| e.to_string())
                ),
            }
            // check_securetty — rsguard returns Result<bool>, selinux
            // crate returns bool. Treat rsguard Err as "skip".
            if let Ok(a) = ours.check_securetty() {
                let b = theirs.check_securetty_context();
                assert_eq!(a, b, "check_securetty disagreement for {}", ours.raw());
            }
        }
    }

    // default_type_for_role — sweep a handful of well-known role names.
    // libselinux returns Err for "not in file", rsguard returns Ok(None).
    for role in &["user_r", "staff_r", "sysadm_r", "system_r", "object_r"] {
        let ours = rsguard::default_type_for_role(role);
        let theirs = selinux::default_type_for_role(role);
        match (&ours, &theirs) {
            (Ok(Some(a)), Ok(b)) => {
                let theirs_str = b.as_c_str().to_string_lossy().into_owned();
                assert_eq!(
                    a.as_str(),
                    theirs_str,
                    "default_type_for_role({role}) disagreement"
                );
            }
            (Ok(None), Err(_)) => { /* both say "no match" — fine */ }
            (Ok(Some(a)), Err(e)) => {
                log::warn!(
                    "default_type_for_role({role}): rsguard says Some({a:?}) but libselinux Err({e})"
                );
            }
            (Ok(None), Ok(_)) => {
                log::warn!(
                    "default_type_for_role({role}): rsguard says None but libselinux says some"
                );
            }
            (Err(e), _) => log::warn!("default_type_for_role({role}): rsguard Err({e}) — skipping"),
        }
    }

    // context_for_media — libselinux exposes this as
    // `SecurityContext::of_media_type(name)`. Hosts that ship a
    // populated media_context typically have entries for these.
    for media in &["cdrom", "floppy", "disk", "usb"] {
        let ours = rsguard::context_for_media(media);
        let theirs = selinux::SecurityContext::of_media_type(media);
        match (&ours, &theirs) {
            (Ok(Some(a)), Ok(b)) => {
                let theirs_bytes = b.as_bytes();
                // rsguard's media context is raw; libselinux returns
                // the trans form. Compare the trans forms.
                let ours_trans = a.trans();
                if ours_trans.as_bytes() != theirs_bytes {
                    log::warn!(
                        "context_for_media({media}) trans-form diverged: \
                         rsguard={:?} libselinux={:?}",
                        ours_trans,
                        String::from_utf8_lossy(theirs_bytes),
                    );
                }
            }
            (Ok(None), Err(_)) => {}
            (Ok(Some(a)), Err(e)) => {
                log::warn!(
                    "context_for_media({media}): rsguard Some({:?}) but libselinux Err({e})",
                    a.raw()
                );
            }
            (Ok(None), Ok(_)) => {
                log::warn!("context_for_media({media}): rsguard None but libselinux some");
            }
            (Err(e), _) => log::warn!("context_for_media({media}): rsguard Err({e})"),
        }
    }
}

// ---- SELABEL_OPT_VALIDATE ------------------------------------------------
//
// rsguard's `validate(true)` against libselinux's `SELABEL_OPT_VALIDATE`
// on the same file. Only success/failure is compared: the two report
// different error values by design.
//
// Most fixtures use `<<none>>`, which neither implementation sends to the
// kernel, so they reach the duplicate-spec check on every host — SELinux
// enabled or not. Those always run and always assert.

/// `selinux_opt` type values from `<selinux/label.h>`.
const SELABEL_OPT_VALIDATE: std::ffi::c_int = 1;
const SELABEL_OPT_BASEONLY: std::ffi::c_int = 2;
const SELABEL_OPT_PATH: std::ffi::c_int = 3;

// ---- selabel_cmp -----------------------------------------------------------

/// `LabelFile`'s `PartialOrd` against libselinux's `selabel_cmp` (the
/// selinux crate's `PartialOrd for Labeler`). Neither asks the kernel.
/// Stores that differ only in a context are compared by release: 3.7 and
/// earlier find them incomparable, as rsguard does, and 3.8 and later,
/// which leave the context out, find them equal. Two regex specs of one
/// stem in the other order are incomparable for libselinux (3.7 and 3.8
/// alike) and equal for rsguard, which ignores the order.
#[test]
fn selabel_cmp_matches_libselinux() {
    use std::cmp::Ordering;
    const BASE: &str =
        "/a/x.*\tu:object_r:x_t:s0\n/a/y.*\tu:object_r:y_t:s0\n/etc/passwd\tu:object_r:etc_t:s0\n";
    const MORE: &str = "/a/x.*\tu:object_r:x_t:s0\n/a/y.*\tu:object_r:y_t:s0\n/etc/passwd\tu:object_r:etc_t:s0\n/etc/group\tu:object_r:etc_t:s0\n/b(/.*)?\tu:object_r:b_t:s0\n";
    const OTHER: &str = "/srv/.*\tu:object_r:srv_t:s0\n";
    const CONTEXT: &str = "/a/x.*\tu:object_r:x_t:s0\n/a/y.*\tu:object_r:y_t:s0\n/etc/passwd\tu:object_r:shadow_t:s0\n";
    const REORDERED: &str =
        "/a/y.*\tu:object_r:y_t:s0\n/a/x.*\tu:object_r:x_t:s0\n/etc/passwd\tu:object_r:etc_t:s0\n";

    let compare = |name: &str, lhs: &str, rhs: &str| {
        let ours = rsguard::LabelFile::from_bytes(lhs.as_bytes())
            .unwrap()
            .partial_cmp(&rsguard::LabelFile::from_bytes(rhs.as_bytes()).unwrap());
        let theirs = file_labeler(&format!("{name}-l"), lhs.as_bytes())
            .partial_cmp(&file_labeler(&format!("{name}-r"), rhs.as_bytes()));
        eprintln!("selabel_cmp {name}: rsguard={ours:?} libselinux={theirs:?}");
        (ours, theirs)
    };
    for (name, lhs, rhs, want) in [
        ("equal", BASE, BASE, Some(Ordering::Equal)),
        ("subset", BASE, MORE, Some(Ordering::Less)),
        ("superset", MORE, BASE, Some(Ordering::Greater)),
        ("disjoint", BASE, OTHER, None),
    ] {
        assert_eq!(compare(name, lhs, rhs), (want, want), "{name}");
    }

    let (ours, theirs) = compare("context", BASE, CONTEXT);
    assert_eq!(ours, None);
    match loaded_libselinux_release() {
        Some(v) if v >= (3, 8) => assert_eq!(theirs, Some(Ordering::Equal), "{v:?}"),
        Some(v) => assert_eq!(theirs, None, "{v:?}"),
        None => eprintln!("selabel_cmp context: unknown libselinux release, not asserted"),
    }

    let (ours, theirs) = compare("reordered", BASE, REORDERED);
    assert_eq!((ours, theirs), (Some(Ordering::Equal), None));
}

// ---- winner order ----------------------------------------------------------
//
// A policy whose specs are *not* in `fc_sort` order, so the rule that
// picks among several matching specs decides the result: the last
// matching regex wins whatever its prefix length, and a literal beats
// every regex. Distribution policies are sorted, which hides a wrong
// rule from the corpus diffs above.

#[test]
fn winner_order_matches_libselinux() {
    use std::ffi::{c_void, CString};
    use std::os::unix::ffi::OsStrExt;

    const FC: &str = "\
/usr/bin(/.*)?\tsystem_u:object_r:bin_t:s0
/usr/.*\tsystem_u:object_r:usr_t:s0
/usr/lib/.*\tsystem_u:object_r:lib_t:s0
/opt/x\tsystem_u:object_r:lit_t:s0
/opt/x(/.*)?\tsystem_u:object_r:regex_t:s0
/var/a\t-d\tsystem_u:object_r:dir_t:s0
/var/a(/.*)?\tsystem_u:object_r:any_t:s0
/srv/(.*/)?log(/.*)?\tsystem_u:object_r:log_t:s0
/srv/data(/.*)?\tsystem_u:object_r:data_t:s0
/home/[^/]+\tsystem_u:object_r:home_t:s0
/home/u\t--\tsystem_u:object_r:file_t:s0
";
    const S_IFREG: u32 = 0o100000;
    const S_IFDIR: u32 = 0o040000;
    let keys: &[(&str, u32)] = &[
        ("/usr/bin/ls", 0),
        ("/usr/lib/libc.so", 0),
        ("/usr/share/x", 0),
        ("/opt/x", 0),
        ("/opt/x/y", 0),
        ("/var/a", S_IFDIR),
        ("/var/a", S_IFREG),
        ("/var/a/b", 0),
        ("/srv/data/log/x", 0),
        ("/srv/a/log/x", 0),
        ("/home/u", S_IFREG),
        ("/home/u", S_IFDIR),
    ];

    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("winner_order-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let fc = dir.join("file_contexts");
    std::fs::write(&fc, FC).expect("write file_contexts");

    static ON: u8 = 1;
    let on = std::ptr::from_ref(&ON).cast::<c_void>();
    let cpath = CString::new(fc.as_os_str().as_bytes()).expect("path without NUL");
    let opts = [
        (SELABEL_OPT_PATH, cpath.as_ptr().cast()),
        (SELABEL_OPT_BASEONLY, on),
    ];
    let theirs = selinux::label::Labeler::<selinux::label::back_end::File>::new(&opts, true);
    let ours = rsguard::LabelFile::from_bytes(FC.as_bytes()).expect("rsguard load");
    let _ = std::fs::remove_dir_all(&dir);
    let theirs = match theirs {
        Ok(l) => l,
        Err(e) => {
            eprintln!("SKIP winner_order_matches_libselinux: selabel_open failed: {e}");
            return;
        }
    };

    let mut diverged = Vec::new();
    for &(key, mode) in keys {
        let our = lookup_as_loaded(&ours, key, mode)
            .ok()
            .map(|r| r.raw().to_owned());
        let mode_opt = if mode == 0 {
            None
        } else {
            selinux::FileAccessMode::new(mode)
        };
        let their = theirs
            .look_up_by_path(Path::new(key), mode_opt)
            .ok()
            .map(|c| String::from_utf8_lossy(c.as_bytes()).into_owned());
        eprintln!("{key} mode={mode:#o}: rsguard={our:?} libselinux={their:?}");
        if our != their {
            diverged.push(key);
        }
    }
    assert!(diverged.is_empty(), "winner differs for {diverged:?}");
}

fn libselinux_validating_open(path: &Path, base_only: bool) -> bool {
    use std::ffi::{c_void, CString};
    use std::os::unix::ffi::OsStrExt;

    // libselinux reads boolean options as "value is non-NULL".
    static ON: u8 = 1;
    let on = std::ptr::from_ref(&ON).cast::<c_void>();
    let cpath = CString::new(path.as_os_str().as_bytes()).expect("path without NUL");
    let mut opts = vec![
        (SELABEL_OPT_VALIDATE, on),
        (SELABEL_OPT_PATH, cpath.as_ptr().cast()),
    ];
    if base_only {
        opts.push((SELABEL_OPT_BASEONLY, on));
    }
    selinux::label::Labeler::<selinux::label::back_end::File>::new(&opts, true).is_ok()
}

fn rsguard_validating_open(path: &Path, base_only: bool) -> bool {
    rsguard::LabelFile::builder()
        .path(path)
        .base_only(base_only)
        .validate(true)
        .build()
        .is_ok()
}

/// Write `contents` as a lone `file_contexts` in a fresh directory, run
/// both validating loads on it, and return `(rsguard_ok, libselinux_ok)`.
fn validate_both(name: &str, contents: &[u8]) -> (bool, bool) {
    let scratch = support::Scratch::new(&format!("validate-{name}"));
    let fc = scratch.write("file_contexts", contents);
    (
        rsguard_validating_open(&fc, true),
        libselinux_validating_open(&fc, true),
    )
}

#[test]
fn validate_duplicate_rules_match_libselinux() {
    init_logger();

    // (name, expected success, file_contexts lines)
    let cases: &[(&str, bool, &[&str])] = &[
        ("none_only", true, &["/a <<none>>", "/b(/.*)? <<none>>"]),
        ("literal_dup", false, &["/a <<none>>", "/a <<none>>"]),
        (
            "lit_kinds_distinct",
            true,
            &["/a -d <<none>>", "/a -- <<none>>"],
        ),
        (
            "lit_all_after_kind",
            false,
            &["/a -d <<none>>", "/a <<none>>"],
        ),
        (
            "lit_all_before_kind",
            false,
            &["/a <<none>>", "/a -d <<none>>"],
        ),
        (
            "regex_dup",
            false,
            &["/r(/.*)? <<none>>", "/r(/.*)? <<none>>"],
        ),
        (
            "re_kinds_distinct",
            true,
            &["/r(/.*)? -d <<none>>", "/r(/.*)? -- <<none>>"],
        ),
        (
            "re_symlink_and_all",
            false,
            &["/r/.* -l <<none>>", "/r/.* <<none>>"],
        ),
        (
            "re_respelled",
            true,
            &["/r(/.*)? <<none>>", "/r(/.+)? <<none>>"],
        ),
    ];
    let mut failures = Vec::new();
    for &(name, expected, lines) in cases {
        let fc = lines.join("\n") + "\n";
        let (ours, theirs) = validate_both(name, fc.as_bytes());
        if (ours, theirs) != (expected, expected) {
            failures.push(format!(
                "{name}: rsguard ok={ours} libselinux ok={theirs} expected ok={expected}"
            ));
        }
    }
    let report = failures.join("\n");
    assert!(failures.is_empty(), "validate diverged:\n{report}");
}

/// Real contexts. Without SELinux both fail (libselinux with ENOENT); with
/// SELinux the fixture's made-up types fail and the host's own policy
/// file must pass.
#[test]
fn validate_contexts_match_libselinux() {
    init_logger();

    let (ours, theirs) = validate_both("typed_kinds", include_bytes!("corpus/typed_kinds.fc"));
    assert_eq!((ours, theirs), (false, false), "typed_kinds.fc");

    let Some(fc_path) = find_system_file_contexts() else {
        log::warn!("no system file_contexts found; skipping host validate diff");
        return;
    };
    // Full chain, overlays included: libselinux validates them too.
    let ours = rsguard_validating_open(&fc_path, false);
    let theirs = libselinux_validating_open(&fc_path, false);
    log::info!(
        "validate {}: rsguard ok={ours} libselinux ok={theirs}",
        fc_path.display()
    );
    assert_eq!(ours, theirs, "validate diverged on {}", fc_path.display());
    if rsguard::Selinux::is_enabled() {
        assert!(ours, "host policy file_contexts must validate");
    }
}

/// `check_access` against libselinux's `selinux_check_access`, with the
/// current context as source and target. The unknown class and unknown
/// permission cases follow the policy's `deny_unknown`. libselinux
/// reports denial and error alike as `false`, so an rsguard `Err` counts
/// as `false`.
#[test]
fn check_access_matches_libselinux() {
    if !rsguard::Selinux::is_enabled() {
        return;
    }
    let ours_ctx = rsguard::SecurityContext::current().expect("current context");
    let theirs_ctx = selinux::SecurityContext::current(/* raw = */ true).expect("current context");

    // check_access reads deny_unknown from the status page, libselinux
    // from selinuxfs; the two must agree.
    let selinux = rsguard::Selinux::as_self().unwrap();
    let (_, deny_from_file) = selinux.undefined_handling().expect("undefined_handling");
    let deny_from_status = rsguard::Status::new().expect("status page").deny_unknown();
    assert_eq!(
        deny_from_status, deny_from_file,
        "deny_unknown sources disagree"
    );

    let cases = [
        ("process", "getattr"),
        ("process", "rsguard_no_such_perm"),
        ("rsguard_no_such_class", "read"),
        ("file", "read"),
        ("file", "rsguard_no_such_perm"),
    ];
    for (class, perm) in cases {
        let ours = ours_ctx.check_access(&ours_ctx, class, perm);
        let theirs = theirs_ctx
            .check_access(&theirs_ctx, class, perm, std::ptr::null_mut())
            .expect("selinux_check_access");
        eprintln!("check_access({class}, {perm}): rsguard={ours:?} libselinux={theirs}");
        assert_eq!(
            ours.unwrap_or(false),
            theirs,
            "check_access({class}, {perm}) diverged (deny_unknown={deny_from_file})"
        );
    }
}

/// One audited `check_access` call. A `None` context stands for the
/// current one.
struct AuditCase {
    source: Option<&'static str>,
    target: Option<&'static str>,
    class: &'static str,
    perm: &'static str,
    data: Option<&'static str>,
}

/// Fedora's targeted policy denies `container_t` ptrace on any process
/// without `dontaudit`, and allows `unconfined_t` `setsecparam` with
/// `auditallow`.
const AUDIT_CASES: [AuditCase; 3] = [
    AuditCase {
        source: Some("system_u:system_r:container_t:s0"),
        target: None,
        class: "process",
        perm: "ptrace",
        data: Some("rsguard-audit-case=0 pid=7 comm=\"x\""),
    },
    AuditCase {
        source: Some("system_u:system_r:container_t:s0"),
        target: None,
        class: "process",
        perm: "ptrace",
        data: None,
    },
    AuditCase {
        source: None,
        target: Some("system_u:object_r:security_t:s0"),
        class: "security",
        perm: "setsecparam",
        data: Some("rsguard-audit-case=2"),
    },
];

/// Marks the end of one case in the child's stderr.
const AUDIT_CASE_END: &str = "rsguard-audit-case-end";

/// libselinux `SELINUX_CB_AUDIT` callback: copies the NUL-terminated
/// string `auditdata` points at, as a real caller's callback would
/// render its own structure.
unsafe extern "C" fn copy_audit_data(
    data: *mut std::ffi::c_void,
    _class: u16,
    buf: *mut std::ffi::c_char,
    len: usize,
) -> std::ffi::c_int {
    if data.is_null() || len == 0 {
        return 0;
    }
    // SAFETY: the test passes a `CString` pointer that outlives the
    // `selinux_check_access` call, and libselinux hands `len` bytes of
    // `buf`.
    unsafe {
        let src = std::ffi::CStr::from_ptr(data.cast()).to_bytes();
        let n = src.len().min(len - 1);
        std::ptr::copy_nonoverlapping(src.as_ptr().cast(), buf, n);
        *buf.add(n) = 0;
    }
    0
}

/// Child half of `check_access_audit_matches_libselinux`: runs the
/// cases through libselinux, whose default log function writes each
/// AVC line to stderr. A log callback would be a C variadic function,
/// which stable Rust cannot define, hence the separate process.
fn audit_cases_through_libselinux() {
    use selinux::call_back::{Audit, CallBack};
    Audit::set_call_back(Some(copy_audit_data));
    let current = selinux::SecurityContext::current(true).expect("current context");
    let current = current
        .to_c_string()
        .expect("current context")
        .expect("non-empty current context")
        .into_owned();
    let owned = |c: Option<&str>| c.map_or(current.clone(), |c| std::ffi::CString::new(c).unwrap());
    for case in &AUDIT_CASES {
        let (source, target) = (owned(case.source), owned(case.target));
        let source = selinux::SecurityContext::from_c_str(&source, true);
        let target = selinux::SecurityContext::from_c_str(&target, true);
        let data = case.data.map(|d| std::ffi::CString::new(d).unwrap());
        let ptr = data
            .as_ref()
            .map_or(std::ptr::null_mut(), |d| d.as_ptr().cast_mut().cast());
        let _ = source.check_access(&target, case.class, case.perm, ptr);
        eprintln!("\n{AUDIT_CASE_END}");
    }
}

/// `check_access_with_audit` logs the line libselinux's
/// `selinux_check_access` logs with the same `auditdata` written by a
/// `SELINUX_CB_AUDIT` callback, for an audited denial with and without
/// data and for an `auditallow` grant.
#[test]
fn check_access_audit_matches_libselinux() {
    if std::env::var_os("RSGUARD_AUDIT_CHILD").is_some() {
        audit_cases_through_libselinux();
        return;
    }
    if !rsguard::Selinux::is_enabled() {
        return;
    }
    let parse = |c: Option<&str>| match c {
        Some(c) => rsguard::SecurityContext::parse_raw(c),
        None => rsguard::SecurityContext::current(),
    };
    for case in &AUDIT_CASES {
        if let Err(e) = parse(case.source).and_then(|_| parse(case.target)) {
            eprintln!("SKIP check_access_audit_matches_libselinux: {e}");
            return;
        }
    }

    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "check_access_audit_matches_libselinux",
            "--nocapture",
        ])
        .env("RSGUARD_AUDIT_CHILD", "1")
        .output()
        .expect("run the libselinux half");
    assert!(child.status.success(), "libselinux half failed: {child:?}");
    let stderr = String::from_utf8_lossy(&child.stderr);
    let theirs: Vec<Vec<&str>> = stderr
        .split(AUDIT_CASE_END)
        .take(AUDIT_CASES.len())
        .map(|chunk| {
            chunk
                .lines()
                .map(str::trim_end)
                .filter(|l| l.starts_with("avc:  denied") || l.starts_with("avc:  granted"))
                .collect()
        })
        .collect();
    assert_eq!(theirs.len(), AUDIT_CASES.len(), "child output: {stderr}");

    let selinux = rsguard::Selinux::as_self().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = seen.clone();
    let handle = selinux.avc().add_callback(move |event| {
        if let rsguard::AvcEvent::Grant(_) | rsguard::AvcEvent::Deny { .. } = event {
            sink.lock().unwrap().push(event.to_string());
        }
    });
    let mut ours = Vec::new();
    for case in &AUDIT_CASES {
        let (source, target) = (parse(case.source).unwrap(), parse(case.target).unwrap());
        seen.lock().unwrap().clear();
        let _ = match case.data {
            Some(data) => source.check_access_with_audit(&target, case.class, case.perm, &data),
            None => source.check_access(&target, case.class, case.perm),
        };
        // Other tests in this process may audit concurrently; keep the
        // lines about this source, target and class.
        let wanted = format!(
            "scontext={} tcontext={} tclass={}",
            source.raw(),
            target.raw(),
            case.class
        );
        ours.push(
            seen.lock()
                .unwrap()
                .iter()
                .filter(|l| l.contains(&wanted))
                .cloned()
                .collect::<Vec<_>>(),
        );
    }
    selinux.avc().remove_callback(handle);

    for (i, (ours, theirs)) in ours.iter().zip(&theirs).enumerate() {
        eprintln!("audit case {i}: rsguard={ours:?} libselinux={theirs:?}");
        assert_eq!(ours.len(), 1, "case {i}: rsguard logged {ours:?}");
        assert_eq!(ours, theirs, "case {i}: audit line diverged");
    }
}

// libselinux's seuser lookups, declared here because the selinux crate
// turns a NULL level (the identity fallback) into an error. libselinux
// is linked through the selinux crate.
extern "C" {
    fn getseuserbyname(
        name: *const std::ffi::c_char,
        seuser: *mut *mut std::ffi::c_char,
        level: *mut *mut std::ffi::c_char,
    ) -> std::ffi::c_int;
    fn getseuser(
        name: *const std::ffi::c_char,
        service: *const std::ffi::c_char,
        seuser: *mut *mut std::ffi::c_char,
        level: *mut *mut std::ffi::c_char,
    ) -> std::ffi::c_int;
}

/// `(seuser, level)` from libselinux, `None` on failure.
fn libselinux_seuser(name: &str, service: Option<&str>) -> Option<(String, Option<String>)> {
    use std::ffi::{CStr, CString};
    let c_name = CString::new(name).ok()?;
    let c_service = service.map(|s| CString::new(s).unwrap());
    let mut seuser = std::ptr::null_mut();
    let mut level = std::ptr::null_mut();
    // SAFETY: valid C strings and out-pointers; libselinux mallocs the
    // results, freed below.
    let rc = unsafe {
        match &c_service {
            Some(s) => getseuser(c_name.as_ptr(), s.as_ptr(), &mut seuser, &mut level),
            None => getseuserbyname(c_name.as_ptr(), &mut seuser, &mut level),
        }
    };
    if rc != 0 {
        return None;
    }
    let take = |p: *mut std::ffi::c_char| {
        (!p.is_null()).then(|| {
            // SAFETY: a NUL-terminated string libselinux allocated.
            let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
            unsafe { libc::free(p.cast()) };
            s
        })
    };
    Some((take(seuser)?, take(level)))
}

/// `getseuserbyname` / `getseuser` against libselinux for a few names
/// and services. With the stock Fedora seusers this covers exact names,
/// `__default__` and missing users; `%group` lines and `logins/` files
/// were checked once in the Fedora VM by adding them to its seusers.
#[test]
fn seuser_lookups_match_libselinux() {
    if !rsguard::Selinux::is_enabled() {
        return;
    }
    let me = std::env::var("USER").unwrap_or_else(|_| "root".into());
    // `rsgtest` exists only while the VM probe runs, as a member of a
    // group named in a `%group` line.
    let names = [
        "root",
        me.as_str(),
        "nobody",
        "rsgtest",
        "rsguard-no-such-user",
        "",
    ];
    for name in names {
        for service in [None, Some("sshd"), Some("login")] {
            let ours = match service {
                Some(s) => rsguard::getseuser(name, Some(s)),
                None => rsguard::getseuserbyname(name),
            }
            .ok()
            .map(|e| (e.seuser, e.level));
            let theirs = libselinux_seuser(name, service);
            eprintln!("{name:?} {service:?}: rsguard={ours:?} libselinux={theirs:?}");
            assert_eq!(ours, theirs, "{name:?} {service:?}");
        }
    }
}

/// `compute_create_with_name` against libselinux's
/// `security_compute_create_name` (the selinux crate's
/// `of_labeling_decision`): a directory created by the test process in
/// a home directory, under names a name-based `type_transition` may
/// match and names that need encoding.
#[test]
fn compute_create_name_matches_libselinux() {
    if !rsguard::Selinux::is_enabled() {
        return;
    }
    let ours_s = rsguard::SecurityContext::current().expect("current context");
    let theirs_s = selinux::SecurityContext::current(true).expect("current context");
    let tcon = "unconfined_u:object_r:user_home_dir_t:s0";
    let ours_t = rsguard::SecurityContext::parse(tcon).expect("parse tcon");
    let c_tcon = std::ffi::CString::new(tcon).unwrap();
    let theirs_t = selinux::SecurityContext::from_c_str(&c_tcon, true);
    let ours_class = rsguard::string_to_security_class("dir").expect("dir class");
    let theirs_class = selinux::SecurityClass::from_name("dir").expect("dir class");

    let unnamed = ours_s
        .compute_create(&ours_t, ours_class)
        .expect("compute_create");
    eprintln!("unnamed: {}", unnamed.raw());
    let mut renamed = 0;
    for name in [".ssh", ".cache", ".local", "plain", "a b", "x/y%"] {
        let ours = ours_s
            .compute_create_with_name(&ours_t, ours_class, name)
            .expect("compute_create_with_name");
        let theirs = theirs_s
            .of_labeling_decision(&theirs_t, theirs_class, name)
            .expect("of_labeling_decision");
        let theirs = String::from_utf8_lossy(theirs.as_bytes()).into_owned();
        eprintln!("{name:?}: rsguard={} libselinux={theirs}", ours.raw());
        assert_eq!(ours.raw(), theirs, "create for {name:?} diverged");
        if ours.raw() != unnamed.raw() {
            renamed += 1;
        }
    }
    eprintln!("{renamed} name(s) changed the result");
}

/// `default_for_se_user` against libselinux's `get_default_context`,
/// including the failsafe fallback: `etc_t` matches no
/// `default_contexts` line, so libselinux answers with `<user>:` + the
/// `failsafe_context` file. (A malformed starting context, the other
/// way into the fallback, cannot be built through the public API.)
#[test]
fn default_context_and_failsafe_match_libselinux() {
    if !rsguard::Selinux::is_enabled() {
        return;
    }
    let current = rsguard::SecurityContext::current().expect("current context");
    // sshd_t and local_login_t have `default_contexts` lines, whose
    // first field carries a level (`system_r:sshd_t:s0`) on an MLS
    // policy such as Fedora's.
    let froms = [
        current.raw().to_owned(),
        "system_u:object_r:etc_t:s0".to_owned(),
        "system_u:system_r:sshd_t:s0-s0:c0.c1023".to_owned(),
        "system_u:system_r:local_login_t:s0-s0:c0.c1023".to_owned(),
    ];
    for user in ["unconfined_u", "staff_u", "user_u"] {
        for from in &froms {
            let ours = rsguard::SecurityContext::parse_raw(from)
                .and_then(|c| c.default_for_se_user(user))
                .map(|c| c.raw().to_owned());
            let c_from = std::ffi::CString::new(from.as_str()).unwrap();
            let theirs_from = selinux::SecurityContext::from_c_str(&c_from, true);
            let theirs = selinux::SecurityContext::default_for_se_user(
                user,
                None,
                None,
                Some(&theirs_from),
                true,
            )
            .map(|c| String::from_utf8_lossy(c.as_bytes()).into_owned());
            eprintln!("{user} from {from}: rsguard={ours:?} libselinux={theirs:?}");
            match (&ours, &theirs) {
                (Ok(a), Ok(b)) => assert_eq!(a, b, "{user} from {from}"),
                (Err(_), Err(_)) => {}
                _ => panic!("{user} from {from}: one side failed: {ours:?} vs {theirs:?}"),
            }
        }
    }
}

/// `SecurityContext`'s getters against libselinux's `context_new` and
/// `context_*_get`. The contexts come from a `file_contexts` that is
/// not validated, the public way to hold a context the policy has not
/// checked; whitespace cannot appear there, so the unit tests cover it.
/// Needs libselinux only, not SELinux.
#[test]
fn context_getters_match_libselinux() {
    let contexts = [
        "u:r:t",
        "u:r:t:s0",
        "u:r:t:s0-s0:c0.c1023",
        "u:r:t:s0:c0-s1:c1",
        "u:r:t:",
        "u:r:",
        "u::t",
        "u:r::s0",
        "::",
        "u",
        "u:r",
        "u:r:t:s0:c0:c1:c2",
    ];
    let fc: String = contexts
        .iter()
        .enumerate()
        .map(|(i, c)| format!("/p{i} {c}\n"))
        .collect();
    let label = rsguard_with("getters", fc.as_bytes(), &[]);
    let mut compared = 0;
    for (i, raw) in contexts.iter().enumerate() {
        let Ok(rec) = label.lookup(format!("/p{i}"), 0) else {
            eprintln!("{raw}: not loaded by rsguard");
            continue;
        };
        let ours = rec.into_context();
        assert_eq!(ours.raw(), *raw);
        let text = |r: selinux::errors::Result<std::ffi::CString>| {
            r.ok().map(|c| c.into_string().expect("UTF-8 component"))
        };
        let theirs = selinux::OpaqueSecurityContext::new(raw).ok();
        let theirs = (
            theirs.as_ref().and_then(|c| text(c.user())),
            theirs.as_ref().and_then(|c| text(c.role())),
            theirs.as_ref().and_then(|c| text(c.the_type())),
            // `context_range_get` is NULL both for a context without a
            // range and for a failed `context_new`.
            theirs.as_ref().map(|c| text(c.range())),
        );
        let ours = (
            ours.user().ok().map(str::to_owned),
            ours.role().ok().map(str::to_owned),
            ours.type_().ok().map(str::to_owned),
            ours.range().ok().map(|r| r.map(str::to_owned)),
        );
        eprintln!("{raw}: rsguard={ours:?} libselinux={theirs:?}");
        assert_eq!(ours, theirs, "{raw}");
        compared += 1;
    }
    assert!(compared >= 10, "only {compared} contexts compared");
}

/// `SecurityContext::compute_av` against libselinux's
/// `security_compute_av_flags_raw`, for a grant and for a denial, and
/// `Avc::has_perm_noaudit`'s decision for the same requests.
#[test]
fn compute_av_matches_libselinux() {
    if !rsguard::Selinux::is_enabled() {
        return;
    }
    let current = rsguard::SecurityContext::current().expect("current context");
    let cases = [
        (current.raw().to_owned(), "process", "getattr"),
        // Denied without dontaudit by Fedora's targeted policy.
        (
            "system_u:system_r:container_t:s0".to_owned(),
            "process",
            "ptrace",
        ),
    ];
    let selinux = rsguard::Selinux::as_self().unwrap();
    let avc = selinux.avc();
    for (source, class, perm) in &cases {
        let scon = rsguard::SecurityContext::parse_raw(source).expect("source context");
        let tclass = rsguard::string_to_security_class(class).expect("class");
        let av = rsguard::string_to_av_perm(tclass, perm).expect("permission");
        let ours = scon.compute_av(&current, tclass, av).expect("compute_av");

        let c_source = std::ffi::CString::new(source.as_str()).unwrap();
        let c_target = std::ffi::CString::new(current.raw()).unwrap();
        let theirs_source = selinux::SecurityContext::from_c_str(&c_source, true);
        let theirs_target = selinux::SecurityContext::from_c_str(&c_target, true);
        let theirs_class = selinux::SecurityClass::from_name(class).expect("class");
        let theirs_av = theirs_class.access_vector_bit(perm).expect("permission");
        let theirs = theirs_source
            .query_access_decision(&theirs_target, theirs_class, theirs_av)
            .expect("security_compute_av_flags_raw");
        let ours_fields = (
            ours.allowed(),
            ours.decided(),
            ours.audit_allow(),
            ours.audit_deny(),
            ours.is_permissive(),
        );
        let theirs_fields = (
            theirs.allowed,
            theirs.decided,
            theirs.auditallow,
            theirs.auditdeny,
            theirs.flags & 1 != 0,
        );
        eprintln!(
            "{source} {class} {perm}: rsguard={ours_fields:x?} libselinux={theirs_fields:x?}"
        );
        assert_eq!(ours_fields, theirs_fields, "{source} {class} {perm}");

        let ssid = avc.context_to_sid(&scon);
        let tsid = avc.context_to_sid(&current);
        let check = avc
            .has_perm_noaudit(&ssid, &tsid, tclass, av)
            .expect("has_perm_noaudit");
        assert_eq!(
            check.denied(),
            av & !ours.allowed(),
            "{source} {class} {perm}"
        );
        assert_eq!(
            check.allowed(),
            check.denied() == 0 || !selinux.is_enforcing().unwrap() || ours.is_permissive()
        );
    }
}

/// `ordered_contexts_for_se_user_with_level` and
/// `default_for_se_user_with_level` against libselinux's
/// `get_ordered_context_list_with_level` and
/// `get_default_context_with_level`. From `etc_t` nothing is reachable,
/// so the answer is the failsafe context: 3.12 (fb81f2f5) gives it the
/// requested level, as rsguard does, and earlier releases keep the
/// failsafe file's range.
#[test]
fn level_lookups_match_libselinux() {
    if !rsguard::Selinux::is_enabled() {
        return;
    }
    let release = loaded_libselinux_release();
    let current = rsguard::SecurityContext::current().expect("current context");
    let froms = [
        current.raw().to_owned(),
        "system_u:object_r:etc_t:s0".to_owned(),
    ];
    let to_string =
        |c: &selinux::SecurityContext<'_>| String::from_utf8_lossy(c.as_bytes()).into_owned();
    // What a release before 3.12 returns for rsguard's failsafe answer:
    // the same context with the failsafe file's range.
    let with_range_of = |ours: &str, theirs: &str| {
        let theirs = selinux::OpaqueSecurityContext::new(theirs).ok()?;
        let range = theirs.range().ok()?.into_string().ok()?;
        let ours = selinux::OpaqueSecurityContext::new(ours).ok()?;
        ours.set_range_str(&range).ok()?;
        ours.to_c_string().ok()?.into_string().ok()
    };
    for user in ["unconfined_u", "staff_u", "user_u"] {
        for from in &froms {
            for level in ["s0", "s0:c1"] {
                let scon = rsguard::SecurityContext::parse_raw(from).expect("from context");
                let c_from = std::ffi::CString::new(from.as_str()).unwrap();
                let theirs_from = selinux::SecurityContext::from_c_str(&c_from, true);

                let ours: Result<Vec<String>, _> = scon
                    .ordered_contexts_for_se_user_with_level(user, level)
                    .map(|v| v.iter().map(|c| c.raw().to_owned()).collect());
                let theirs: Result<Vec<String>, _> =
                    selinux::SecurityContextList::of_se_user(user, Some(level), Some(&theirs_from))
                        .map(|list| {
                            (0..list.len())
                                .filter_map(|i| list.get(i, true))
                                .map(|c| to_string(&c))
                                .collect()
                        });
                let ours_default = scon
                    .default_for_se_user_with_level(user, level)
                    .map(|c| c.raw().to_owned());
                let theirs_default = selinux::SecurityContext::default_for_se_user(
                    user,
                    None,
                    Some(level),
                    Some(&theirs_from),
                    true,
                )
                .map(|c| to_string(&c));
                let what = format!("{user} from {from} at {level}");
                eprintln!("{what}: rsguard={ours:?} libselinux={theirs:?}");
                eprintln!("{what}: default rsguard={ours_default:?} libselinux={theirs_default:?}");

                let (ours, theirs) = match (ours, theirs) {
                    (Ok(a), Ok(b)) => (a, b),
                    (Err(_), Err(_)) => continue,
                    (a, b) => panic!("{what}: one side failed: {a:?} vs {b:?}"),
                };
                assert_eq!(ours.first(), ours_default.as_ref().ok(), "{what}");
                assert_eq!(theirs.first(), theirs_default.as_ref().ok(), "{what}");
                if ours == theirs {
                    continue;
                }
                // Only the failsafe answer may differ, and only before 3.12.
                assert!(
                    release.is_some_and(|r| r < (3, 12)) && ours.len() == 1 && theirs.len() == 1,
                    "{what}: {ours:?} vs {theirs:?}"
                );
                assert_eq!(
                    with_range_of(&ours[0], &theirs[0]).as_ref(),
                    Some(&theirs[0]),
                    "{what}: the failsafe contexts differ in more than the range"
                );
            }
        }
    }
}

/// Every entry under `root` (root included) with its raw label, read
/// without following symlinks.
fn labels_under(root: &Path) -> Vec<(std::path::PathBuf, String)> {
    use rsguard::xattr::{SelinuxXattr, Symlink};
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        let label = Symlink(&p).get_label().expect("read label");
        out.push((p.clone(), label.raw().to_owned()));
        if std::fs::symlink_metadata(&p).unwrap().is_dir() {
            for e in std::fs::read_dir(&p).unwrap() {
                stack.push(e.unwrap().path());
            }
        }
    }
    out.sort();
    out
}

/// Give every entry under `root` the type `etc_t`, keeping user, role
/// and range. Returns `false` when the policy refuses the relabel.
fn mislabel_under(root: &Path) -> bool {
    use rsguard::xattr::{SelinuxXattr, Symlink};
    for (p, raw) in labels_under(root) {
        let ctx = rsguard::SecurityContext::parse(&raw)
            .and_then(|c| c.with_type("etc_t"))
            .expect("build etc_t context");
        if let Err(e) = Symlink(&p).set_label(&ctx) {
            eprintln!("skip: cannot relabel {} to etc_t: {e}", p.display());
            return false;
        }
    }
    true
}

/// rsguard's restorecon and libselinux's `selinux_restorecon` give the
/// same labels on a tree with a non-UTF-8 name, a symlink pointing out
/// of the tree, and a FIFO. Both run with the default portion rule
/// (type only) and without the sehash cache.
#[test]
fn restorecon_matches_libselinux() {
    use rsguard::xattr::{SelinuxXattr, Symlink};
    use std::os::unix::ffi::OsStrExt;

    if !rsguard::Selinux::is_enabled() {
        return;
    }
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("restorecon_diff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    let outside = base.join("outside");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("target"), b"").unwrap();
    std::fs::write(root.join("a"), b"").unwrap();
    std::fs::write(root.join(std::ffi::OsStr::from_bytes(b"n\xffu")), b"").unwrap();
    std::fs::write(root.join("sub/b"), b"").unwrap();
    std::os::unix::fs::symlink(outside.join("target"), root.join("link")).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        root.join("fifo"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();

    let target_label = || {
        Symlink(&outside.join("target"))
            .get_label()
            .unwrap()
            .raw()
            .to_owned()
    };
    let target_before = target_label();
    let target_kept = |who: &str| {
        let now = target_label();
        assert_eq!(now, target_before, "{who} followed the symlink");
    };

    if !mislabel_under(&root) {
        let _ = std::fs::remove_dir_all(&base);
        return;
    }
    let label = rsguard::LabelFile::open_default().expect("open file_contexts");
    let stats = label
        .restorecon([&root])
        .use_digest(false)
        .write_digest(false)
        .run()
        .expect("rsguard restorecon");
    let ours = labels_under(&root);
    eprintln!("rsguard: {stats:?}");
    assert_eq!(stats.errors, 0);
    target_kept("rsguard");

    // A parallel walk writes the same labels.
    assert!(mislabel_under(&root));
    let parallel = label
        .restorecon([&root])
        .use_digest(false)
        .write_digest(false)
        .threads(4)
        .run()
        .expect("rsguard restorecon, 4 threads");
    assert_eq!(parallel.changed, stats.changed, "{parallel:?}");
    assert_eq!(parallel.errors, 0);
    assert_eq!(labels_under(&root), ours, "4 threads diverged from 1");
    target_kept("rsguard, 4 threads");

    assert!(mislabel_under(&root));
    let flags = selinux::context_restore::RestoreFlags::RECURSE
        | selinux::context_restore::RestoreFlags::SKIP_DIGEST
        | selinux::context_restore::RestoreFlags::IGNORE_DIGEST;
    let mut labeler =
        selinux::label::Labeler::<selinux::label::back_end::File>::restorecon_default(true)
            .expect("selabel_open for restorecon");
    selinux::context_restore::ContextRestore::with_labeler(&mut labeler)
        .restore_context_of_file_system_entry(&root, 1, flags)
        .expect("selinux_restorecon");
    let theirs = labels_under(&root);
    target_kept("libselinux");

    let _ = std::fs::remove_dir_all(&base);
    for ((p, o), (_, t)) in ours.iter().zip(&theirs) {
        eprintln!("{}: rsguard={o} libselinux={t}", p.display());
    }
    assert_eq!(ours, theirs, "restorecon results diverged");
    assert!(
        ours.iter().all(|(_, raw)| !raw.contains(":etc_t:")),
        "some entry was not relabeled"
    );
}

/// A policycoreutils tool by name. The tests below run libselinux
/// through these tools rather than through the `selinux` crate:
/// `selinux_restorecon_set_sehandle` closes the handle set before it,
/// which a `Labeler` of another test may still own.
fn tool(name: &str) -> Option<std::path::PathBuf> {
    ["/usr/sbin", "/usr/bin", "/sbin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.exists())
}

/// restorecon flags against libselinux's `selinux_restorecon` with the
/// same flags, on a tree whose labels have the type `etc_t` and another
/// user than the spec: type only (the default), `SET_USER_ROLE` and
/// `SET_SPECFILE_CTX`. Then, on the relabeled tree, `SET_SPECFILE_CTX`
/// writes nothing on either side, and the verbose and `LOG_MATCHES`
/// lines use libselinux's text.
#[test]
fn restorecon_flags_match_libselinux() {
    use rsguard::xattr::{SelinuxXattr, Symlink};
    use selinux::context_restore::RestoreFlags as F;

    if !rsguard::Selinux::is_enabled() {
        return;
    }
    let release = loaded_libselinux_release();
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("restorecon_flags-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("a"), b"").unwrap();
    std::fs::write(root.join("sub/b"), b"").unwrap();

    let label = rsguard::LabelFile::open_default().expect("open file_contexts");
    let spec: Vec<(std::path::PathBuf, String)> = labels_under(&root)
        .into_iter()
        .map(|(p, _)| {
            let mode =
                std::os::unix::fs::MetadataExt::mode(&std::fs::symlink_metadata(&p).unwrap());
            let want = label.lookup(&p, mode).expect("spec for the tree");
            (p, want.raw().to_owned())
        })
        .collect();
    // The starting label of each entry: `etc_t`, and a user the spec
    // does not name.
    let start: Vec<(std::path::PathBuf, String)> = spec
        .iter()
        .map(|(p, want)| {
            let want = rsguard::SecurityContext::parse_raw(want).unwrap();
            let user = if want.user().unwrap() == "system_u" {
                "unconfined_u"
            } else {
                "system_u"
            };
            let ctx = want.with_type("etc_t").and_then(|c| c.with_user(user));
            (p.clone(), ctx.unwrap().raw().to_owned())
        })
        .collect();
    let set_start = || {
        for (p, raw) in &start {
            let ctx = rsguard::SecurityContext::parse_raw(raw).expect("starting context");
            Symlink(p).set_label(&ctx).map(|()| true).or_else(|e| {
                eprintln!(
                    "SKIP restorecon_flags_match_libselinux: relabel {}: {e}",
                    p.display()
                );
                Ok::<_, ()>(false)
            })?;
        }
        Ok::<_, ()>(true)
    };
    // Without the sehash cache, as rsguard's `run` below.
    let libselinux = |flags: &F| {
        let flags =
            F::from_bits_retain(flags.bits()) | F::RECURSE | F::SKIP_DIGEST | F::IGNORE_DIGEST;
        let mut labeler =
            selinux::label::Labeler::<selinux::label::back_end::File>::restorecon_default(true)
                .expect("selabel_open for restorecon");
        selinux::context_restore::ContextRestore::with_labeler(&mut labeler)
            .restore_context_of_file_system_entry(&root, 1, flags)
            .expect("selinux_restorecon")
    };
    let run = || {
        label
            .restorecon([&root])
            .use_digest(false)
            .write_digest(false)
    };

    type Mode<'a> = (&'a str, F, Option<(u32, u32)>);
    let modes: [Mode<'_>; 3] = [
        ("type only", F::empty(), None),
        ("SET_USER_ROLE", F::SET_USER_ROLE, Some((3, 9))),
        ("SET_SPECFILE_CTX", F::SET_SPEC_FILE_CTX, None),
    ];
    for (name, flag, since) in modes {
        if set_start() != Ok(true) {
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        let stats = run()
            .set_user_role(flag.contains(F::SET_USER_ROLE))
            .set_specfile_ctx(flag.contains(F::SET_SPEC_FILE_CTX))
            .run()
            .expect("rsguard restorecon");
        // root, a, sub, sub/b.
        assert_eq!((stats.changed, stats.errors), (4, 0), "{name}: {stats:?}");
        let ours = labels_under(&root);
        let _ = set_start();
        libselinux(&flag);
        let theirs = labels_under(&root);
        for ((p, o), (_, t)) in ours.iter().zip(&theirs) {
            eprintln!("{name} {}: rsguard={o} libselinux={t}", p.display());
        }
        if since.is_some_and(|v| release.is_some_and(|r| r < v)) {
            // This libselinux ignores the flag; the spec user and role
            // are expected, and the range was the spec's already.
            eprintln!("{name}: libselinux {release:?} predates it, comparing with the spec");
            assert_eq!(ours, spec, "{name}");
        } else {
            assert_eq!(ours, theirs, "{name}");
        }
        if !flag.is_empty() {
            assert_eq!(ours, spec, "{name}");
        }
    }

    // The tree holds the spec contexts now; neither side writes. A
    // write changes the ctime even when it sets the same value, which
    // the last check confirms, so an unchanged ctime means no write.
    assert_eq!(labels_under(&root), spec);
    let ctimes = || -> Vec<(i64, i64)> {
        use std::os::unix::fs::MetadataExt;
        spec.iter()
            .map(|(p, _)| {
                let m = std::fs::symlink_metadata(p).unwrap();
                (m.ctime(), m.ctime_nsec())
            })
            .collect()
    };
    let before = ctimes();
    let pause = || std::thread::sleep(std::time::Duration::from_millis(20));
    pause();
    let again = run().set_specfile_ctx(true).run().unwrap();
    assert_eq!((again.changed, again.skipped), (0, 4), "{again:?}");
    assert_eq!(ctimes(), before, "rsguard wrote a label it had");
    libselinux(&F::SET_SPEC_FILE_CTX);
    assert_eq!(ctimes(), before, "libselinux wrote a label it had");
    let (p, raw) = &spec[0];
    Symlink(p)
        .set_label(&rsguard::SecurityContext::parse_raw(raw).unwrap())
        .unwrap();
    assert_ne!(
        ctimes()[0],
        before[0],
        "setting the same label kept the ctime"
    );

    // The verbose and match lines, in a dry run from the starting labels.
    assert_eq!(set_start(), Ok(true));
    let (stats, lines) = logged(|| {
        run()
            .dry_run(true)
            .verbose(true)
            .log_matches(true)
            .set_specfile_ctx(true)
            .run()
            .unwrap()
    });
    assert_eq!(stats.changed, 4, "{stats:?}");
    for ((p, from), (_, to)) in start.iter().zip(&spec) {
        let p = p.display();
        let matched = format!("{p} matched by {to}");
        let would = format!("Would relabel {p} from {from} to {to}");
        assert!(lines.contains(&matched), "{matched:?} not in {lines:#?}");
        assert!(lines.contains(&would), "{would:?} not in {lines:#?}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// `set_specfile_ctx` keeps the sehash check, as `SET_SPECFILE_CTX`
/// does in libselinux, which skips it only for `IGNORE_DIGEST`: once
/// the digest is written, a mislabeled file below is left alone.
/// Writing `security.sehash` needs `CAP_SYS_ADMIN`.
#[test]
fn specfile_ctx_keeps_the_sehash_check_as_root() {
    use rsguard::xattr::{SelinuxXattr, Symlink};

    if !rsguard::Selinux::is_enabled() {
        return;
    }
    if !rustix::process::geteuid().is_root() {
        eprintln!("SKIP specfile_ctx_keeps_the_sehash_check_as_root: needs root");
        return;
    }
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("specfile_sehash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let file = root.join("f");
    std::fs::write(&file, b"").unwrap();
    let label = rsguard::LabelFile::open_default().expect("open file_contexts");

    let written = label.restorecon([&root]).run().unwrap();
    assert_eq!(written.digest_written, 1, "{written:?}");
    assert!(mislabel_under(&root));
    let wrong = Symlink(&file).get_label().unwrap();

    let skipped = label
        .restorecon([&root])
        .set_specfile_ctx(true)
        .run()
        .unwrap();
    assert_eq!(
        (skipped.digest_skipped_trees, skipped.changed),
        (1, 0),
        "{skipped:?}"
    );
    assert_eq!(Symlink(&file).get_label().unwrap(), wrong);
    let walked = label
        .restorecon([&root])
        .set_specfile_ctx(true)
        .use_digest(false)
        .run()
        .unwrap();
    assert_eq!(walked.changed, 2, "{walked:?}");
    let _ = std::fs::remove_dir_all(&base);
}

/// rsguard skips `/proc`, which is mounted without `seclabel`, unless
/// told not to, as libselinux does without `IGNORE_MOUNTS`.
#[test]
fn restorecon_skips_filesystems_without_seclabel() {
    if !rsguard::Selinux::is_enabled() {
        return;
    }
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").expect("read mountinfo");
    let proc_unlabeled = mountinfo.lines().any(|l| {
        l.split(' ').nth(4) == Some("/proc") && !l.split([' ', ',']).any(|o| o == "seclabel")
    });
    if !proc_unlabeled {
        eprintln!("SKIP restorecon_skips_filesystems_without_seclabel: /proc has seclabel");
        return;
    }
    let label = rsguard::LabelFile::open_default().expect("open file_contexts");
    let run = |skip| {
        label
            .restorecon(["/proc"])
            .recursive(false)
            .dry_run(true)
            .use_digest(false)
            .write_digest(false)
            .skip_non_seclabel(skip)
            .run()
            .expect("walk")
    };
    let skipped = run(true);
    assert_eq!((skipped.examined, skipped.skipped), (0, 1), "{skipped:?}");
    let walked = run(false);
    assert_eq!(walked.examined, 1, "{walked:?}");
}

/// A file with a filesystem without `seclabel` bind-mounted on it is
/// skipped like a directory mount point. The walk takes a
/// non-directory's device from its directory when it does not `fstat`
/// it, so such a mount must turn the `fstat` back on.
#[test]
fn restorecon_skips_a_file_mounted_without_seclabel_as_root() {
    let test = "restorecon_skips_a_file_mounted_without_seclabel_as_root";
    if !rsguard::Selinux::is_enabled() {
        return;
    }
    if !rustix::process::geteuid().is_root() {
        eprintln!("SKIP {test}: needs root");
        return;
    }
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").expect("read mountinfo");
    if mountinfo.lines().any(|l| {
        l.split(' ').nth(4) == Some("/proc") && l.split([' ', ',']).any(|o| o == "seclabel")
    }) {
        eprintln!("SKIP {test}: /proc has seclabel");
        return;
    }

    /// Detached on drop, so a failed assertion leaves no mount behind.
    struct Unmount(std::path::PathBuf);
    impl Drop for Unmount {
        fn drop(&mut self) {
            let _ = rustix::mount::unmount(&self.0, rustix::mount::UnmountFlags::DETACH);
        }
    }

    let base =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("file_mount-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a"), b"").unwrap();
    let mounted = root.join("b");
    std::fs::write(&mounted, b"").unwrap();
    rustix::mount::mount_bind("/proc/version", &mounted).expect("bind /proc/version");
    let unmount = Unmount(mounted);

    // One spec for every path, so only the seclabel check skips.
    let fc = base.join("file_contexts");
    std::fs::write(&fc, "/.*\tsystem_u:object_r:etc_t:s0\n").unwrap();
    let label = rsguard::LabelFile::open(&fc).expect("open file_contexts");
    for threads in [1, 4] {
        let stats = label
            .restorecon([&root])
            .dry_run(true)
            .use_digest(false)
            .write_digest(false)
            .threads(threads)
            .run()
            .expect("walk");
        // root and a; b is on procfs.
        assert_eq!(
            (stats.examined, stats.skipped, stats.errors),
            (2, 1, 0),
            "threads={threads} {stats:?}"
        );
    }
    drop(unmount);
    let _ = std::fs::remove_dir_all(&base);
}

/// With hard-link tracking, rsguard gives each inode the same label as
/// `setfiles` (which tracks them by default), and `conflict_error`
/// fails where `setfiles -E` does. `x1` is a link of `x0` with its own
/// spec; `y1` is a link of `y0` with the same spec.
#[test]
fn hardlink_conflicts_match_setfiles() {
    if !rsguard::Selinux::is_enabled() {
        return;
    }
    let Some(setfiles) = tool("setfiles") else {
        eprintln!("SKIP hardlink_conflicts_match_setfiles: setfiles is not installed");
        return;
    };
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("hardlink_diff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("x0"), b"").unwrap();
    std::fs::hard_link(root.join("x0"), root.join("x1")).unwrap();
    std::fs::write(root.join("y0"), b"").unwrap();
    std::fs::hard_link(root.join("y0"), root.join("y1")).unwrap();
    let fc = base.join("file_contexts");
    std::fs::write(
        &fc,
        format!(
            "/.*\tsystem_u:object_r:user_tmp_t:s0\n{}/x1\tsystem_u:object_r:bin_t:s0\n",
            root.display()
        ),
    )
    .unwrap();
    let label = rsguard::LabelFile::open(&fc).expect("load file_contexts");

    let ours_run = |conflict_error| {
        label
            .restorecon([&root])
            .use_digest(false)
            .write_digest(false)
            .track_hardlinks(true)
            .conflict_error(conflict_error)
            .run()
            .expect("rsguard restorecon")
    };
    let theirs_run = |extra: &[&str]| {
        let out = std::process::Command::new(&setfiles)
            .args(extra)
            .arg(&fc)
            .arg(&root)
            .output()
            .expect("run setfiles");
        eprintln!(
            "setfiles {extra:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.status.success()
    };

    for conflict_error in [false, true] {
        if !mislabel_under(&root) {
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        let stats = ours_run(conflict_error);
        eprintln!("rsguard conflict_error={conflict_error}: {stats:?}");
        assert_eq!(stats.hardlink_conflicts, 1);
        assert_eq!(stats.errors, u64::from(conflict_error));
        let ours = labels_under(&root);

        assert!(mislabel_under(&root));
        let ok = theirs_run(if conflict_error { &["-E"] } else { &[] });
        assert_eq!(ok, !conflict_error, "setfiles exit status");
        let theirs = labels_under(&root);
        for ((p, o), (_, t)) in ours.iter().zip(&theirs) {
            eprintln!("{}: rsguard={o} setfiles={t}", p.display());
        }
        assert_eq!(ours, theirs, "conflict_error={conflict_error}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// `(directory, digest hex, matches)` for every `security.sehash` under
/// `root`, sorted.
fn rsguard_sehash(
    label: &rsguard::LabelFile,
    root: &Path,
    input: rsguard::restorecon::SehashInput,
) -> Vec<(std::path::PathBuf, String, bool)> {
    let mut v: Vec<_> = label
        .sehash_entries(root)
        .recursive(true)
        .sehash_input(input)
        .run()
        .expect("rsguard sehash scan")
        .into_iter()
        .map(|e| (e.path.clone(), e.digest_hex(), e.matches))
        .collect();
    v.sort();
    v
}

/// The same list from `restorecon_xattr -r`.
fn libselinux_sehash(tool: &Path, root: &Path) -> Vec<(std::path::PathBuf, String, bool)> {
    let out = std::process::Command::new(tool)
        .arg("-r")
        .arg(root)
        .output()
        .expect("run restorecon_xattr");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut v: Vec<_> = String::from_utf8(out.stdout)
        .expect("UTF-8 output")
        .lines()
        .map(|line| {
            let (dir, rest) = line.split_once(" Digest: ").expect("Digest: field");
            let (hex, result) = rest.split_once(' ').expect("result field");
            (dir.into(), hex.to_owned(), result == "Match")
        })
        .collect();
    v.sort();
    v
}

/// The installed libselinux as `(major, minor)`, from pkg-config.
fn libselinux_version() -> Option<(u32, u32)> {
    let out = std::process::Command::new("pkg-config")
        .args(["--modversion", "libselinux"])
        .output()
        .ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let mut parts = text.trim().split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// rsguard's lookup in the order of the loaded libselinux: 3.7 and
/// earlier try the specs as one array (`__lookup_v3_7`, Android's order),
/// later releases walk the tree (`lookup` on Linux).
fn lookup_as_loaded(
    label: &rsguard::LabelFile,
    key: impl AsRef<std::ffi::OsStr>,
    mode: u32,
) -> rsguard::Result<rsguard::LookupRecord> {
    if loaded_libselinux_release().is_some_and(|r| r < (3, 8)) {
        label.__lookup_v3_7(key, mode)
    } else {
        label.lookup(key, mode)
    }
}

/// The release of the libselinux this test loads: the
/// `RSGUARD_LIBSELINUX_VERSION` variable (`X.Y[.Z]`), which names a
/// build loaded through `LD_LIBRARY_PATH`, else pkg-config's.
fn loaded_libselinux_release() -> Option<(u32, u32)> {
    match std::env::var("RSGUARD_LIBSELINUX_VERSION") {
        Ok(v) => {
            let mut parts = v.trim().split('.');
            Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
        }
        Err(_) => libselinux_version(),
    }
}

/// libselinux's `selabel_open` on `fc` alone (`BASEONLY`).
fn file_labeler(name: &str, fc: &[u8]) -> selinux::label::Labeler<selinux::label::back_end::File> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("labeler-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let path = dir.join("file_contexts");
    std::fs::write(&path, fc).expect("write file_contexts");
    static ON: u8 = 1;
    let on = std::ptr::from_ref(&ON).cast::<c_void>();
    let cpath = CString::new(path.as_os_str().as_bytes()).expect("path without NUL");
    let opts = [
        (SELABEL_OPT_PATH, cpath.as_ptr().cast()),
        (SELABEL_OPT_BASEONLY, on),
    ];
    let labeler = selinux::label::Labeler::<selinux::label::back_end::File>::new(&opts, true);
    let _ = std::fs::remove_dir_all(&dir);
    labeler.expect("selabel_open")
}

/// libselinux's `selabel_open` on `fc`, with `siblings` as
/// `file_contexts.<suffix>` (`local`, `subs`, ...).
fn file_labeler_with(
    name: &str,
    fc: &[u8],
    siblings: &[(&str, &[u8])],
) -> selinux::label::Labeler<selinux::label::back_end::File> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("labeler-{name}-{}", std::process::id()));
    let path = write_with_siblings(&dir, fc, siblings);
    let cpath = CString::new(path.as_os_str().as_bytes()).expect("path without NUL");
    let opts = [(SELABEL_OPT_PATH, cpath.as_ptr().cast())];
    let labeler = selinux::label::Labeler::<selinux::label::back_end::File>::new(&opts, true);
    let _ = std::fs::remove_dir_all(&dir);
    labeler.expect("selabel_open")
}

/// Write `fc` as `dir/file_contexts` and each sibling as
/// `dir/file_contexts.<suffix>`; returns the `file_contexts` path.
fn write_with_siblings(dir: &Path, fc: &[u8], siblings: &[(&str, &[u8])]) -> std::path::PathBuf {
    std::fs::create_dir_all(dir).expect("create scratch dir");
    let path = dir.join("file_contexts");
    std::fs::write(&path, fc).expect("write file_contexts");
    for (suffix, data) in siblings {
        std::fs::write(dir.join(format!("file_contexts.{suffix}")), data)
            .unwrap_or_else(|e| panic!("write file_contexts.{suffix}: {e}"));
    }
    path
}

/// rsguard's load of `fc` with `siblings` as `file_contexts.<suffix>`.
fn rsguard_with(name: &str, fc: &[u8], siblings: &[(&str, &[u8])]) -> rsguard::LabelFile {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rsguard-{name}-{}", std::process::id()));
    let path = write_with_siblings(&dir, fc, siblings);
    let label = rsguard::LabelFile::builder()
        .path(&path)
        .build()
        .expect("rsguard load");
    let _ = std::fs::remove_dir_all(&dir);
    label
}

/// The [`SehashInput`](rsguard::restorecon::SehashInput) of the loaded
/// libselinux. The release comes from `RSGUARD_LIBSELINUX_VERSION` when
/// it is set, for a build loaded through `LD_LIBRARY_PATH` that
/// pkg-config does not see, and from pkg-config otherwise. `None` when
/// neither names a release rsguard knows.
///
/// Panics when the loaded library contradicts the release: 3.8 to 3.10
/// are the only releases whose partial lookup of `/a` misses the spec
/// of `/a/b/c` (33930961 added it in 3.11).
fn libselinux_sehash_input() -> Option<rsguard::restorecon::SehashInput> {
    use rsguard::restorecon::SehashInput;
    let (major, minor) = loaded_libselinux_release()?;
    let release = format!("{major}.{minor}");
    let input = SehashInput::for_release(major, minor)?;
    let probe = file_labeler("probe", b"/a/b/c\tsystem_u:object_r:etc_t:s0\n");
    let misses_children = libselinux_partial_digest(&probe, "/a").is_empty();
    assert_eq!(
        misses_children,
        matches!(input, SehashInput::V3_8 | SehashInput::V3_9),
        "the loaded libselinux does not behave like {release}; \
         set RSGUARD_LIBSELINUX_VERSION to the release LD_LIBRARY_PATH loads"
    );
    Some(input)
}

extern "C" {
    fn selabel_get_digests_all_partial_matches(
        rec: *const c_void,
        key: *const std::ffi::c_char,
        calculated_digest: *mut *mut u8,
        xattr_digest: *mut *mut u8,
        digest_len: *mut usize,
    ) -> bool;
}

use std::ffi::c_void;

/// libselinux's partial-match digest of `key`; empty when no spec can
/// match below it. Called directly because the `selinux` crate's
/// wrapper fails on the `errno` that reading the key's xattr leaves.
fn libselinux_partial_digest(
    labeler: &selinux::label::Labeler<selinux::label::back_end::File>,
    key: &str,
) -> Vec<u8> {
    let ckey = std::ffi::CString::new(key).expect("key without NUL");
    let mut calculated: *mut u8 = std::ptr::null_mut();
    let mut stored: *mut u8 = std::ptr::null_mut();
    let mut len = 0usize;
    // SAFETY: the handle is live for the call; the two buffers are
    // allocated by libselinux with `len` bytes each, or left null.
    unsafe {
        selabel_get_digests_all_partial_matches(
            labeler.as_ptr().cast(),
            ckey.as_ptr(),
            &mut calculated,
            &mut stored,
            &mut len,
        );
        let out = if calculated.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(calculated, len).to_vec()
        };
        libc::free(calculated.cast());
        libc::free(stored.cast());
        out
    }
}

/// rsguard reads a `file_contexts.subs` the way libselinux does: extra
/// tokens after the alias are ignored, `\v` separates tokens, a line
/// stops at a NUL, a one-token line and a comment are skipped, and a
/// path that is not UTF-8 is kept as bytes. It applies them the same
/// way too: the later of two lines with one source wins, `subs_dist`
/// rewrites the result of `subs`, and a `/` destination does not double
/// the following slash.
///
/// Up to 3.10, libselinux read on past a NUL that ended the first
/// token, so `/nul\0 /srv/data` still gave an alias; 3.11 (e3c562f6)
/// and rsguard skip that line.
#[test]
fn subs_aliases_match_libselinux() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let fc = b"/.*\tsystem_u:object_r:default_t:s0\n\
               /var/log(/.*)?\tsystem_u:object_r:var_log_t:s0\n\
               /srv/data(/.*)?\tsystem_u:object_r:etc_t:s0\n";
    let subs: &[u8] = b"/a /var/log\n\
        \t /b\t/srv/data # a comment after the alias\n\
        /c\x0b/var/log more tokens\n\
        # /d /var/log\n\
        /e\n\
        /l\xffgs /var/log\n\
        /nul\0 /srv/data\n\
        /root /\n\
        /dup /var/log\n\
        /dup /srv/data\n\
        /chain /x\n\
        /last /srv/data";
    // `subs_dist` applies to the result of `subs`.
    let subs_dist: &[u8] = b"/x /var/log\n";
    let siblings = [("subs", subs), ("subs_dist", subs_dist)];
    let theirs = file_labeler_with("subs", fc, &siblings);
    let ours = rsguard_with("subs", fc, &siblings);

    let mut diverged = Vec::new();
    for key in [
        &b"/a/x"[..],
        b"/b/x",
        b"/c/x",
        b"/d/x",
        b"/e/x",
        b"/l\xffgs/x",
        b"/nul/x",
        b"/root/var/log/m",
        b"/dup/x",
        b"/chain/x",
        b"/x/y",
        b"/last/x",
    ] {
        let path = Path::new(OsStr::from_bytes(key));
        let our = lookup_as_loaded(&ours, path, 0)
            .ok()
            .map(|r| r.raw().to_owned());
        let their = theirs
            .look_up_by_path(path, None)
            .ok()
            .map(|c| String::from_utf8_lossy(c.as_bytes()).into_owned());
        // libselinux 3.8 alone stored a file's aliases in file order
        // (4d436e4b); 3.9 restored the last-line-first order
        // (b1802386) that earlier releases and rsguard use.
        if key == b"/dup/x" && loaded_libselinux_release() == Some((3, 8)) {
            assert_eq!(our.as_deref(), Some("system_u:object_r:etc_t:s0"));
            assert_eq!(their.as_deref(), Some("system_u:object_r:var_log_t:s0"));
            continue;
        }
        if key == b"/nul/x" {
            let Some(release) = loaded_libselinux_release() else {
                continue;
            };
            assert_eq!(our.as_deref(), Some("system_u:object_r:default_t:s0"));
            if release < (3, 11) {
                assert_eq!(their.as_deref(), Some("system_u:object_r:etc_t:s0"));
                continue;
            }
        }
        if our != their {
            diverged.push((String::from_utf8_lossy(key).into_owned(), our, their));
        }
    }
    assert!(diverged.is_empty(), "{diverged:?}");
}

/// A regex matches the whole key as `^(?:re)$`, libselinux 3.12's
/// anchoring (c42116d3). Up to 3.11 libselinux compiled `^re$`, so the
/// branches of a top-level `|` were anchored at one end only: `/abc`
/// and `/x/b` matched `/a|/b` there. An escaped `\$` ends the key in
/// every release.
#[test]
fn regex_anchoring_matches_libselinux_3_12() {
    let fc = b"/.*\tsystem_u:object_r:default_t:s0\n\
               /a|/b\tsystem_u:object_r:etc_t:s0\n\
               /foo.*\\$\tsystem_u:object_r:var_log_t:s0\n";
    let theirs = file_labeler("anchoring", fc);
    let ours = rsguard_with("anchoring", fc, &[]);
    let release = loaded_libselinux_release();
    for key in ["/a", "/b", "/abc", "/x/b", "/fooX$", "/fooX$Y"] {
        let our = lookup_as_loaded(&ours, key, 0)
            .ok()
            .map(|r| r.raw().to_owned());
        let their = theirs
            .look_up_by_path(Path::new(key), None)
            .ok()
            .map(|c| String::from_utf8_lossy(c.as_bytes()).into_owned());
        let before_3_12 = release.is_some_and(|r| r < (3, 12));
        if before_3_12 && matches!(key, "/abc" | "/x/b") {
            assert_eq!(
                our.as_deref(),
                Some("system_u:object_r:default_t:s0"),
                "{key}"
            );
            assert_eq!(
                their.as_deref(),
                Some("system_u:object_r:etc_t:s0"),
                "{key}"
            );
        } else {
            assert_eq!(our, their, "{key}");
        }
    }
}

/// A regex PCRE2 cannot compile fails every lookup that tries it, in
/// libselinux (`compile_regex` in `lookup_all`, then `goto fail`) and in
/// rsguard (a DFA that fails to build, 4ea9d8e1); a lookup a literal or
/// a later regex answers first, or one that never reaches the spec's
/// node, still succeeds.
#[test]
fn a_regex_that_does_not_compile_fails_the_lookups_that_reach_it() {
    let fc = b"/.*\tsystem_u:object_r:default_t:s0\n\
               /d/p)|(/q\tsystem_u:object_r:etc_t:s0\n\
               /d/lit\tsystem_u:object_r:etc_t:s0\n\
               /d/z.*\tsystem_u:object_r:var_log_t:s0\n";
    let compare = |name: &str, fc: &[u8], keys: &[&str]| {
        let theirs = file_labeler(name, fc);
        let ours = rsguard_with(name, fc, &[]);
        for key in keys {
            let our = lookup_as_loaded(&ours, key, 0)
                .ok()
                .map(|r| r.raw().to_owned());
            let their = theirs
                .look_up_by_path(Path::new(key), None)
                .ok()
                .map(|c| String::from_utf8_lossy(c.as_bytes()).into_owned());
            assert_eq!(our, their, "{name}: {key}");
        }
        ours
    };
    let ours = compare("uncompilable", fc, &["/d/x", "/d/lit", "/d/z1", "/e"]);
    assert!(ours.lookup("/d/x", 0).is_err());
    // The next two are cases where 3.8 and later's tree walk and 3.7's
    // array part, which `lookup_as_loaded` follows as loaded; the comments
    // describe the tree walk.
    //
    // A match in a shallower node, though it outranks the spec, does not
    // hide it: the deepest node is tried first.
    compare(
        "uncompilable-deeper",
        b"/d/p)|(/q\tsystem_u:object_r:etc_t:s0\n/.*\tsystem_u:object_r:default_t:s0\n",
        &["/d/x", "/e"],
    );
    // A node below the deepest one is not tried: the deepest node of
    // `/d/b` is `d`.
    compare(
        "uncompilable-below",
        b"/.*\tsystem_u:object_r:default_t:s0\n/d/b/p)|(/q\tsystem_u:object_r:etc_t:s0\n",
        &["/d/b", "/d/b/x", "/d"],
    );
}

extern "C" {
    fn selabel_lookup_raw(
        rec: *const c_void,
        con: *mut *mut std::ffi::c_char,
        key: *const std::ffi::c_char,
        type_: std::ffi::c_int,
    ) -> std::ffi::c_int;
    fn selabel_lookup_best_match_raw(
        rec: *const c_void,
        con: *mut *mut std::ffi::c_char,
        key: *const std::ffi::c_char,
        aliases: *const *const std::ffi::c_char,
        type_: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

/// libselinux's `selabel_lookup_best_match_raw` of `key` with `aliases`
/// (`selabel_lookup_raw` without aliases): the context, or the `errno`.
fn libselinux_lookup(
    labeler: &selinux::label::Labeler<selinux::label::back_end::File>,
    key: &str,
    aliases: &[&str],
) -> Result<String, i32> {
    use std::ffi::{CStr, CString};
    let ckey = CString::new(key).expect("key without NUL");
    let caliases: Vec<CString> = aliases
        .iter()
        .map(|a| CString::new(*a).expect("alias without NUL"))
        .collect();
    let mut ptrs: Vec<*const std::ffi::c_char> = caliases.iter().map(|a| a.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    let mut con: *mut std::ffi::c_char = std::ptr::null_mut();
    // SAFETY: the handle is live; `ptrs` is a NULL-terminated array of C
    // strings that outlive the call; `con` is set to a malloc'd string on
    // success, freed below.
    unsafe {
        // An errno left by an earlier call cannot pass for this one's.
        *libc::__errno_location() = 0;
        let rc = if aliases.is_empty() {
            selabel_lookup_raw(labeler.as_ptr().cast(), &mut con, ckey.as_ptr(), 0)
        } else {
            selabel_lookup_best_match_raw(
                labeler.as_ptr().cast(),
                &mut con,
                ckey.as_ptr(),
                ptrs.as_ptr(),
                0,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
        }
        let out = CStr::from_ptr(con).to_string_lossy().into_owned();
        libc::free(con.cast());
        Ok(out)
    }
}

/// rsguard's lookup in the shape of [`libselinux_lookup`]: the context,
/// or the `errno` (`ENOENT` for a lookup that matched nothing or a
/// `<<none>>` spec).
fn rsguard_lookup(label: &rsguard::LabelFile, key: &str, aliases: &[&str]) -> Result<String, i32> {
    let result = if aliases.is_empty() {
        label.lookup(key, 0)
    } else {
        label.lookup_best_match(key, aliases, 0)
    };
    lookup_result(result)
}

/// A lookup's result in the shape of [`libselinux_lookup`].
fn lookup_result(result: rsguard::Result<rsguard::LookupRecord>) -> Result<String, i32> {
    result
        .map(|r| r.raw().to_owned())
        .map_err(|e| match e.errno() {
            Some(errno) => errno.raw_os_error(),
            None => panic!("rsguard error without an errno: {e}"),
        })
}

/// A `<<none>>` match ends the lookup (`ENOENT`) before a regex in an
/// ancestor that does not compile is tried; an empty key or alias fails
/// `lookup_best_match` with `EINVAL`; an alias is taken only with a
/// fixed prefix longer than the key's (0 when the key found nothing).
/// libselinux 3.8 and later, whose lookup walks the tree.
#[test]
fn lookup_errors_and_best_match_match_libselinux() {
    if loaded_libselinux_release().is_some_and(|r| r < (3, 8)) {
        eprintln!("SKIP lookup_errors_and_best_match_match_libselinux: before 3.8");
        return;
    }
    /// A key and its aliases.
    type Lookup<'a> = (&'a str, &'a [&'a str]);
    let cases: [(&str, &[u8], &[Lookup<'_>]); 3] = [
        (
            "none-before-uncompilable",
            b"/d/x.*\t<<none>>\n/(d|e)/p)|(/q\tsystem_u:object_r:etc_t:s0\n",
            &[("/d/xy", &[]), ("/d/x", &["/d/e/x"])],
        ),
        (
            "empty-alias",
            b"/d/.*\tsystem_u:object_r:etc_t:s0\n",
            &[("/d/x", &[""]), ("/d/x", &["/d/y"])],
        ),
        (
            "prefix-zero-alias",
            b"[/]x(/.*)?\tsystem_u:object_r:etc_t:s0\n/y/.*\tsystem_u:object_r:var_log_t:s0\n",
            &[
                ("/nope", &["/x/y"]),
                ("/nope", &["/y/z"]),
                ("/x/a", &["/y/z"]),
            ],
        ),
    ];
    // Up to 3.11 `lookup_best_match` passed over any failed lookup; 3.12
    // stops at one that failed for another reason than ENOENT (4ea9d8e1).
    let best_match_as_3_12 = loaded_libselinux_release().is_none_or(|r| r >= (3, 12));
    for (name, fc, lookups) in cases {
        let theirs = file_labeler(name, fc);
        let ours = rsguard_with(name, fc, &[]);
        for (key, aliases) in lookups {
            if !aliases.is_empty() && !best_match_as_3_12 {
                continue;
            }
            assert_eq!(
                rsguard_lookup(&ours, key, aliases),
                libselinux_lookup(&theirs, key, aliases),
                "{name}: {key} {aliases:?}"
            );
        }
    }
}

/// The answers of libselinux 3.8 and later's tree lookup where the best
/// spec over every node visited (3.7's answer) differs: a deeper
/// `<<none>>` under a later spec in an ancestor, a spec in a node below
/// the key's deepest one, and two literals of one key and input.
#[test]
fn lookups_follow_the_tree_of_libselinux() {
    if loaded_libselinux_release().is_some_and(|r| r < (3, 8)) {
        eprintln!("SKIP lookups_follow_the_tree_of_libselinux: before 3.8");
        return;
    }
    let cases: [(&str, &[u8], &[&str]); 3] = [
        (
            "tree-ancestor",
            b"/a/b/.*\tsystem_u:object_r:etc_t:s0\n\
              /a/n/.*\t<<none>>\n\
              /a/.*\tsystem_u:object_r:var_log_t:s0\n\
              /a/c/.*\tsystem_u:object_r:bin_t:s0\n",
            &["/a/b/x", "/a/c/x", "/a/n/x", "/a/x"],
        ),
        (
            "tree-below",
            b"/.*\tsystem_u:object_r:default_t:s0\n\
              /a/b/c|/a/b\tsystem_u:object_r:etc_t:s0\n",
            &["/a/b", "/a/b/c", "/a"],
        ),
        (
            "tree-literal-tie",
            b"/l\t--\tsystem_u:object_r:etc_t:s0\n\
              /l\tsystem_u:object_r:bin_t:s0\n\
              /.*\tsystem_u:object_r:default_t:s0\n\
              /n\t<<none>>\n",
            &["/l", "/n", "/x"],
        ),
    ];
    for (name, fc, keys) in cases {
        let theirs = file_labeler(name, fc);
        let ours = rsguard_with(name, fc, &[]);
        for key in keys {
            assert_eq!(
                rsguard_lookup(&ours, key, &[]),
                libselinux_lookup(&theirs, key, &[]),
                "{name}: {key}"
            );
        }
    }
}

/// rsguard's `__lookup_v3_7`, the order of Android's lookups, against
/// libselinux 3.7 and earlier, whose specs are one array tried from the
/// end: the tree cases above, a spec that 3.7 counts as exact where
/// rsguard's literals do not take it, the stem a one-component key
/// lacks, and regexes that do not compile.
#[test]
fn lookups_follow_the_array_of_libselinux_3_7() {
    if !loaded_libselinux_release().is_some_and(|r| r < (3, 8)) {
        eprintln!("SKIP lookups_follow_the_array_of_libselinux_3_7: not 3.7 or earlier");
        return;
    }
    let cases: [(&str, &[u8], &[&str]); 9] = [
        (
            "array-ancestor",
            b"/.*\tsystem_u:object_r:default_t:s0\n\
              /a/b/.*\tsystem_u:object_r:etc_t:s0\n\
              /a/n/.*\t<<none>>\n\
              /a/.*\tsystem_u:object_r:var_log_t:s0\n\
              /a/c/.*\tsystem_u:object_r:bin_t:s0\n",
            &["/a/b/x", "/a/c/x", "/a/n/x", "/a/x", "/x"],
        ),
        (
            "array-below",
            b"/.*\tsystem_u:object_r:default_t:s0\n\
              /a/b/c|/a/b\tsystem_u:object_r:etc_t:s0\n\
              /b/x|/b\tsystem_u:object_r:bin_t:s0\n",
            &["/a/b", "/a/b/c", "/a", "/b", "/b/x"],
        ),
        (
            "array-literal-tie",
            b"/l\t--\tsystem_u:object_r:etc_t:s0\n\
              /l\tsystem_u:object_r:bin_t:s0\n\
              /.*\tsystem_u:object_r:default_t:s0\n\
              /n\t<<none>>\n",
            &["/l", "/n", "/x"],
        ),
        (
            "array-escape",
            b"/a/x\\d\tsystem_u:object_r:etc_t:s0\n\
              /a/.*\tsystem_u:object_r:bin_t:s0\n\
              /a/y\\.z\tsystem_u:object_r:var_log_t:s0\n",
            &["/a/x1", "/a/x", "/a/y.z", "/a/yaz"],
        ),
        (
            "array-uncompilable",
            b"/d/p)|(/q\tsystem_u:object_r:etc_t:s0\n\
              /.*\tsystem_u:object_r:default_t:s0\n\
              /d/b/q)|(/q\tsystem_u:object_r:etc_t:s0\n",
            &["/d/b", "/d/b/x", "/e"],
        ),
        (
            "array-uncompilable-deeper",
            b"/d/p)|(/q\tsystem_u:object_r:etc_t:s0\n\
              /.*\tsystem_u:object_r:default_t:s0\n",
            &["/d/x", "/e"],
        ),
        (
            "array-none-uncompilable",
            b"/d/x.*\t<<none>>\n/(d|e)/p)|(/q\tsystem_u:object_r:etc_t:s0\n",
            &["/d/xy", "/d/x"],
        ),
        (
            "array-stem",
            b"/.*\tsystem_u:object_r:default_t:s0\n\
              /a\\d/b\tsystem_u:object_r:etc_t:s0\n\
              /a\\-b/c\tsystem_u:object_r:bin_t:s0\n\
              a/p\tsystem_u:object_r:var_log_t:s0\n\
              /x\\d/p)|(/q\tsystem_u:object_r:etc_t:s0\n",
            &["/a1/b", "/a-b/c", "/x1/p", "/etc/passwd", "/a"],
        ),
        (
            "array-stemless-uncompilable",
            b"/.*\tsystem_u:object_r:default_t:s0\n\
              /a\\.b/p)|(/q\tsystem_u:object_r:etc_t:s0\n",
            &["/etc/x", "/a.b/x", "/e"],
        ),
    ];
    for (name, fc, keys) in cases {
        let theirs = file_labeler(name, fc);
        let ours = rsguard_with(name, fc, &[]);
        for key in keys {
            let their = libselinux_lookup(&theirs, key, &[]);
            // A regex that does not compile is EINVAL in both
            // (`compile_regex`); a `<<none>>` or no match is ENOENT.
            let our = lookup_result(ours.__lookup_v3_7(key, 0));
            assert_eq!(our, their, "{name}: {key}");
        }
    }

    // The one known difference: rsguard tries only the nodes on the key's
    // path, where 3.7 tries every spec of the key's first component. A
    // spec off the path that does not compile fails 3.7's lookup.
    let fc = b"/.*\tsystem_u:object_r:default_t:s0\n/d/b/q)|(/q\tsystem_u:object_r:etc_t:s0\n";
    let theirs = file_labeler("array-off-path", fc);
    let ours = rsguard_with("array-off-path", fc, &[]);
    assert!(libselinux_lookup(&theirs, "/d/x", &[]).is_err());
    assert_eq!(
        lookup_result(ours.__lookup_v3_7("/d/x", 0)).as_deref(),
        Ok("system_u:object_r:default_t:s0")
    );
}

/// rsguard's partial-match digest, computed with the loaded
/// libselinux's input ([`libselinux_sehash_input`]) and hash length,
/// equals libselinux's `selabel_get_digests_all_partial_matches` for
/// every directory key of the corpus policies. SELinux need not be
/// enabled. To check another release, build it and run this with
/// `LD_LIBRARY_PATH` pointing at the build and
/// `RSGUARD_LIBSELINUX_VERSION` naming it.
#[test]
fn partial_match_digests_match_libselinux() {
    use rsguard::restorecon::{SehashAlgorithm, SehashFormat};
    let Some(input) = libselinux_sehash_input() else {
        eprintln!(
            "SKIP partial_match_digests_match_libselinux: libselinux {:?} is not a \
             release rsguard knows",
            std::env::var("RSGUARD_LIBSELINUX_VERSION")
                .ok()
                .or_else(|| libselinux_version().map(|v| format!("{}.{}", v.0, v.1)))
        );
        return;
    };
    eprintln!("comparing digests with libselinux's input {input:?}");
    let compare = |name: &str,
                   theirs: &selinux::label::Labeler<selinux::label::back_end::File>,
                   ours: &rsguard::LabelFile,
                   keys: &[&str]| {
        let mut diverged = Vec::new();
        let mut compared = 0;
        for key in keys {
            let their = libselinux_partial_digest(theirs, key);
            let algorithm = SehashAlgorithm::of_len(their.len()).unwrap_or_default();
            let our = ours
                .partial_match_digest(key, SehashFormat::new(input, algorithm))
                .expect("rsguard digest");
            compared += usize::from(!their.is_empty());
            if our != their {
                diverged.push((key, our, their));
            }
        }
        assert!(diverged.is_empty(), "{name}: {diverged:?}");
        compared
    };
    let fc = include_bytes!("corpus/sehash_inputs.fc");
    let local = include_bytes!("corpus/sehash_inputs.fc.local");
    let compared = compare(
        "sehash_inputs",
        &file_labeler_with("sehash_inputs", fc, &[("local", local)]),
        &rsguard_with("sehash_inputs", fc, &[("local", local)]),
        &[
            "/",
            "/a",
            "/a/b",
            "/e",
            "/n",
            "/n/m",
            "/n/m/x",
            "/q",
            "/x",
            "/x/y",
            "/x/z",
            "/x/w",
            "/nonexistent",
        ],
    );
    assert!(compared >= 5, "only {compared} keys had a digest");
    const KEYS: &[&str] = &[
        "/",
        "/bin",
        "/dev",
        "/etc",
        "/etc/selinux",
        "/home",
        "/home/jeff",
        "/opt",
        "/root",
        "/sys",
        "/tmp",
        "/usr",
        "/usr/bin",
        "/usr/lib",
        "/usr/share",
        "/var",
        "/var/log",
        "/var/lib",
        "/data",
        "/system",
        "/vendor",
        "/nonexistent",
    ];
    for (name, fc) in [
        (
            "representative",
            &include_bytes!("corpus/representative.fc")[..],
        ),
        ("typed_kinds", &include_bytes!("corpus/typed_kinds.fc")[..]),
    ] {
        let theirs = file_labeler(name, fc);
        let ours = rsguard::LabelFile::from_bytes(fc).expect("rsguard load");
        compare(name, &theirs, &ours, KEYS);
    }

    // A regex that does not compile: each release gives its own digest
    // (3.0 to 3.7 what they found before it, 3.11 the child nodes' specs,
    // the others none).
    let fc = b"/.*\tsystem_u:object_r:default_t:s0\n\
               /a/p)|(/q\tsystem_u:object_r:etc_t:s0\n\
               /a/c\tsystem_u:object_r:etc_t:s0\n\
               /a/z.*\tsystem_u:object_r:var_log_t:s0\n\
               /a/k/m\tsystem_u:object_r:etc_t:s0\n";
    let theirs = file_labeler("sehash_uncompilable", fc);
    let ours = rsguard::LabelFile::from_bytes(fc).expect("rsguard load");
    compare(
        "sehash_uncompilable",
        &theirs,
        &ours,
        &["/", "/a", "/a/z", "/a/q", "/a/k", "/b"],
    );

    // 3.12 gives every key a substitution could rewrite, or below one,
    // the substitution digest (6e29e27f). The wildcard entry loads only
    // from 3.12 on.
    if input == rsguard::restorecon::SehashInput::V3_12 {
        let fc = include_bytes!("corpus/representative.fc");
        let siblings: [(&str, &[u8]); 2] = [
            ("subs", b"/srv/*/www /var/www\n/home2 /home\n"),
            ("subs_dist", b"/web /srv\n"),
        ];
        let theirs = file_labeler_with("sehash_subs", fc, &siblings);
        let ours = rsguard_with("sehash_subs", fc, &siblings);
        let mut keys = KEYS.to_vec();
        keys.extend([
            "/srv",
            "/srv/a",
            "/srv/a/www",
            "/home2",
            "/home2/u",
            "/web",
            "/etc//selinux",
            "/sr",
        ]);
        let compared = compare("sehash_subs", &theirs, &ours, &keys);
        assert!(compared >= 10, "only {compared} keys had a digest");
    }
}

/// libselinux's `selabel_open` on several `SELABEL_OPT_PATH`, without
/// `BASEONLY`, as 3.12 takes them (1550c8aa), with `SELABEL_OPT_VALIDATE`
/// when `validate`; `None` when it fails.
fn multi_path_labeler(
    paths: &[&Path],
    validate: bool,
) -> Option<selinux::label::Labeler<selinux::label::back_end::File>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    static ON: u8 = 1;
    let cpaths: Vec<CString> = paths
        .iter()
        .map(|p| CString::new(p.as_os_str().as_bytes()).expect("path without NUL"))
        .collect();
    let mut opts: Vec<(i32, *const c_void)> = cpaths
        .iter()
        .map(|p| (SELABEL_OPT_PATH, p.as_ptr().cast()))
        .collect();
    if validate {
        opts.push((SELABEL_OPT_VALIDATE, std::ptr::from_ref(&ON).cast()));
    }
    selinux::label::Labeler::<selinux::label::back_end::File>::new(&opts, true).ok()
}

/// From 3.12: a `*` in a subs source is one path component (3340da21),
/// several paths load with the first one's subs only and a duplicate
/// check within each file (1550c8aa). rsguard on Linux does the same.
#[test]
fn subs_wildcards_and_several_paths_match_libselinux_3_12() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    if loaded_libselinux_release().is_none_or(|r| r < (3, 12)) {
        eprintln!("SKIP subs_wildcards_and_several_paths_match_libselinux_3_12: before 3.12");
        return;
    }
    let lookup_both = |name: &str,
                       theirs: &selinux::label::Labeler<selinux::label::back_end::File>,
                       ours: &rsguard::LabelFile,
                       keys: &[&[u8]]| {
        for key in keys {
            let path = Path::new(OsStr::from_bytes(key));
            let our = lookup_as_loaded(ours, path, 0)
                .ok()
                .map(|r| r.raw().to_owned());
            let their = theirs
                .look_up_by_path(path, None)
                .ok()
                .map(|c| String::from_utf8_lossy(c.as_bytes()).into_owned());
            assert_eq!(our, their, "{name}: {}", String::from_utf8_lossy(key));
        }
    };

    let fc = b"/.*\tsystem_u:object_r:default_t:s0\n\
               /var/www(/.*)?\tsystem_u:object_r:etc_t:s0\n\
               /var/log(/.*)?\tsystem_u:object_r:var_log_t:s0\n";
    let siblings: [(&str, &[u8]); 2] = [
        ("subs", b"/srv/*/www /var/www\n/ext/* /var/log\n/*/root /\n"),
        ("subs_dist", b"/web /srv\n"),
    ];
    let theirs = file_labeler_with("wild", fc, &siblings);
    let ours = rsguard_with("wild", fc, &siblings);
    lookup_both(
        "wild",
        &theirs,
        &ours,
        &[
            b"/srv/a/www",
            b"/srv/a/www/x",
            b"/srv/a/b/www",
            b"/srv//www",
            b"/srv/a/wwwx",
            b"/ext/a",
            b"/ext/a/b",
            b"/ext/",
            b"/x/root/var/log/m",
            b"/web/a/www",
        ],
    );

    // A `*` inside a component fails the load on both sides.
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("partial-wild-{}", std::process::id()));
    let path = write_with_siblings(&dir, fc, &[("subs", b"/srv* /var/www\n")]);
    assert!(multi_path_labeler(&[&path], false).is_none());
    assert!(rsguard::LabelFile::builder().path(&path).build().is_err());
    let _ = std::fs::remove_dir_all(&dir);

    // Two paths stating the same spec, the second with its own subs.
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("several-paths-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let a = dir.join("a");
    let b = dir.join("b");
    // Only `<<none>>` in the validating loads: the other contexts would
    // need a kernel to check them.
    std::fs::write(&a, b"/x\t<<none>>\n").unwrap();
    std::fs::write(&b, b"/x\t<<none>>\n").unwrap();
    assert!(
        multi_path_labeler(&[&a, &b], true).is_some(),
        "3.12 loads a spec restated by a later file"
    );
    assert!(
        rsguard::LabelFile::builder()
            .paths([&a, &b])
            .validate(true)
            .build()
            .is_ok(),
        "rsguard loads a spec restated by a later file"
    );

    std::fs::write(
        &a,
        b"/x\t<<none>>\n/var/log(/.*)?\tsystem_u:object_r:var_log_t:s0\n",
    )
    .unwrap();
    std::fs::write(
        &b,
        b"/x\tsystem_u:object_r:etc_t:s0\n/y\tsystem_u:object_r:etc_t:s0\n",
    )
    .unwrap();
    std::fs::write(dir.join("a.subs"), b"/alias /var/log\n").unwrap();
    std::fs::write(dir.join("b.subs"), b"/balias /var/log\n").unwrap();
    let theirs = multi_path_labeler(&[&a, &b], false).expect("libselinux loads both");
    let ours = rsguard::LabelFile::builder()
        .paths([&a, &b])
        .build()
        .expect("rsguard loads both");
    lookup_both(
        "paths",
        &theirs,
        &ours,
        &[b"/x", b"/y", b"/alias/m", b"/balias/m", b"/var/log/m"],
    );

    // Within one file the duplicate fails both.
    std::fs::write(&a, b"/x\t<<none>>\n").unwrap();
    std::fs::write(&b, b"/y\t<<none>>\n/y\t<<none>>\n").unwrap();
    assert!(multi_path_labeler(&[&a, &b], true).is_none());
    assert!(rsguard::LabelFile::builder()
        .paths([&a, &b])
        .validate(true)
        .build()
        .is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `set_enforcing` flips the kernel's mode, which libselinux's
/// `security_getenforce` and the status page then report, and
/// `load_policy` loads the running policy again, which the status page
/// counts. Without root both writes fail and change nothing.
#[test]
fn setenforce_and_load_policy_as_root() {
    let Ok(selinux) = rsguard::Selinux::as_self() else {
        return;
    };
    let before = selinux.is_enforcing().expect("read enforce");
    let libselinux_mode = || selinux::current_mode() == selinux::SELinuxMode::Enforcing;
    assert_eq!(libselinux_mode(), before);

    if !rustix::process::geteuid().is_root() {
        assert!(selinux.set_enforcing(before).is_err(), "a non-root write");
        assert!(selinux.load_policy(b"").is_err(), "a non-root load");
        assert_eq!(selinux.is_enforcing().unwrap(), before);
        eprintln!("SKIP setenforce_and_load_policy_as_root: checked the refusals only");
        return;
    }

    // Put the mode back even if an assertion below fails.
    struct Restore<'a>(&'a rsguard::Selinux, bool);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            self.0
                .set_enforcing(self.1)
                .expect("restore the enforcing mode");
        }
    }
    let _restore = Restore(selinux, before);

    selinux.set_enforcing(!before).expect("set_enforcing");
    assert_eq!(selinux.is_enforcing().unwrap(), !before);
    assert_eq!(libselinux_mode(), !before);
    let status = rsguard::Status::new().expect("status page");
    assert_eq!(status.is_enforcing(), !before);
    selinux.set_enforcing(before).expect("set_enforcing back");
    assert_eq!(libselinux_mode(), before);

    let policy = std::fs::read(selinux.current_policy_path()).expect("read the running policy");
    let loads = status.policy_load_count();
    selinux.load_policy(&policy).expect("load_policy");
    assert_eq!(status.policy_load_count(), loads + 1);
    assert!(selinux.load_policy(b"not a policy").is_err());
    assert_eq!(status.policy_load_count(), loads + 1);
}

/// A `NetlinkListener` makes the AVC follow the kernel with no access
/// check in the process, and still does while access checks on other
/// threads apply the same changes; a policy load reaches the callbacks
/// with the kernel's counter. Changing the mode and loading a policy
/// need root. The listener-alone step counts on no other test checking
/// access meanwhile, which would apply the changes without the
/// listener; `scripts/fedora-vm/test.sh` runs the root pass with
/// `--test-threads=1`.
#[test]
fn listener_and_polls_follow_the_kernel_as_root() {
    use rsguard::AvcEvent;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let Ok(selinux) = rsguard::Selinux::as_self() else {
        return;
    };
    if !rustix::process::geteuid().is_root() {
        eprintln!("SKIP listener_and_polls_follow_the_kernel_as_root: needs root");
        return;
    }
    let listener = rsguard::NetlinkListener::open().expect("open the listener");
    let before = selinux.is_enforcing().expect("read enforce");
    struct Restore<'a>(&'a rsguard::Selinux, bool);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            self.0
                .set_enforcing(self.1)
                .expect("restore the enforcing mode");
        }
    }
    let _restore = Restore(selinux, before);

    let avc = selinux.avc();
    assert_eq!(avc.mode(), rsguard::AvcMode::Kernel);
    let events = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&events);
    let handle = avc.add_callback(move |e| {
        if matches!(e, AvcEvent::SetEnforcing(_) | AvcEvent::PolicyLoad(_)) {
            seen.lock().unwrap().push(e.clone());
        }
    });
    let last_set_enforcing = || {
        events.lock().unwrap().iter().rev().find_map(|e| match e {
            AvcEvent::SetEnforcing(on) => Some(*on),
            _ => None,
        })
    };
    let within_a_second = |cond: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(1);
        while !cond() {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    };
    // An odd number of changes, so the mode ends opposite to where it
    // started and an AVC that missed them all is caught.
    let toggle = |from: bool| {
        let mut on = from;
        for _ in 0..9 {
            on = !on;
            selinux.set_enforcing(on).expect("set_enforcing");
        }
        on
    };

    // Ends the helper threads' loops when the scope's body leaves,
    // including by a failed assertion; the scope joins them before it
    // passes the panic on, so without this a failure would hang.
    struct SetOnDrop<'a>(&'a AtomicBool, bool);
    impl Drop for SetOnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(self.1, Relaxed);
        }
    }

    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        let stop = &stop;
        s.spawn(move || {
            while !stop.load(Relaxed) {
                listener.process_pending().expect("process_pending");
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let _stop = SetOnDrop(stop, true);

        // Only the listener: this thread makes no access check, and
        // `Selinux::is_enforcing` reads the kernel's file.
        let on = toggle(before);
        assert!(
            within_a_second(&|| avc.is_enforcing() == on),
            "listener alone: the AVC follows the kernel"
        );
        assert_eq!(last_set_enforcing(), Some(on), "listener alone");

        // The listener and four threads checking access.
        let me = rsguard::SecurityContext::current().expect("current context");
        let checking = AtomicBool::new(true);
        let on = std::thread::scope(|c| {
            for _ in 0..4 {
                c.spawn(|| {
                    while checking.load(Relaxed) {
                        let _ = me.check_access(&me, "process", "getattr");
                    }
                });
            }
            let _done = SetOnDrop(&checking, false);
            toggle(on)
        });
        assert!(
            within_a_second(&|| avc.is_enforcing() == on),
            "with access checks: the AVC follows the kernel"
        );
        assert_eq!(last_set_enforcing(), Some(on), "with access checks");

        let status = rsguard::Status::new().expect("status page");
        let loads = status.policy_load_count();
        let policy = std::fs::read(selinux.current_policy_path()).expect("read the running policy");
        selinux.load_policy(&policy).expect("load_policy");
        let load = AvcEvent::PolicyLoad(loads.wrapping_add(1));
        assert!(
            within_a_second(&|| events
                .lock()
                .unwrap()
                .iter()
                .any(|e| format!("{e:?}") == format!("{load:?}"))),
            "{load:?} dispatched"
        );
    });
    avc.remove_callback(handle);
}

/// `load_policy_file` loads the installed policy, and so does
/// libselinux's `selinux_mkload_policy`; which file each picks is
/// compared by `load_policy_file_picks_the_file_libselinux_picks_as_root`.
/// The kernel keeps a boolean changed at run time across the reload,
/// which is why rsguard has nothing to preserve. Without root the load
/// fails and changes nothing.
#[test]
fn load_policy_file_as_root() {
    let Ok(selinux) = rsguard::Selinux::as_self() else {
        return;
    };
    let root = rsguard::PolicyRoot::system();
    let status = rsguard::Status::new().expect("status page");
    let loads = status.policy_load_count();

    if !rustix::process::geteuid().is_root() {
        assert!(selinux.load_policy_file(root).is_err(), "a non-root load");
        assert_eq!(status.policy_load_count(), loads);
        eprintln!("SKIP load_policy_file_as_root: checked the refusal only");
        return;
    }

    // Load the running policy back at the end, which may differ from
    // the one on disk.
    struct Reload<'a>(&'a rsguard::Selinux, Vec<u8>);
    impl Drop for Reload<'_> {
        fn drop(&mut self) {
            self.0
                .load_policy(&self.1)
                .expect("reload the running policy");
        }
    }
    let running = std::fs::read(selinux.current_policy_path()).expect("read the running policy");
    let _reload = Reload(selinux, running);

    let path = selinux.load_policy_file(root).expect("load_policy_file");
    assert_eq!(status.policy_load_count(), loads + 1);
    // Where a file of the kernel's version is installed, it is the one.
    let vers = selinux.policy_version().expect("policyvers");
    let mut exact = root.paths().binary_policy().as_os_str().to_owned();
    exact.push(format!(".{vers}"));
    if Path::new(&exact).exists() {
        assert_eq!(path.as_os_str(), exact);
    }
    eprintln!("load_policy_file loaded {}", path.display());

    selinux::policy::make_and_load().expect("libselinux's load");
    assert_eq!(status.policy_load_count(), loads + 2);

    // A boolean set at run time survives the reload.
    // Sorted, as readdir order is not fixed, and never one that locks
    // out loads or changes what other processes may do.
    let mut names = rsguard::booleans::get_boolean_names().expect("boolean names");
    names.sort();
    let name = names
        .into_iter()
        .find(|n| !n.starts_with("secure_mode") && !n.starts_with("deny_"))
        .expect("a policy with booleans");
    let before = rsguard::booleans::get_boolean_active(&name).expect("boolean value");
    struct Restore(String, bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            rsguard::booleans::set_boolean(&self.0, self.1).expect("restore the boolean");
            rsguard::booleans::commit_booleans().expect("commit the restored boolean");
        }
    }
    let _restore = Restore(name.clone(), before);
    rsguard::booleans::set_boolean(&name, !before).expect("set_boolean");
    rsguard::booleans::commit_booleans().expect("commit_booleans");
    // The kernel counts a boolean commit as a policy load too.
    let loads = status.policy_load_count();
    selinux
        .load_policy_file(root)
        .expect("load_policy_file again");
    assert_eq!(status.policy_load_count(), loads + 1);
    assert_eq!(
        rsguard::booleans::get_boolean_active(&name).unwrap(),
        !before,
        "{name} after the reload"
    );
    eprintln!("{name} kept {} across the reload", !before);
}

/// In a policy root of its own, `load_policy_file` picks the file
/// libselinux's `selinux_mkload_policy` picks: with `policy.<kv>` (the
/// kernel's version) not a policy and the running image at
/// `policy.<kv-1>`, both load `policy.<kv>` and fail, and with the image
/// only at `policy.<kv-2>`, both go down to it and load it. The image is
/// the running policy, so the loads change nothing.
#[test]
fn load_policy_file_picks_the_file_libselinux_picks_as_root() {
    let Ok(selinux) = rsguard::Selinux::as_self() else {
        return;
    };
    if !rustix::process::geteuid().is_root() {
        eprintln!("SKIP load_policy_file_picks_the_file_libselinux_picks_as_root: needs root");
        return;
    }
    let status = rsguard::Status::new().expect("status page");
    let kv = selinux.policy_version().expect("policyvers");
    let running = std::fs::read(selinux.current_policy_path()).expect("read the running policy");

    let base =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("mkload-{}", std::process::id()));
    let dir = base.join("targeted");
    let policy = dir.join("policy");
    std::fs::create_dir_all(&policy).unwrap();

    // libselinux's policy root is process-wide; put it back, and remove
    // the files, even if an assertion fails.
    struct Restore(std::path::PathBuf, std::path::PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            selinux::policy::set_root_path(&self.0).expect("restore libselinux's policy root");
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }
    let system_root = selinux::policy::root_path()
        .expect("libselinux's policy root")
        .to_path_buf();
    let _restore = Restore(system_root, base.clone());
    selinux::policy::set_root_path(&dir).expect("selinux_set_policy_root");
    let ours = rsguard::PolicyRoot::at(&dir).unwrap();
    let file = |vers: u32| policy.join(format!("policy.{vers}"));

    std::fs::write(file(kv), b"not a policy").unwrap();
    std::fs::write(file(kv - 1), &running).unwrap();
    let loads = status.policy_load_count();
    assert!(
        selinux.load_policy_file(&ours).is_err(),
        "rsguard took policy.{}",
        kv - 1
    );
    assert!(
        selinux::policy::make_and_load().is_err(),
        "libselinux took policy.{}",
        kv - 1
    );
    assert_eq!(status.policy_load_count(), loads);

    std::fs::remove_file(file(kv)).unwrap();
    std::fs::rename(file(kv - 1), file(kv - 2)).unwrap();
    assert_eq!(
        selinux.load_policy_file(&ours).expect("rsguard's load"),
        file(kv - 2)
    );
    selinux::policy::make_and_load().expect("libselinux's load");
    assert_eq!(status.policy_load_count(), loads + 2);
}

/// Set by `init_load_policy_as_root` for the child it runs in a mount
/// namespace of its own, to `1` or `0`: the config's mode as libselinux
/// reads it.
const INIT_LOAD_CHILD: &str = "RSGUARD_INIT_LOAD_POLICY_CHILD";

/// `init_load_policy` as an init calls it, run in a child process with
/// a private mount namespace so the mounts it makes stay there. With
/// no `enforcing=` on the command line, it loads the policy and
/// switches the kernel, put in the other mode first, to the config's
/// mode as libselinux's `selinux_getenforcemode` reads it.
#[test]
fn init_load_policy_as_root() {
    let Ok(selinux) = rsguard::Selinux::as_self() else {
        return;
    };
    if !rustix::process::geteuid().is_root() {
        eprintln!("SKIP init_load_policy_as_root: needs root to mount");
        return;
    }
    let status = rsguard::Status::new().expect("status page");
    let loads = status.policy_load_count();
    let enforcing = selinux.is_enforcing().unwrap();
    // The expected mode comes from libselinux, not from the reader
    // under test.
    let config_enforcing = match selinux::boot_mode() {
        Ok(selinux::SELinuxMode::Enforcing) => true,
        Ok(selinux::SELinuxMode::Permissive) => false,
        _ => {
            eprintln!("SKIP init_load_policy_as_root: the config sets no mode to load in");
            return;
        }
    };
    // The child switches the kernel to the config's mode, which is
    // global, not per namespace. Put the mode and the running policy
    // back even if an assertion below fails.
    struct Restore<'a>(&'a rsguard::Selinux, bool, Vec<u8>);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            self.0
                .load_policy(&self.2)
                .expect("reload the running policy");
            self.0
                .set_enforcing(self.1)
                .expect("restore the enforcing mode");
        }
    }
    let running = std::fs::read(selinux.current_policy_path()).expect("read the running policy");
    let _restore = Restore(selinux, enforcing, running);
    // Start from the other mode so the child has to switch it.
    selinux
        .set_enforcing(!config_enforcing)
        .expect("switch the kernel to the other mode");
    let mountinfo = || std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let mounts = mountinfo();

    let out = std::process::Command::new("unshare")
        .args(["--mount", "--propagation", "private"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "init_load_policy_child", "--nocapture"])
        .env(INIT_LOAD_CHILD, if config_enforcing { "1" } else { "0" })
        .output()
        .expect("run unshare");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    eprintln!("child stdout:\n{stdout}child stderr:\n{stderr}");
    assert!(out.status.success(), "the child failed");
    assert!(stdout.contains("1 passed"), "the child test did not run");

    assert_eq!(status.policy_load_count(), loads + 1);
    assert_eq!(
        selinux.is_enforcing().unwrap(),
        config_enforcing,
        "the child switched the mode"
    );
    assert_eq!(mountinfo(), mounts, "the child's mounts leaked out");
}

/// The child of `init_load_policy_as_root`; does nothing on its own.
#[test]
fn init_load_policy_child() {
    let Some(mode) = std::env::var_os(INIT_LOAD_CHILD) else {
        return;
    };
    let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap();
    assert!(
        !cmdline.contains("enforcing="),
        "the expected mode assumes no enforcing= in {cmdline}"
    );
    let expected = mode == "1";
    let outcome = rsguard::init_load_policy();
    println!("init_load_policy: {outcome:?}");
    assert!(
        matches!(outcome, rsguard::InitPolicyLoad::Loaded { enforcing } if enforcing == expected),
        "{outcome:?}"
    );
}

/// With the kernel permissive, `AvcMode::Enforcing` still denies, a
/// kernel change is reported once while the mode is fixed, and
/// `AvcMode::Kernel` follows the kernel again. Root only: the sudo pass
/// runs one test at a time, so no other test sees the mode.
#[test]
fn avc_mode_overrides_a_permissive_kernel_as_root() {
    let Ok(selinux) = rsguard::Selinux::as_self() else {
        return;
    };
    if !rustix::process::geteuid().is_root() {
        eprintln!("SKIP avc_mode_overrides_a_permissive_kernel_as_root: needs root");
        return;
    }
    let before = selinux.is_enforcing().expect("read enforce");
    let target = rsguard::SecurityContext::current().expect("current context");
    // Denied without dontaudit by Fedora's targeted policy.
    let Ok(source) = rsguard::SecurityContext::parse_raw("system_u:system_r:container_t:s0") else {
        eprintln!("SKIP avc_mode_overrides_a_permissive_kernel_as_root: no container_t");
        return;
    };
    let allowed = || source.check_access(&target, "process", "ptrace").unwrap();

    // Put the kernel's mode and the AVC's back even if an assertion fails.
    struct Restore<'a>(&'a rsguard::Selinux, bool);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            self.0.avc().set_mode(rsguard::AvcMode::Kernel);
            self.0
                .set_enforcing(self.1)
                .expect("restore the enforcing mode");
        }
    }
    let _restore = Restore(selinux, before);
    selinux.set_enforcing(true).expect("set_enforcing");
    let avc = selinux.avc();
    if allowed() {
        eprintln!("SKIP avc_mode_overrides_a_permissive_kernel_as_root: the policy allows it");
        return;
    }

    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = std::sync::Arc::clone(&events);
    let handle = avc.add_callback(move |e| {
        if let rsguard::AvcEvent::SetEnforcing(on) = e {
            seen.lock().unwrap().push(*on);
        }
    });

    avc.set_mode(rsguard::AvcMode::Enforcing);
    selinux.set_enforcing(false).expect("set_enforcing");
    assert!(!allowed(), "Enforcing on a permissive kernel");
    assert!(!allowed());
    assert!(avc.is_enforcing());
    assert_eq!(*events.lock().unwrap(), [false], "reported once");

    avc.set_mode(rsguard::AvcMode::Kernel);
    assert!(allowed(), "the permissive kernel again");
    assert!(!avc.is_enforcing());
    avc.remove_callback(handle);
}

/// rsguard and libselinux agree on `security.sehash` values in both
/// directions when rsguard uses libselinux's format: each lists the
/// other's values as matching. Values of the other hash length (SHA-1
/// upstream, SHA-256 on Fedora) are read by rsguard and ignored by
/// libselinux. Writing the xattr needs `CAP_SYS_ADMIN`;
/// `scripts/fedora-vm/test.sh` runs the `_as_root` tests with sudo.
#[test]
fn sehash_digests_interoperate_as_root() {
    use rsguard::restorecon::{SehashAlgorithm, SehashDelete, SehashFormat, SehashRemoval};

    if !rsguard::Selinux::is_enabled() {
        return;
    }
    if !rustix::process::geteuid().is_root() {
        eprintln!("SKIP sehash_digests_interoperate_as_root: needs root");
        return;
    }
    let (Some(restorecon), Some(xattr_tool)) = (tool("restorecon"), tool("restorecon_xattr"))
    else {
        eprintln!("SKIP sehash_digests_interoperate_as_root: policycoreutils is not installed");
        return;
    };
    let Some(input) = libselinux_sehash_input() else {
        eprintln!("SKIP sehash_digests_interoperate_as_root: unknown libselinux release");
        return;
    };
    let base =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("sehash_diff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    std::fs::create_dir_all(root.join("a/b")).unwrap();
    std::fs::create_dir_all(root.join("c")).unwrap();
    std::fs::write(root.join("f"), b"").unwrap();
    std::fs::write(root.join("a/g"), b"").unwrap();
    let label = rsguard::LabelFile::open_default().expect("open file_contexts");
    let remove_all = || {
        let removed = label
            .sehash_entries(&root)
            .recursive(true)
            .delete(SehashDelete::All)
            .run()
            .unwrap();
        assert_eq!(removed.len(), 4, "{removed:?}");
        assert!(removed
            .iter()
            .all(|e| matches!(e.removal, SehashRemoval::Deleted)));
        assert!(rsguard_sehash(&label, &root, input).is_empty());
        assert!(libselinux_sehash(&xattr_tool, &root).is_empty());
    };

    // libselinux writes; rsguard computes the same values.
    let out = std::process::Command::new(&restorecon)
        .arg("-RD")
        .arg(&root)
        .output()
        .expect("run restorecon");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let verdicts = |list: &[(std::path::PathBuf, String, bool)]| -> Vec<bool> {
        list.iter().map(|e| e.2).collect()
    };

    let theirs = libselinux_sehash(&xattr_tool, &root);
    assert_eq!(theirs.len(), 4, "{theirs:?}");
    assert!(theirs.iter().all(|e| e.2), "{theirs:?}");
    let algorithm = SehashAlgorithm::of_len(theirs[0].1.len() / 2).expect("digest length");
    let other = match algorithm {
        SehashAlgorithm::Sha1 => SehashAlgorithm::Sha256,
        _ => SehashAlgorithm::Sha1,
    };
    let format = SehashFormat::new(input, algorithm);
    eprintln!("libselinux {:?} writes {format:?}", libselinux_version());
    let ours = rsguard_sehash(&label, &root, input);
    assert_eq!(ours, theirs);

    // rsguard set to the other hash still reads libselinux's values.
    let stats = label
        .restorecon([&root])
        .sehash_format(format.with_algorithm(other))
        .run()
        .expect("rsguard restorecon");
    assert_eq!(
        (stats.examined, stats.digest_skipped_trees),
        (0, 1),
        "{stats:?}"
    );

    // rsguard writes with libselinux's format; libselinux lists the
    // values as matching.
    remove_all();
    let stats = label
        .restorecon([&root])
        .sehash_format(format)
        .run()
        .expect("rsguard restorecon");
    assert_eq!((stats.errors, stats.digest_written), (0, 4), "{stats:?}");
    let ours = rsguard_sehash(&label, &root, input);
    assert_eq!(verdicts(&ours), [true; 4], "{ours:?}");
    let theirs = libselinux_sehash(&xattr_tool, &root);
    assert_eq!(theirs, ours);

    // libselinux's restorecon -D skips the tree rsguard marked: a file
    // labeled wrongly below it stays so until restorecon runs without
    // the digest.
    let label_of = |p: &Path| {
        let mut buf = [0u8; 256];
        let n = rustix::fs::lgetxattr(p, "security.selinux", &mut buf).expect("read label");
        buf[..n].to_vec()
    };
    let probe = root.join("a/g");
    let right = label_of(&probe);
    let wrong = label_of(Path::new("/etc"));
    assert_ne!(right, wrong);
    let set_label = |ctx: &[u8]| {
        rustix::fs::lsetxattr(
            &probe,
            "security.selinux",
            ctx,
            rustix::fs::XattrFlags::empty(),
        )
        .expect("set label")
    };
    let run_restorecon = |args: &str| {
        let out = std::process::Command::new(&restorecon)
            .arg(args)
            .arg(&root)
            .output()
            .expect("run restorecon");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    set_label(&wrong);
    run_restorecon("-RD");
    assert_eq!(
        label_of(&probe),
        wrong,
        "restorecon -D did not skip the tree"
    );
    // Without -F restorecon changes the type and keeps the user.
    let type_of = |ctx: &[u8]| {
        let ctx = String::from_utf8_lossy(ctx).into_owned();
        ctx.split(':').nth(2).unwrap_or_default().to_owned()
    };
    run_restorecon("-R");
    assert_eq!(type_of(&label_of(&probe)), type_of(&right));

    // A stale value is reported, and removed alone.
    let stale = root.join("a");
    rustix::fs::setxattr(
        &stale,
        "security.sehash",
        &vec![0u8; algorithm.digest_len()],
        rustix::fs::XattrFlags::empty(),
    )
    .expect("write a stale sehash");
    let ours = rsguard_sehash(&label, &root, input);
    assert_eq!(
        ours.iter()
            .filter(|e| !e.2)
            .map(|e| &e.0)
            .collect::<Vec<_>>(),
        [&stale]
    );
    let theirs = libselinux_sehash(&xattr_tool, &root);
    assert_eq!(theirs, ours);
    let pruned = label
        .sehash_entries(&root)
        .recursive(true)
        .delete(SehashDelete::NonMatching)
        .sehash_input(input)
        .run()
        .unwrap();
    let deleted: Vec<_> = pruned
        .iter()
        .filter(|e| matches!(e.removal, SehashRemoval::Deleted))
        .map(|e| &e.path)
        .collect();
    assert_eq!(deleted, [&stale]);
    assert_eq!(rsguard_sehash(&label, &root, input).len(), 3);

    // With the other hash, libselinux ignores the values and rsguard
    // reads them as current.
    let removed = label
        .sehash_entries(&root)
        .recursive(true)
        .delete(SehashDelete::All)
        .run()
        .unwrap();
    assert_eq!(removed.len(), 3);
    let stats = label
        .restorecon([&root])
        .sehash_format(format.with_algorithm(other))
        .run()
        .expect("rsguard restorecon");
    assert_eq!(stats.digest_written, 4, "{stats:?}");
    let ours = rsguard_sehash(&label, &root, input);
    assert_eq!(ours.len(), 4, "{ours:?}");
    assert!(ours
        .iter()
        .all(|e| e.2 && e.1.len() == other.digest_len() * 2));
    assert!(libselinux_sehash(&xattr_tool, &root).is_empty());
    let stats = label
        .restorecon([&root])
        .sehash_format(format)
        .run()
        .expect("rsguard restorecon");
    assert_eq!(stats.digest_skipped_trees, 1, "{stats:?}");
    remove_all();

    let _ = std::fs::remove_dir_all(&base);
}

/// `restorecon_xattr -r` leaves out a directory on tmpfs but walks
/// below it, and so does rsguard, which asks `fstatfs` once per device
/// where libselinux asks for every directory: a disk directory
/// bind-mounted below the tmpfs is listed again. Mounting and writing
/// the xattr need root.
#[test]
fn sehash_scan_skips_tmpfs_directories_as_root() {
    struct Unmount(std::path::PathBuf);
    impl Drop for Unmount {
        fn drop(&mut self) {
            let _ = rustix::mount::unmount(&self.0, rustix::mount::UnmountFlags::DETACH);
        }
    }
    const SEHASH: &str = "security.sehash";

    if !rsguard::Selinux::is_enabled() {
        return;
    }
    if !rustix::process::geteuid().is_root() {
        eprintln!("SKIP sehash_scan_skips_tmpfs_directories_as_root: needs root");
        return;
    }
    let (Some(restorecon), Some(xattr_tool)) = (tool("restorecon"), tool("restorecon_xattr"))
    else {
        eprintln!(
            "SKIP sehash_scan_skips_tmpfs_directories_as_root: policycoreutils is not installed"
        );
        return;
    };
    let Some(input) = libselinux_sehash_input() else {
        eprintln!("SKIP sehash_scan_skips_tmpfs_directories_as_root: unknown libselinux release");
        return;
    };
    let base =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("sehash_tmpfs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    let (tmp, bound) = (root.join("t"), root.join("t/m"));
    std::fs::create_dir_all(root.join("a")).unwrap();
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::create_dir_all(base.join("disk")).unwrap();

    rustix::mount::mount(
        "tmpfs",
        &tmp,
        "tmpfs",
        rustix::mount::MountFlags::empty(),
        None,
    )
    .expect("mount tmpfs");
    let _tmpfs = Unmount(tmp.clone());
    std::fs::create_dir_all(tmp.join("u")).unwrap();
    std::fs::create_dir_all(&bound).unwrap();
    rustix::mount::mount_bind(base.join("disk"), &bound).expect("bind mount");
    let _bound = Unmount(bound.clone());

    // libselinux writes its digests; the tmpfs directories get a copy
    // of the root's value, so each one has an xattr to leave out.
    let out = std::process::Command::new(&restorecon)
        .arg("-RD")
        .arg(&root)
        .output()
        .expect("run restorecon");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut value = [0u8; 64];
    let n = rustix::fs::getxattr(&root, SEHASH, &mut value).expect("root's sehash");
    for dir in [tmp.clone(), tmp.join("u")] {
        if let Err(e) =
            rustix::fs::setxattr(&dir, SEHASH, &value[..n], rustix::fs::XattrFlags::empty())
        {
            eprintln!("SKIP sehash_scan_skips_tmpfs_directories_as_root: tmpfs xattr: {e}");
            return;
        }
    }

    let label = rsguard::LabelFile::open_default().expect("open file_contexts");
    let ours = rsguard_sehash(&label, &root, input);
    let paths: Vec<_> = ours.iter().map(|e| e.0.clone()).collect();
    assert_eq!(paths, [root.clone(), root.join("a"), bound.clone()]);
    assert_eq!(ours, libselinux_sehash(&xattr_tool, &root));

    drop(_bound);
    drop(_tmpfs);
    let _ = std::fs::remove_dir_all(&base);
}

// ---- x_contexts and sepgsql_contexts ---------------------------------------

/// libselinux's `selabel_open` of backend `B` on `contents`, or on the
/// policy's default file when `contents` is `None`.
fn object_labeler<B: selinux::label::back_end::BackEnd>(
    name: &str,
    contents: Option<&[u8]>,
) -> selinux::errors::Result<selinux::label::Labeler<B>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Some(contents) = contents else {
        return selinux::label::Labeler::<B>::new(&[], true);
    };
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("labeler-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write contexts file");
    let cpath = CString::new(path.as_os_str().as_bytes()).expect("path without NUL");
    let opts = [(SELABEL_OPT_PATH, cpath.as_ptr().cast())];
    let labeler = selinux::label::Labeler::<B>::new(&opts, true);
    let _ = std::fs::remove_dir_all(&dir);
    labeler
}

fn libselinux_object_lookup<B: selinux::label::back_end::BackEnd>(
    labeler: &selinux::label::Labeler<B>,
    kind: i32,
    key: &str,
) -> Option<String> {
    let key = std::ffi::CString::new(key).ok()?;
    labeler
        .look_up(&key, kind)
        .ok()
        .map(|c| String::from_utf8_lossy(c.as_bytes()).into_owned())
}

/// Keys that each pattern of `contents` should match, and some that
/// none should: the pattern itself, with its wildcards filled in, and
/// cut short.
fn object_keys(contents: &[u8]) -> Vec<String> {
    let mut keys: Vec<String> = ["", "*", "?", "unlisted", "a.b.c", "x/y", "\\"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    for line in String::from_utf8_lossy(contents).lines() {
        let Some(pattern) = line.split_whitespace().nth(1) else {
            continue;
        };
        let mut filled = String::new();
        let mut chars = pattern.chars();
        while let Some(c) = chars.next() {
            match c {
                '*' => filled.push_str("abc"),
                '?' => filled.push('q'),
                '\\' => filled.extend(chars.next()),
                '[' => {
                    let set: String = chars.by_ref().take_while(|&c| c != ']').collect();
                    filled.extend(set.chars().find(|c| !"!^".contains(*c)));
                }
                c => filled.push(c),
            }
        }
        let short: String = filled.chars().take(filled.chars().count() / 2).collect();
        keys.extend([pattern.to_owned(), filled, short]);
    }
    keys.sort();
    keys.dedup();
    keys
}

/// Compare every kind (by its `selabel_lookup` type) and key; returns
/// the number of lookups that found a context.
fn compare_object_lookups<B: selinux::label::back_end::BackEnd>(
    what: &str,
    theirs: &selinux::label::Labeler<B>,
    kinds: impl IntoIterator<Item = i32>,
    ours: impl Fn(i32, &str) -> Option<String>,
    keys: &[String],
) -> usize {
    let mut found = 0;
    let mut diverged = Vec::new();
    for kind in kinds {
        for key in keys {
            let our = ours(kind, key);
            let their = libselinux_object_lookup(theirs, kind, key);
            found += usize::from(their.is_some());
            if our != their {
                diverged.push(format!(
                    "{kind} {key:?}: rsguard={our:?} libselinux={their:?}"
                ));
            }
        }
    }
    assert!(diverged.is_empty(), "{what}: {diverged:#?}");
    found
}

const X_CONTEXTS: &[u8] = b"# comment\n\
    \x20  # indented comment\n\
    property WM_NAME system_u:object_r:wm_name_t:s0\n\
    property _NET_WM_* system_u:object_r:net_wm_t:s0 trailing fields\n\
    property WM_[A-C]* system_u:object_r:wm_range_t:s0\n\
    property CUT_[!0-9]? system_u:object_r:cut_t:s0\n\
    property a#b system_u:object_r:hash_t:s0\n\
    property \\* system_u:object_r:star_t:s0\n\
    property * system_u:object_r:x_default_t:s0\n\
    property WM_CLASS system_u:object_r:never_t:s0\n\
    property missing_context\n\
    bogus WM_NAME system_u:object_r:bogus_t:s0\n\
    extension SELinux system_u:object_r:selinux_ext_t:s0\n\
    extension * system_u:object_r:unknown_ext_t:s0\n\
    client\x0b*\x0bsystem_u:object_r:remote_t:s0\n\
    event X11:Key* system_u:object_r:input_event_t:s0\n\
    event [[:upper:]]* system_u:object_r:upper_event_t:s0\n\
    selection PRIMARY system_u:object_r:primary_t:s0\n\
    poly_property WM_* system_u:object_r:poly_t:s0\n\
    poly_selection * system_u:object_r:poly_sel_t:s0\n";

const SEPGSQL_CONTEXTS: &[u8] = b"# sepgsql_contexts\n\
    db_database template1 system_u:object_r:sepgsql_db_t:s0 # trailing comment\n\
    db_database * system_u:object_r:sepgsql_db_t:s0\n\
    db_schema *.pg_catalog system_u:object_r:sepgsql_sys_schema_t:s0\n\
    db_schema *.* system_u:object_r:sepgsql_schema_t:s0\n\
    db_table *.pg_catalog.* system_u:object_r:sepgsql_sysobj_t:s0\n\
    db_table *.*.secret_? system_u:object_r:sepgsql_secret_table_t:s0\n\
    db_table *.*.* system_u:object_r:sepgsql_table_t:s0\n\
    db_column *.pg_catalog.*.* system_u:object_r:sepgsql_sysobj_t:s0\n\
    db_column a b c d\n\
    db_view only_two\n\
    db_view v#x system_u:object_r:cut_t:s0\n\
    db_bogus * system_u:object_r:bogus_t:s0\n\
    db_sequence *.*.* system_u:object_r:sepgsql_seq_t:s0\n\
    db_procedure *.*.* system_u:object_r:sepgsql_proc_exec_t:s0\n\
    db_blob * system_u:object_r:sepgsql_blob_t:s0\n\
    db_tuple * system_u:object_r:sepgsql_table_t:s0\n\
    db_language sql system_u:object_r:sepgsql_safe_lang_t:s0\n\
    db_language * system_u:object_r:sepgsql_lang_t:s0\n\
    db_exception * system_u:object_r:sepgsql_exception_t:s0\n\
    db_datatype * system_u:object_r:sepgsql_datatype_t:s0\n";

/// `XContexts` and `DbContexts` return libselinux's `selabel_lookup_raw`
/// result for every kind and probe key, on synthetic files and, where
/// the policy ships them, on the default ones. `selabel_open` of these
/// backends does not need SELinux enabled.
#[test]
fn object_context_lookups_match_libselinux() {
    use rsguard::object_contexts::{DbContexts, DbObjectKind, XContexts, XObjectKind};
    use selinux::label::back_end::{DB, X};

    let mut keys = object_keys(X_CONTEXTS);
    keys.extend([
        "WM_B".into(),
        "CUT_xy".into(),
        "CUT_1y".into(),
        "X11:KeyPress".into(),
    ]);
    let theirs = object_labeler::<X>("x_contexts", Some(X_CONTEXTS)).expect("selabel_open X");
    let compare_x = |what: &str, ours: &XContexts, theirs: &selinux::label::Labeler<X>, keys| {
        let kind = |t| {
            *XObjectKind::ALL
                .iter()
                .find(|k| k.selabel_type() == t)
                .unwrap()
        };
        compare_object_lookups(
            what,
            theirs,
            XObjectKind::ALL.iter().map(|k| k.selabel_type()),
            |t, key| ours.lookup(kind(t), key).map(str::to_owned),
            keys,
        )
    };
    let compare_db = |what: &str, ours: &DbContexts, theirs: &selinux::label::Labeler<DB>, keys| {
        let kind = |t| {
            *DbObjectKind::ALL
                .iter()
                .find(|k| k.selabel_type() == t)
                .unwrap()
        };
        compare_object_lookups(
            what,
            theirs,
            DbObjectKind::ALL.iter().map(|k| k.selabel_type()),
            |t, key| ours.lookup(kind(t), key).map(str::to_owned),
            keys,
        )
    };

    let ours = XContexts::from_bytes(X_CONTEXTS);
    let found = compare_x("x_contexts", &ours, &theirs, &keys);
    eprintln!("x_contexts: {} keys, {found} found", keys.len());

    let mut keys = object_keys(SEPGSQL_CONTEXTS);
    keys.extend(["postgres.public.secret_1".into(), "v".into(), "c".into()]);
    let theirs =
        object_labeler::<DB>("sepgsql_contexts", Some(SEPGSQL_CONTEXTS)).expect("selabel_open DB");
    let ours = DbContexts::from_bytes(SEPGSQL_CONTEXTS);
    let found = compare_db("sepgsql_contexts", &ours, &theirs, &keys);
    eprintln!("sepgsql_contexts: {} keys, {found} found", keys.len());

    // The policy's own files, when it ships them.
    match (
        XContexts::open_default(),
        object_labeler::<X>("default", None),
    ) {
        (Ok(ours), Ok(theirs)) => {
            let path = ours.path().expect("opened from a file").to_owned();
            let keys = object_keys(&std::fs::read(&path).unwrap());
            let found = compare_x("default x_contexts", &ours, &theirs, &keys);
            eprintln!(
                "{}: {} specs, {} keys, {found} found",
                path.display(),
                ours.len(),
                keys.len()
            );
        }
        (Err(e), Err(_)) => eprintln!("SKIP default x_contexts: {e}"),
        (ours, theirs) => panic!(
            "default x_contexts: rsguard {:?}, libselinux {:?}",
            ours.map(|o| o.len()),
            theirs.map(|_| ())
        ),
    }
    match (
        DbContexts::open_default(),
        object_labeler::<DB>("default", None),
    ) {
        (Ok(ours), Ok(theirs)) => {
            let path = ours.path().expect("opened from a file").to_owned();
            let keys = object_keys(&std::fs::read(&path).unwrap());
            let found = compare_db("default sepgsql_contexts", &ours, &theirs, &keys);
            eprintln!(
                "{}: {} specs, {} keys, {found} found",
                path.display(),
                ours.len(),
                keys.len()
            );
        }
        (Err(e), Err(_)) => eprintln!("SKIP default sepgsql_contexts: {e}"),
        (ours, theirs) => panic!(
            "default sepgsql_contexts: rsguard {:?}, libselinux {:?}",
            ours.map(|o| o.len()),
            theirs.map(|_| ())
        ),
    }
}
