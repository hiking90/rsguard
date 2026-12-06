// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! `PropertyContexts` and `ServiceContexts` on fixtures from AOSP
//! `system/sepolicy` (`tests/corpus/android/`). The expectations follow
//! `init`'s property_info rules and AOSP libselinux's exact-match
//! backend; no Android device is involved.

use std::path::PathBuf;

use rsguard::android_contexts::{ContextKind, PropertyContexts, ServiceContexts};
use rsguard::Error;

mod support;

fn corpus(name: &str) -> PathBuf {
    support::manifest_dir()
        .join("tests/corpus/android")
        .join(name)
}

fn props() -> PropertyContexts {
    PropertyContexts::open([
        corpus("plat_property_contexts"),
        corpus("vendor_property_contexts"),
    ])
    .expect("load property_contexts")
}

fn ctx(t: &str) -> String {
    format!("u:object_r:{t}:s0")
}

#[test]
fn property_lookup_follows_init() {
    let p = props();
    let cases: &[(&str, Option<&str>)] = &[
        ("debug.foo", Some("debug_prop")),
        ("debug.db.x", Some("debuggerd_prop")),
        (
            "debug.tracing.desktop_mode_visible_tasks",
            Some("debug_tracing_desktop_mode_visible_tasks_prop"),
        ),
        // An exact entry does not cover longer names; libselinux's
        // prefix-only backend would give the exact entry's context.
        (
            "debug.tracing.desktop_mode_visible_tasks.x",
            Some("debug_prop"),
        ),
        ("persist.sys.safemode", Some("safemode_prop")),
        // Prefix entries need not end at a dot.
        ("persist.sys.safemode_x", Some("safemode_prop")),
        ("persist.sys.other", Some("system_prop")),
        // From the vendor file, longer than the platform prefix.
        ("persist.sys.vendor_x.a", Some("vendor_x_prop")),
        ("ro.build.fingerprint", Some("fingerprint_prop")),
        ("ro.build.fingerprint2", None),
        (
            "ro.boot.vendor.overlay.theme",
            Some("vendor_overlay_theme_prop"),
        ),
        ("ro.boot.vendor.overlay.theme2", Some("overlay_prop")),
        ("ctl.fuse_x", Some("ctl_fuse_prop")),
        ("ctl.start$adbd", Some("ctl_start_prop")),
        ("ctl.other", Some("ctl_default_prop")),
        ("fastbootd.protocol", Some("fastbootd_protocol_prop")),
        ("unknown.prop", None),
        // Malformed lines are skipped, as init skips them.
        ("bad.op", None),
        ("bad.type", None),
    ];
    for &(name, want) in cases {
        let want = want.map(ctx);
        assert_eq!(p.lookup(name).map(str::to_owned), want, "{name}");
    }
    assert_eq!(p.skipped_lines(), 2);
    assert_eq!(p.len(), 16);
    assert_eq!(
        p.paths(),
        [
            corpus("plat_property_contexts"),
            corpus("vendor_property_contexts")
        ]
    );
    assert_eq!(PropertyContexts::DEFAULT_CONTEXT, ctx("default_prop"));
}

#[test]
fn property_duplicates_fail_per_match_type() {
    let dup = PropertyContexts::from_bytes(b"a. u:object_r:x:s0\na. u:object_r:y:s0\n");
    match dup {
        Err(Error::DuplicateKey {
            key, first, second, ..
        }) => {
            assert_eq!((key.as_str(), first.as_str()), ("a.", "u:object_r:x:s0"));
            assert_eq!(second, "u:object_r:y:s0");
        }
        other => panic!("expected DuplicateKey, got {other:?}"),
    }
    // `init` also rejects a repeat with the same context.
    assert!(
        PropertyContexts::from_bytes(b"a u:object_r:x:s0\na u:object_r:x:s0 prefix\n").is_err()
    );
    // The same name as an exact and as a prefix entry is two entries.
    let both = PropertyContexts::from_bytes(b"a u:object_r:x:s0 exact\na u:object_r:y:s0\n")
        .expect("exact and prefix of one name");
    assert_eq!(both.lookup("a"), Some("u:object_r:x:s0"));
    assert_eq!(both.lookup("ab"), Some("u:object_r:y:s0"));
}

#[test]
fn service_lookup_is_exact_with_a_wildcard() {
    let s = ServiceContexts::open([corpus("plat_service_contexts")]).expect("load");
    assert_eq!(s.lookup("activity"), Some(ctx("activity_service").as_str()));
    assert_eq!(
        s.lookup("android.frameworks.stats.IStats/default"),
        Some(ctx("fwk_stats_service").as_str())
    );
    // No prefix matching: `activity_x` falls to `*`.
    assert_eq!(
        s.lookup("activity_x"),
        Some(ctx("default_android_service").as_str())
    );
    assert_eq!(s.len(), 5);

    let no_wildcard = ServiceContexts::from_bytes(b"a u:object_r:a:s0\n").unwrap();
    assert_eq!(no_wildcard.lookup("b"), None);
}

#[test]
fn service_errors_fail_the_load_like_libselinux() {
    match ServiceContexts::from_bytes(b"a u:object_r:x:s0\na u:object_r:y:s0\n") {
        Err(Error::DuplicateKey { key, .. }) => assert_eq!(key, "a"),
        other => panic!("expected DuplicateKey, got {other:?}"),
    }
    match ServiceContexts::from_bytes(b"# c\n\n  a\n") {
        Err(Error::MalformedLine { lineno, .. }) => assert_eq!(lineno, 3),
        other => panic!("expected MalformedLine, got {other:?}"),
    }
    match ServiceContexts::from_bytes("caf\u{e9} u:object_r:x:s0\n".as_bytes()) {
        Err(Error::MalformedLine { reason, .. }) => assert!(reason.contains("ASCII")),
        other => panic!("expected MalformedLine, got {other:?}"),
    }
    // Fields after the second are ignored, non-ASCII or not.
    let s = ServiceContexts::from_bytes("a u:object_r:x:s0 caf\u{e9}\n".as_bytes()).unwrap();
    assert_eq!(s.lookup("a"), Some("u:object_r:x:s0"));
    assert!(ServiceContexts::open(Vec::<PathBuf>::new()).is_err());
}

/// Fields split on C `isspace`, which includes `\v`, in both readers.
/// libselinux's service reader ends a line at a NUL (`strlen`); `init`'s
/// property reader keeps it as a byte of the field. Neither trims a
/// non-ASCII space such as U+00A0.
#[test]
fn readers_split_lines_as_their_c_readers_do() {
    let s = ServiceContexts::from_bytes(b"a\x0bu:object_r:x:s0\n").unwrap();
    assert_eq!(s.lookup("a"), Some("u:object_r:x:s0"));
    match ServiceContexts::from_bytes(b"a\0b u:object_r:x:s0\n") {
        Err(Error::MalformedLine { reason, .. }) => assert!(reason.contains("missing")),
        other => panic!("expected MalformedLine, got {other:?}"),
    }
    let s = ServiceContexts::from_bytes(b"a u:object_r:x:s0\0 junk\n").unwrap();
    assert_eq!(s.lookup("a"), Some("u:object_r:x:s0"));

    let p = PropertyContexts::from_bytes(b"\x0ba.\x0bu:object_r:x:s0\x0bexact\x0b\n").unwrap();
    assert_eq!(p.skipped_lines(), 0);
    assert_eq!(p.lookup("a."), Some("u:object_r:x:s0"));
    assert_eq!(p.lookup("a.b"), None, "an exact entry");
    let p = PropertyContexts::from_bytes(b"b\0c. u:object_r:y:s0\n").unwrap();
    assert_eq!(p.lookup("b\0c.d"), Some("u:object_r:y:s0"));
    let p = PropertyContexts::from_bytes("c. u:object_r:z:s0\u{a0}\n".as_bytes()).unwrap();
    assert_eq!(p.lookup("c.d"), Some("u:object_r:z:s0\u{a0}"));
}

#[test]
fn default_paths_resolve_under_a_root() {
    let root =
        support::target_tmpdir().join(format!("android_contexts-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let etc = root.join("system/etc/selinux");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::copy(
        corpus("plat_service_contexts"),
        etc.join("plat_service_contexts"),
    )
    .unwrap();
    let files = ContextKind::Service.existing_files(&root);
    assert_eq!(files, [etc.join("plat_service_contexts")]);
    let s = ServiceContexts::open(&files).expect("load");
    assert_eq!(s.paths(), files);
    let _ = std::fs::remove_dir_all(&root);

    assert!(ServiceContexts::open_default(ContextKind::File).is_err());
}

/// The whole AOSP `private/property_contexts`, when
/// `tests/corpus/fetch_external.sh aosp_props` has fetched it: every
/// line parses and nothing is duplicated.
#[test]
fn full_aosp_property_contexts_load() {
    let path = support::manifest_dir().join("tests/corpus/external/aosp_property_contexts");
    if !path.exists() {
        eprintln!(
            "SKIP full_aosp_property_contexts_load: {} not fetched",
            path.display()
        );
        return;
    }
    let p = PropertyContexts::open([&path]).expect("load AOSP property_contexts");
    assert_eq!(p.skipped_lines(), 0);
    assert!(p.len() > 1000, "{} entries", p.len());
    assert_eq!(
        p.lookup("ro.build.fingerprint"),
        Some(ctx("fingerprint_prop").as_str())
    );
}
