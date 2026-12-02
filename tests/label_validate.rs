// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! `LabelFileBuilder::validate(true)` across every input format the
//! loader accepts: text, v6 `file_contexts.bin`, and `.bin.ra`.
//!
//! The fixture `corpus/typed_kinds.fc` labels its specs with made-up
//! types (`reg_t`, `dir_t`, …), so a validating load of it fails on
//! every host, for a host-dependent reason:
//!
//! * SELinux enabled — the kernel rejects the context, reported as
//!   [`Error::InvalidSpecContext`];
//! * SELinux not enabled — nothing can check the context, and the
//!   SELinux-unavailable error passes through unchanged (libselinux fails
//!   the same way, with `ENOENT`).
//!
//! The libselinux-differential counterparts live in `diff_libselinux.rs`.

#![cfg(any(target_os = "linux", target_os = "android"))]

use std::path::{Path, PathBuf};

use rsguard::{Error, LabelFile, Selinux};

const TYPED_KINDS_FC: &[u8] = include_bytes!("corpus/typed_kinds.fc");
const TYPED_KINDS_V6_BIN: &[u8] = include_bytes!("corpus/typed_kinds.fc.bin");
const TYPED_KINDS_V5_BIN: &[u8] = include_bytes!("corpus/typed_kinds.v5.fc.bin");

/// A fresh, empty directory unique to this call. Tests run in parallel,
/// so a shared name would let one test overwrite another's fixture.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "rsguard-validate-{}-{}-{}",
            tag,
            std::process::id(),
            n
        ));
        std::fs::create_dir_all(&p).expect("create temp dir");
        TempDir(p)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).expect("write fixture");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn load(path: &Path, validate: bool) -> rsguard::Result<LabelFile> {
    LabelFile::builder()
        .path(path)
        .base_only(true)
        .validate(validate)
        .build()
}

/// Validating load that must fail. (`LabelFile` has no `Debug`, so
/// `expect_err` is unavailable.)
fn load_rejected(path: &Path) -> Error {
    match load(path, true) {
        Ok(_) => panic!("{}: fixture types are not in any policy", path.display()),
        Err(e) => e,
    }
}

/// Assert `err` is the failure a validating load of `typed_kinds.fc`
/// must produce on this host. `lineno` is the position expected in an
/// `InvalidSpecContext` (text reports one, v6 and `.bin.ra` do not).
fn assert_fixture_rejected(err: &Error, lineno_expected: bool) {
    if Selinux::is_enabled() {
        match err {
            Error::InvalidSpecContext { lineno, .. } => {
                assert_eq!(lineno.is_some(), lineno_expected, "got {err:?}")
            }
            other => panic!("expected InvalidSpecContext, got {other:?}"),
        }
    } else {
        assert!(
            !matches!(err, Error::InvalidSpecContext { .. }),
            "without SELinux the init error must pass through, got {err:?}"
        );
    }
}

/// `<<none>>` is never sent to the kernel, so a validating load of a
/// `<<none>>`-only file succeeds whether or not SELinux is enabled.
#[test]
fn none_only_file_validates_on_every_host() {
    let dir = TempDir::new("none");
    let fc = dir.write("file_contexts", b"/a\t<<none>>\n/b(/.*)?\t<<none>>\n");
    let label = load(&fc, true).expect("<<none>> needs no kernel check");
    assert_eq!(label.num_specs(), 2);
}

/// An empty file is a valid `file_contexts` with no specs, for the base
/// file and for an overlay alike. Fedora ships an empty
/// `file_contexts.local`, so `open_default()` depends on this.
#[test]
fn empty_files_load() {
    let dir = TempDir::new("empty");
    let fc = dir.write("file_contexts", b"");
    for validate in [false, true] {
        assert_eq!(load(&fc, validate).expect("empty base").num_specs(), 0);
    }

    let dir = TempDir::new("empty-local");
    let fc = dir.write("file_contexts", b"/a\t<<none>>\n");
    dir.write("file_contexts.local", b"");
    let label = LabelFile::builder()
        .path(&fc)
        .build()
        .expect("empty .local overlay");
    assert_eq!(label.num_specs(), 1);
}

#[test]
fn text_validate_rejects_fixture() {
    let dir = TempDir::new("text");
    let fc = dir.write("file_contexts", TYPED_KINDS_FC);
    assert_eq!(load(&fc, false).expect("unvalidated load").num_specs(), 8);
    assert_fixture_rejected(&load_rejected(&fc), true);
}

#[test]
fn v6_bin_validate_rejects_fixture() {
    let dir = TempDir::new("v6");
    let bin = dir.write("file_contexts.bin", TYPED_KINDS_V6_BIN);
    assert_eq!(load(&bin, false).expect("unvalidated load").num_specs(), 8);
    assert_fixture_rejected(&load_rejected(&bin), false);
}

/// A present but malformed `.local` overlay fails the load even without
/// validation, as libselinux's does; only a missing overlay is skipped.
/// The `.local` line here has a single field, which the parser rejects.
#[test]
fn broken_local_overlay_fails_load() {
    let dir = TempDir::new("local");
    let fc = dir.write("file_contexts", b"/a\t<<none>>\n");
    let full = || LabelFile::builder().path(&fc).build();
    assert_eq!(full().expect("no overlay yet").num_specs(), 1);

    dir.write("file_contexts.local", b"/b\t<<none>>\n");
    assert_eq!(full().expect("well-formed overlay").num_specs(), 2);

    dir.write("file_contexts.local", b"/b\n");
    assert!(full().is_err(), "malformed .local must fail the load");
    // base_only skips the overlay entirely.
    assert_eq!(load(&fc, false).expect("base only").num_specs(), 1);
}

/// A validating load rejects duplicate specs in the base file. With
/// `<<none>>` contexts no kernel check runs, so this holds on every host.
/// Overlays are not checked, as in libselinux.
#[test]
fn validate_rejects_duplicates_in_base_only() {
    let dup = b"/a\t<<none>>\n/a\t<<none>>\n";
    let dir = TempDir::new("dups");
    let fc = dir.write("file_contexts", dup);
    assert_eq!(load(&fc, false).expect("unvalidated load").num_specs(), 2);
    match load(&fc, true) {
        Err(Error::DuplicateSpec { spec, .. }) => assert_eq!(spec, "/a"),
        Err(other) => panic!("expected DuplicateSpec, got {other:?}"),
        Ok(_) => panic!("duplicate specs must fail a validating load"),
    }

    let dir = TempDir::new("dups-local");
    let fc = dir.write("file_contexts", b"/a\t<<none>>\n");
    dir.write("file_contexts.local", dup);
    let label = LabelFile::builder()
        .path(&fc)
        .validate(true)
        .build()
        .expect("duplicates in .local are not checked");
    assert_eq!(label.num_specs(), 3);
}

/// `build_from_bytes` applies `validate(true)` the same way a file load
/// does: context checks for text, v5 and v6 input, and the duplicate
/// check for the buffer.
#[test]
fn memory_input_validates_like_a_file() {
    let from_bytes = |data: &[u8]| LabelFile::builder().validate(true).build_from_bytes(data);

    let label = from_bytes(b"/a\t<<none>>\n").expect("<<none>> needs no kernel check");
    assert_eq!(label.num_specs(), 1);

    // v5 specs go through the text path's `insert_spec`, which reports
    // the 1-based spec index as the line number.
    for (tag, data, lineno_expected) in [
        ("text", TYPED_KINDS_FC, true),
        ("v5", TYPED_KINDS_V5_BIN, true),
        ("v6", TYPED_KINDS_V6_BIN, false),
    ] {
        match from_bytes(data) {
            Ok(_) => panic!("{tag}: fixture types are not in any policy"),
            Err(e) => assert_fixture_rejected(&e, lineno_expected),
        }
    }

    match from_bytes(b"/a\t<<none>>\n/a\t<<none>>\n") {
        Err(Error::DuplicateSpec { spec, .. }) => assert_eq!(spec, "/a"),
        Err(other) => panic!("expected DuplicateSpec, got {other:?}"),
        Ok(_) => panic!("duplicate specs must fail a validating load"),
    }
}

/// `build_from_bytes_named` puts its name where `build_from_bytes` puts
/// `<memory>`, and opens nothing by that name.
#[test]
fn memory_input_errors_carry_the_given_name() {
    let dup = b"/a\t<<none>>\n/a\t<<none>>\n";
    let named = "/no/such/dir/file_contexts";
    for (want, got) in [
        (
            named,
            LabelFile::builder()
                .validate(true)
                .build_from_bytes_named(dup, named),
        ),
        (
            "<memory>",
            LabelFile::builder().validate(true).build_from_bytes(dup),
        ),
    ] {
        match got {
            Err(Error::DuplicateSpec { path, .. }) => assert_eq!(path, Path::new(want)),
            Err(other) => panic!("expected DuplicateSpec, got {other:?}"),
            Ok(_) => panic!("duplicate specs must fail a validating load"),
        }
    }

    let label = LabelFile::builder()
        .build_from_bytes_named(b"/a\t<<none>>\n", named)
        .expect("load");
    assert!(label.paths().is_empty());
}

/// Write `typed_kinds.fc` and its `.bin.ra` into `dir`, returning the
/// text path the loader is pointed at.
fn write_fixture_with_bin_ra(dir: &TempDir) -> PathBuf {
    let fc = dir.write("file_contexts", TYPED_KINDS_FC);
    let archive = load(&fc, false)
        .expect("unvalidated text load")
        .to_bin_ra(TYPED_KINDS_FC)
        .expect("serialize .bin.ra");
    dir.write("file_contexts.bin.ra", &archive);
    fc
}

/// A validation failure inside a `.bin.ra` is reported as is, not
/// treated as an unusable archive that falls back to the text. The
/// absent line number shows the error came from the archive.
#[test]
fn bin_ra_validate_rejects_fixture_without_text_fallback() {
    let dir = TempDir::new("binra");
    let fc = write_fixture_with_bin_ra(&dir);
    assert_eq!(load(&fc, false).expect("unvalidated load").num_specs(), 8);
    assert_fixture_rejected(&load_rejected(&fc), false);
}

// ---- validate_with: a check instead of the kernel's -------------------

// `mode_t` is `u16` on 32-bit bionic and `u32` elsewhere.
#[allow(clippy::unnecessary_cast)]
const S_IFDIR: u32 = libc::S_IFDIR as u32;
#[allow(clippy::unnecessary_cast)]
const S_IFREG: u32 = libc::S_IFREG as u32;

/// A check that replaces `dir_t` with `etc_t`, rejects `blk_t` when
/// `reject` is set, keeps the rest, and counts its calls.
fn rewrite_check(
    reject: bool,
    calls: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
) -> impl Fn(&str) -> rsguard::Result<rsguard::ContextValidation> + Send + Sync + 'static {
    use rsguard::ContextValidation;
    let calls = std::sync::Arc::clone(calls);
    move |ctx| {
        calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(if ctx.contains(":dir_t:") {
            ContextValidation::Replace(ctx.replace(":dir_t:", ":etc_t:"))
        } else if reject && ctx.contains(":blk_t:") {
            ContextValidation::Invalid
        } else {
            ContextValidation::Valid
        })
    }
}

/// Every input format keeps the context the check gives, and asks it
/// once per distinct context, on every host: the kernel is not asked.
#[test]
fn validate_with_replaces_contexts_in_every_format() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dir = TempDir::new("with");
    let fc = write_fixture_with_bin_ra(&dir);
    let text_dir = TempDir::new("with-text");
    let text = text_dir.write("file_contexts", TYPED_KINDS_FC);

    let check_loaded = |label: LabelFile, calls: &AtomicUsize, what: &str| {
        assert_eq!(label.num_specs(), 8, "{what}");
        assert_eq!(
            calls.load(Ordering::Relaxed),
            8,
            "{what}: one call per context"
        );
        let dir_spec = label.lookup("/test/dir", S_IFDIR).expect(what);
        assert_eq!(dir_spec.raw(), "system_u:object_r:etc_t:s0", "{what}");
        let reg_spec = label.lookup("/test/reg", S_IFREG).expect(what);
        assert_eq!(reg_spec.raw(), "system_u:object_r:reg_t:s0", "{what}");
    };
    for (what, path) in [("text", &text), (".bin.ra", &fc)] {
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let label = LabelFile::builder()
            .path(path)
            .base_only(true)
            .validate_with(rewrite_check(false, &calls))
            .build()
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        check_loaded(label, &calls, what);
    }
    for (what, bytes) in [("v6", TYPED_KINDS_V6_BIN), ("v5", TYPED_KINDS_V5_BIN)] {
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let label = LabelFile::builder()
            .validate_with(rewrite_check(false, &calls))
            .build_from_bytes(bytes)
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        check_loaded(label, &calls, what);
    }
}

/// `Invalid` fails the load as a kernel rejection does, with the line
/// for text and without it for `.bin.ra`; the check's own error passes
/// through unchanged.
#[test]
fn validate_with_rejects_and_passes_errors_through() {
    use std::sync::atomic::AtomicUsize;
    let dir = TempDir::new("with-reject");
    let fc = write_fixture_with_bin_ra(&dir);
    let text_dir = TempDir::new("with-reject-text");
    let text = text_dir.write("file_contexts", TYPED_KINDS_FC);
    for (path, lineno) in [(&text, Some(4)), (&fc, None)] {
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let result = LabelFile::builder()
            .path(path)
            .base_only(true)
            .validate_with(rewrite_check(true, &calls))
            .build();
        match result {
            Err(Error::InvalidSpecContext {
                lineno: got,
                context,
                ..
            }) => {
                assert_eq!(got, lineno, "{}", path.display());
                assert_eq!(context, "system_u:object_r:blk_t:s0");
            }
            Err(e) => panic!("{}: expected InvalidSpecContext, got {e:?}", path.display()),
            Ok(_) => panic!("{}: blk_t must be rejected", path.display()),
        }
    }

    let failing = LabelFile::builder()
        .validate_with(|_| Err(Error::SelinuxNotEnabled))
        .build_from_bytes(TYPED_KINDS_FC);
    assert!(matches!(failing, Err(Error::SelinuxNotEnabled)));
}

/// The setfiles-style check keeps every context while SELinux is off,
/// and with SELinux on rejects the fixture's made-up types.
#[test]
fn canonicalize_spec_context_follows_setfiles() {
    let result = LabelFile::builder()
        .validate_with(rsguard::canonicalize_spec_context)
        .build_from_bytes(TYPED_KINDS_FC);
    if Selinux::is_enabled() {
        assert!(
            matches!(result, Err(Error::InvalidSpecContext { .. })),
            "made-up types must be rejected"
        );
    } else {
        assert_eq!(result.expect("kept as is").num_specs(), 8);
    }
}
