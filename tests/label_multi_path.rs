// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! `LabelFileBuilder::paths`: several `file_contexts` loaded in order,
//! as AOSP's libselinux loads one file per partition and libselinux
//! 3.12 loads several `SELABEL_OPT_PATH` (1550c8aa). The two differ in
//! the duplicate check and the subs files; Linux follows 3.12 and
//! Android follows AOSP.

#![cfg(any(target_os = "linux", target_os = "android"))]

use std::path::PathBuf;

use rsguard::{Error, LabelFile};

mod support;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = support::target_tmpdir()
            .join(format!("label_multi_path-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Dir(dir)
    }

    fn write(&self, name: &str, body: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, body).expect("write fixture");
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ctx(t: &str) -> String {
    format!("u:object_r:{t}:s0")
}

fn raw(label: &LabelFile, key: &str) -> Option<String> {
    label.lookup(key, 0).ok().map(|r| r.raw().to_owned())
}

/// More than eight input files load and all of them enter the digest.
/// rsguard used to fail past eight, libselinux's old `DIGEST_FILES_MAX`.
#[test]
fn more_than_eight_files_load() {
    let dir = Dir::new("past-eight");
    let paths: Vec<PathBuf> = (0..12)
        .map(|i| {
            dir.write(
                &format!("fc{i}"),
                &format!("/p{i}\t{}\n", ctx(&format!("t{i}"))),
            )
        })
        .collect();
    let label = LabelFile::builder()
        .paths(&paths)
        .build()
        .expect("twelve files load");
    assert_eq!(raw(&label, "/p11"), Some(ctx("t11")));
    assert_eq!(label.digest().spec_files, paths);
}

/// A spec in a later file outranks one in an earlier file even when the
/// earlier one has the longer fixed prefix, exactly as a later line does
/// within one file.
#[test]
fn later_files_outrank_earlier_ones() {
    let dir = Dir::new("order");
    let plat = dir.write(
        "plat_file_contexts",
        &format!(
            "/vendor(/.*)?\t{}\n/data/vendor/foo(/.*)?\t{}\n",
            ctx("vendor_file"),
            ctx("foo_data_file")
        ),
    );
    let vendor = dir.write(
        "vendor_file_contexts",
        &format!(
            "/vendor/bin/hw/x\t{}\n/data/vendor(/.*)?\t{}\n",
            ctx("x_exec"),
            ctx("vendor_data_file")
        ),
    );
    let label = LabelFile::builder()
        .paths([&plat, &vendor])
        .base_only(true)
        .build()
        .expect("load both files");

    assert_eq!(label.paths(), [plat.clone(), vendor.clone()]);
    assert_eq!(label.num_specs(), 4);
    assert_eq!(raw(&label, "/vendor/bin/hw/x"), Some(ctx("x_exec")));
    assert_eq!(raw(&label, "/vendor/lib/y"), Some(ctx("vendor_file")));
    assert_eq!(
        raw(&label, "/data/vendor/foo/z"),
        Some(ctx("vendor_data_file"))
    );

    // Reversed, the plat spec comes last and wins.
    let label = LabelFile::builder()
        .paths([&vendor, &plat])
        .base_only(true)
        .build()
        .expect("load both files");
    let foo = raw(&label, "/data/vendor/foo/z");
    assert_eq!(foo, Some(ctx("foo_data_file")));
}

/// `.local` is looked for next to the first file only, and outranks
/// every base file.
#[test]
fn overlays_come_from_the_first_file() {
    let spec = |t: &str| format!("/a(/.*)?\t{}\n", ctx(t));
    let dir = Dir::new("overlay");
    let first = dir.write("first", &spec("first_t"));
    let second = dir.write("second", &spec("second_t"));
    dir.write("second.local", &spec("second_local_t"));

    let label = LabelFile::builder()
        .paths([&first, &second])
        .build()
        .expect("load");
    assert_eq!(raw(&label, "/a/b"), Some(ctx("second_t")));

    dir.write("first.local", &spec("first_local_t"));
    let label = LabelFile::builder()
        .paths([&first, &second])
        .build()
        .expect("load");
    assert_eq!(raw(&label, "/a/b"), Some(ctx("first_local_t")));
}

/// With `validate(true)`, a spec repeated in a later file is a duplicate
/// on Android, as AOSP's per-file `nodups_specs` over everything loaded
/// so far reports it. On Linux it is not: libselinux 3.12 checks within
/// each file, so a later file may restate a spec. `<<none>>` needs no
/// kernel check.
#[test]
fn duplicates_across_files() {
    let dir = Dir::new("dups");
    let a = dir.write("a", "/x\t<<none>>\n");
    let b = dir.write("b", "/x\t<<none>>\n");
    let load = |validate| {
        LabelFile::builder()
            .paths([&a, &b])
            .base_only(true)
            .validate(validate)
            .build()
    };
    assert_eq!(load(false).expect("unvalidated").num_specs(), 2);
    let validated = load(true);
    #[cfg(target_os = "android")]
    match validated {
        Err(Error::DuplicateSpec { spec, .. }) => assert_eq!(spec, "/x"),
        Err(other) => panic!("expected DuplicateSpec, got {other:?}"),
        Ok(_) => panic!("a duplicate across files must fail a validating load"),
    }
    #[cfg(not(target_os = "android"))]
    match validated {
        Ok(label) => assert_eq!(label.num_specs(), 2),
        Err(e) => panic!("a later file may restate a spec: {e}"),
    }
}

/// Within one file a repeated spec fails a validating load on every
/// target, and the error names that file, not the last one.
#[test]
fn duplicates_within_a_file_name_it() {
    let dir = Dir::new("dups-within");
    let a = dir.write("a", "/x\t<<none>>\n/x\t<<none>>\n");
    let b = dir.write("b", "/y\t<<none>>\n");
    let load = LabelFile::builder()
        .paths([&a, &b])
        .base_only(true)
        .validate(true)
        .build();
    match load {
        Err(Error::DuplicateSpec { spec, path, .. }) => {
            assert_eq!(spec, "/x");
            #[cfg(not(target_os = "android"))]
            assert_eq!(path, a);
            #[cfg(target_os = "android")]
            let _ = path;
        }
        Err(other) => panic!("expected DuplicateSpec, got {other:?}"),
        Ok(_) => panic!("a duplicate within a file must fail a validating load"),
    }
}

/// On Linux only the first file's `.subs_dist` and `.subs` are read, as
/// in libselinux 3.12; a later file's do not apply and are not hashed.
#[cfg(not(target_os = "android"))]
#[test]
fn subs_come_from_the_first_file() {
    let dir = Dir::new("subs");
    let first = dir.write("first", &format!("/real(/.*)?\t{}\n", ctx("real_t")));
    let second = dir.write("second", &format!("/other\t{}\n", ctx("other_t")));
    let first_subs = dir.write("first.subs", "/alias /real\n");
    dir.write("second.subs", "/second /real\n");
    dir.write("second.subs_dist", "/dist /real\n");
    let label = LabelFile::builder()
        .paths([&first, &second])
        .base_only(true)
        .build()
        .expect("load");
    assert_eq!(raw(&label, "/alias/x"), Some(ctx("real_t")));
    assert_eq!(raw(&label, "/second/x"), None);
    assert_eq!(raw(&label, "/dist/x"), None);
    assert_eq!(label.digest().spec_files, [first_subs, first, second]);
}

#[test]
fn a_missing_file_fails_the_load() {
    let dir = Dir::new("missing");
    let a = dir.write("a", &format!("/x\t{}\n", ctx("x_t")));
    let gone = dir.0.join("gone");
    assert!(LabelFile::builder()
        .paths([&a, &gone])
        .base_only(true)
        .build()
        .is_err());
}

/// At most 254 files, with or without `base_only`, as libselinux 3.12
/// takes them: `BASEONLY` is one of its at most 255 options, and the
/// overlays otherwise take input numbers 254 and 255.
#[test]
fn too_many_files_are_rejected() {
    let dir = Dir::new("many");
    let a = dir.write("a", &format!("/x\t{}\n", ctx("x_t")));
    let paths = vec![a; 255];
    let load = |n: usize, base_only: bool| {
        LabelFile::builder()
            .paths(&paths[..n])
            .base_only(base_only)
            .build()
            .is_ok()
    };
    for base_only in [true, false] {
        assert!(load(254, base_only), "{base_only}");
        assert!(!load(255, base_only), "{base_only}");
    }
}
