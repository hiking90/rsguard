// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Lookup-hot-path benchmarks for rsguard's `LabelFile` backend.
//!
//! Measures `lookup`, `partial_match`, and `lookup_best_match` against
//! the AOSP private corpus (~731 patterns). When the dev-dep `selinux`
//! crate can initialize on the host, the libselinux equivalent runs in
//! the same group for direct comparison.
//!
//! Run with:
//!   cargo bench --bench label_lookup
//!
//! The corpus comes from `tests/corpus/external/aosp_private.fc`, which
//! is populated by `tests/corpus/fetch_external.sh`. When absent the
//! whole benchmark binary self-skips so `cargo bench` stays green on
//! cold checkouts.

use std::path::PathBuf;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};

use rsguard::label_file::LabelFile;

/// Path sweep applied per iteration. Picked to cover the rule shapes
/// most likely to stress the lookup pipeline: literal-only matches,
/// regex matches with varying prefix lengths, unmatched paths.
const PROBE_PATHS: &[&str] = &[
    "/system/bin/sh",
    "/system/lib/libc.so",
    "/system/etc/init.rc",
    "/vendor/bin/hw/test",
    "/data/local/tmp/file",
    "/data/app/com.example.app/base.apk",
    "/data/data/com.example.app/files/x",
    "/dev/null",
    "/dev/binder",
    "/sys/kernel/debug/x",
    "/no/such/path/exists",
    "/",
];

fn corpus_path() -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/external/aosp_private.fc");
    if p.exists() {
        Some(p)
    } else {
        eprintln!(
            "label_lookup: corpus {} missing — run tests/corpus/fetch_external.sh",
            p.display()
        );
        None
    }
}

fn bench_lookup(c: &mut Criterion) {
    let fc = match corpus_path() {
        Some(p) => p,
        None => return,
    };
    let label = LabelFile::open(fc).expect("load AOSP private corpus");

    let mut group = c.benchmark_group("lookup");
    group.throughput(Throughput::Elements(PROBE_PATHS.len() as u64));
    group.bench_function("rsguard_sweep", |b| {
        b.iter(|| {
            for p in PROBE_PATHS {
                // Discard result; we want the cost, not the value.
                let _ = label.lookup(p, 0);
            }
        });
    });
    group.finish();
}

fn bench_partial_match(c: &mut Criterion) {
    let fc = match corpus_path() {
        Some(p) => p,
        None => return,
    };
    let label = LabelFile::open(fc).expect("load AOSP private corpus");

    let prefixes: &[&str] = &[
        "/system",
        "/system/bin",
        "/data/data/com.example.app",
        "/vendor/etc",
        "/no/such",
    ];

    let mut group = c.benchmark_group("partial_match");
    for &pre in prefixes {
        group.bench_with_input(BenchmarkId::from_parameter(pre), pre, |b, pre| {
            b.iter(|| {
                let _ = label.partial_match(pre);
            });
        });
    }
    group.finish();
}

fn bench_lookup_best_match(c: &mut Criterion) {
    let fc = match corpus_path() {
        Some(p) => p,
        None => return,
    };
    let label = LabelFile::open(fc).expect("load AOSP private corpus");

    let aliases = ["/system/bin/sh", "/vendor/bin/hw/test", "/data/local/tmp/x"];

    c.bench_function("lookup_best_match_3_aliases", |b| {
        b.iter(|| {
            let _ = label.lookup_best_match("/system/bin/sh", &aliases, 0);
        });
    });
}

#[cfg(target_os = "linux")]
fn bench_libselinux_lookup(c: &mut Criterion) {
    use std::path::Path;
    // libselinux uses whatever the host policy points to. If the host
    // has no SELinux installed, the Labeler init fails and we skip
    // — meaningful comparison requires both sides looking at the same
    // policy, which we can't enforce cross-distro.
    let theirs =
        match selinux::label::Labeler::<selinux::label::back_end::File>::restorecon_default(true) {
            Ok(l) => l,
            Err(_) => {
                eprintln!(
                    "label_lookup: libselinux Labeler init failed; skipping cross-impl bench"
                );
                return;
            }
        };

    let mut group = c.benchmark_group("lookup");
    group.throughput(Throughput::Elements(PROBE_PATHS.len() as u64));
    group.bench_function("libselinux_sweep", |b| {
        b.iter(|| {
            for p in PROBE_PATHS {
                let _ = theirs.look_up_by_path(Path::new(p), None);
            }
        });
    });
    group.finish();
}

#[cfg(not(target_os = "linux"))]
fn bench_libselinux_lookup(_: &mut Criterion) {}

criterion_group!(
    benches,
    bench_lookup,
    bench_partial_match,
    bench_lookup_best_match,
    bench_libselinux_lookup,
);
criterion_main!(benches);
