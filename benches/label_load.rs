// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Cold-load benchmarks — parse + regex compile + spec tree build
//! from a raw `file_contexts` text file. This is the time a fresh
//! process pays before any lookup. The hot-path numbers live in
//! `label_lookup.rs`.
//!
//! Run with:
//!   cargo bench --bench label_load

use std::path::PathBuf;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};

use rsguard::label_file::LabelFile;

fn fixture(name: &str) -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/corpus/external")
        .join(name);
    if p.exists() {
        Some(p)
    } else {
        None
    }
}

fn bench_cold_load(c: &mut Criterion) {
    let candidates = [
        ("aosp_private", fixture("aosp_private.fc")),
        ("aosp_vendor", fixture("aosp_vendor.fc")),
    ];
    let any = candidates.iter().any(|(_, p)| p.is_some());
    if !any {
        eprintln!("label_load: no external corpora — run tests/corpus/fetch_external.sh");
        return;
    }

    let mut group = c.benchmark_group("cold_load");
    // Cold load dominates restorecon startup time; sample fewer times
    // because each iteration rebuilds the whole spec tree.
    group.sample_size(20);
    for (name, path) in candidates.iter() {
        let path = match path.as_ref() {
            Some(p) => p,
            None => continue,
        };
        group.bench_with_input(BenchmarkId::from_parameter(name), path, |b, path| {
            b.iter(|| {
                let _ = LabelFile::open(path.clone()).expect("load corpus");
            });
        });
    }
    group.finish();
}

/// Compare text-parse-then-compile against `.bin.ra` precompile. The
/// archive case requires a fresh sibling `<path>.bin.ra` produced by
/// `rsfcontext_compile`; if it's missing, the bench self-skips.
fn bench_cold_load_bin_ra(c: &mut Criterion) {
    let text = match fixture("aosp_private.fc") {
        Some(p) => p,
        None => return,
    };
    let bin_ra = {
        let mut s = text.as_os_str().to_os_string();
        s.push(".bin.ra");
        std::path::PathBuf::from(s)
    };
    if !bin_ra.exists() {
        eprintln!(
            "label_load: bin.ra missing ({}) — run cargo run --bin rsfcontext_compile -- {}",
            bin_ra.display(),
            text.display()
        );
        return;
    }

    let mut group = c.benchmark_group("cold_load_bin_ra");
    group.sample_size(20);
    group.bench_function("aosp_private_via_bin_ra", |b| {
        b.iter(|| {
            let _ = LabelFile::open(text.clone()).expect("archive-backed load");
        });
    });
    group.finish();
}

#[cfg(target_os = "linux")]
fn bench_libselinux_cold_load(c: &mut Criterion) {
    // libselinux loads from the host's configured policy. We can't
    // point it at our AOSP fixture without going through unsafe FFI
    // path-handle plumbing (selinux-0.6 doesn't expose it as a typed
    // option), so this bench compares against whatever the host uses
    // — informative on hosts where SELinux is installed, no-op
    // otherwise.
    let mut group = c.benchmark_group("cold_load");
    group.sample_size(20);
    group.bench_function("libselinux_host_policy", |b| {
        b.iter(|| {
            let _ =
                selinux::label::Labeler::<selinux::label::back_end::File>::restorecon_default(true);
        });
    });
    group.finish();
}

#[cfg(not(target_os = "linux"))]
fn bench_libselinux_cold_load(_: &mut Criterion) {}

/// Fair "everything compiled" timing: load **plus** force every
/// regex DFA to be ready. The default `cold_load` numbers are
/// unfair to the archive because the text path defers regex
/// compile to first lookup, while the archive eagerly stages
/// each DFA's serialized bytes. Forcing both sides through
/// `__force_compile_all_regex` exposes the genuine "fully usable"
/// time and is the apples-to-apples comparison.
fn bench_cold_load_eager_compile(c: &mut Criterion) {
    let text = match fixture("aosp_private.fc") {
        Some(p) => p,
        None => return,
    };
    let bin_ra = {
        let mut s = text.as_os_str().to_os_string();
        s.push(".bin.ra");
        std::path::PathBuf::from(s)
    };

    let mut group = c.benchmark_group("cold_load_eager");
    group.sample_size(20);

    // text path: hide any sibling .bin.ra by copying the .fc into a
    // scratch directory.
    {
        let scratch =
            std::env::temp_dir().join(format!("rsguard-bench-text-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        let scratch_fc = scratch.join("file_contexts");
        std::fs::copy(&text, &scratch_fc).unwrap();
        group.bench_function("aosp_private_text_eager", |b| {
            b.iter(|| {
                let label = LabelFile::open(scratch_fc.clone()).expect("text load");
                let _ = label.__force_compile_all_regex();
            });
        });
    }

    // archive path: requires the precompiled sibling.
    if bin_ra.exists() {
        group.bench_function("aosp_private_bin_ra_eager", |b| {
            b.iter(|| {
                let label = LabelFile::open(text.clone()).expect("archive load");
                let _ = label.__force_compile_all_regex();
            });
        });
    } else {
        eprintln!(
            "cold_load_eager: skip archive case ({} missing)",
            bin_ra.display()
        );
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_cold_load,
    bench_cold_load_bin_ra,
    bench_cold_load_eager_compile,
    bench_libselinux_cold_load,
);
criterion_main!(benches);
