// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Per-component timing for `.bin.ra` cold load.
//!
//! `bench_cold_load_bin_ra` in `label_load.rs` reports the wall-clock
//! cost of a full `Label::new` against an archive-backed corpus. That
//! number conflates four phases:
//!
//!  1. file I/O (read 2 MB blob into memory)
//!  2. archive header + sidtab + node-list parse
//!  3. per-spec DFA `from_bytes` (× 731 specs on AOSP private)
//!  4. graft into the live `SpecNode` tree
//!
//! This bench isolates each so we can target the actual bottleneck
//! when iterating the serializer.

use std::path::PathBuf;

use criterion::{criterion_group, criterion_main, Criterion};

fn corpus_path() -> Option<(PathBuf, PathBuf)> {
    let text =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/external/aosp_private.fc");
    let archive = {
        let mut s = text.as_os_str().to_os_string();
        s.push(".bin.ra");
        PathBuf::from(s)
    };
    if text.exists() && archive.exists() {
        Some((text, archive))
    } else {
        eprintln!(
            "bin_ra_components: missing {} or {} — run rsfcontext_compile first",
            text.display(),
            archive.display()
        );
        None
    }
}

fn bench_io_only(c: &mut Criterion) {
    let (_text, archive) = match corpus_path() {
        Some(p) => p,
        None => return,
    };
    let mut group = c.benchmark_group("bin_ra_components");
    group.sample_size(50);
    group.bench_function("phase_1_file_read", |b| {
        b.iter(|| {
            let _v = std::fs::read(&archive).expect("read archive");
        });
    });
    group.finish();
}

fn bench_parse_only(c: &mut Criterion) {
    let (text, archive) = match corpus_path() {
        Some(p) => p,
        None => return,
    };
    let raw = std::fs::read(&archive).expect("read archive");
    let text_bytes = std::fs::read(&text).expect("read text");
    let want_sha = rsguard::__bench::sha256_of(&text_bytes);

    let mut group = c.benchmark_group("bin_ra_components");
    group.sample_size(50);
    group.bench_function("phase_2_archive_parse", |b| {
        b.iter(|| {
            let _arch =
                rsguard::__bench::read_archive(&raw, Some(&want_sha)).expect("parse archive");
        });
    });
    group.finish();
}

fn bench_dfa_deserialize_all(c: &mut Criterion) {
    let (text, archive) = match corpus_path() {
        Some(p) => p,
        None => return,
    };
    let raw = std::fs::read(&archive).expect("read archive");
    let text_bytes = std::fs::read(&text).expect("read text");
    let want_sha = rsguard::__bench::sha256_of(&text_bytes);
    let parsed = rsguard::__bench::read_archive(&raw, Some(&want_sha)).expect("parse");

    // Collect every regex spec's DFA blob into a flat list so the
    // bench measures only the deserialize call set, not the parse.
    let dfa_blobs: Vec<Vec<u8>> = parsed.regex_blobs().map(<[u8]>::to_vec).collect();

    eprintln!("bin_ra_components: {} DFAs total", dfa_blobs.len());

    let mut group = c.benchmark_group("bin_ra_components");
    group.sample_size(30);
    group.bench_function("phase_3_deserialize_all_dfas", |b| {
        b.iter(|| {
            for blob in &dfa_blobs {
                let _dfa = rsguard::__bench::deserialize_dfa(blob).expect("dfa");
            }
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_io_only,
    bench_parse_only,
    bench_dfa_deserialize_all
);
criterion_main!(benches);
