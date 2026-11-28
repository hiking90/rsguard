// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! End-to-end round-trip for the `.bin.ra` precompile format.
//!
//! Loads a text `file_contexts`, serializes the in-memory spec tree
//! to `.bin.ra`, then loads the archive back and compares lookup
//! results across the synthetic corpus. The text and archive paths
//! must produce identical contexts for every probe — that's the
//! guarantee end users rely on when `rsfcontext_compile` runs at
//! build time and the archive lands in production.
//!
//! Uses the always-present synthetic corpus so this test runs in
//! every environment, including hosts without SELinux installed. It
//! depends on no C dev-deps, so it also builds and runs on Android
//! (where the `.bin.ra` cache matters — Android ships precompiled
//! `file_contexts.bin`).

#![cfg(any(target_os = "linux", target_os = "android"))]

use std::io::Write;
use std::path::PathBuf;

use rsguard::label_file::{BinRaEncoding, LabelFile};

const REPRESENTATIVE_FC: &[u8] = include_bytes!("corpus/representative.fc");

fn tmp_path(suffix: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "rsguard-binra-{}-{}-{}",
        std::process::id(),
        n,
        suffix
    ))
}

fn write_text_fc() -> PathBuf {
    let p = tmp_path("fc");
    std::fs::File::create(&p)
        .expect("create fc")
        .write_all(REPRESENTATIVE_FC)
        .expect("write fc");
    p
}

#[test]
fn text_and_bin_ra_produce_identical_lookups() {
    let _ = env_logger::builder()
        .is_test(true)
        .filter_level(log::LevelFilter::Info)
        .try_init();

    let text_path = write_text_fc();

    // Pass 1: load text → produce reference lookup table.
    let label_text = LabelFile::builder()
        .path(text_path.clone())
        .base_only(true)
        .build()
        .expect("text load");

    let probes: &[(&str, i32)] = &[
        ("/etc/passwd", 0),
        ("/bin/ls", 0),
        ("/usr/local/bin/foo", 0),
        ("/var/log/messages", 0),
        ("/tmp/x", 0),
        ("/dev/null", 0),
    ];
    let reference: Vec<(String, Option<String>)> = probes
        .iter()
        .map(|&(p, m)| {
            let res = label_text
                .lookup(p, m as u32)
                .ok()
                .map(|r| r.raw().to_owned());
            (p.to_owned(), res)
        })
        .collect();

    // Pass 2: serialize → write .bin.ra → reload from same base
    // (loader probes sibling .bin.ra first via try_load_bin_ra).
    let bytes = label_text.to_bin_ra(REPRESENTATIVE_FC).expect("serialize");
    let bin_ra_path = {
        let mut s = text_path.as_os_str().to_os_string();
        s.push(".bin.ra");
        PathBuf::from(s)
    };
    std::fs::File::create(&bin_ra_path)
        .expect("create .bin.ra")
        .write_all(&bytes)
        .expect("write .bin.ra");

    let label_archive = LabelFile::builder()
        .path(text_path.clone())
        .base_only(true)
        .build()
        .expect("archive load");

    // Sanity: the same number of specs landed via both paths.
    assert_eq!(
        label_text.num_specs(),
        label_archive.num_specs(),
        "spec count diverged between text and .bin.ra"
    );

    // Each probe must yield byte-identical raw contexts.
    for (path, want) in &reference {
        let got = label_archive
            .lookup(path, 0)
            .ok()
            .map(|r| r.raw().to_owned());
        assert_eq!(
            &got, want,
            "lookup divergence on {} (text={:?} archive={:?})",
            path, want, got
        );
    }

    // Cleanup
    let _ = std::fs::remove_file(&text_path);
    let _ = std::fs::remove_file(&bin_ra_path);
}

#[test]
fn sparse_archive_round_trip_matches_text() {
    // Sparse archives use packed transition tables (~50% smaller on
    // disk than dense). Lookup semantics must remain bit-identical to
    // the dense / text paths — that's the contract `--sparse` needs to
    // preserve, otherwise the opt-in is unsafe.
    let _ = env_logger::builder()
        .is_test(true)
        .filter_level(log::LevelFilter::Info)
        .try_init();

    let text_path = write_text_fc();

    let label_text = LabelFile::builder()
        .path(text_path.clone())
        .base_only(true)
        .build()
        .expect("text load");

    let probes: &[(&str, i32)] = &[
        ("/etc/passwd", 0),
        ("/bin/ls", 0),
        ("/usr/local/bin/foo", 0),
        ("/var/log/messages", 0),
        ("/tmp/x", 0),
        ("/dev/null", 0),
    ];
    let reference: Vec<(String, Option<String>)> = probes
        .iter()
        .map(|&(p, m)| {
            let res = label_text
                .lookup(p, m as u32)
                .ok()
                .map(|r| r.raw().to_owned());
            (p.to_owned(), res)
        })
        .collect();

    let bytes = label_text
        .to_bin_ra_with(REPRESENTATIVE_FC, BinRaEncoding::Sparse)
        .expect("serialize sparse");

    // Sanity-check: a sparse archive should be at least somewhat
    // smaller than the equivalent dense one. The exact ratio depends
    // on the corpus, but a meaningful regression (sparse > dense) is
    // a red flag worth catching.
    let dense_bytes = label_text
        .to_bin_ra_with(REPRESENTATIVE_FC, BinRaEncoding::Dense)
        .expect("serialize dense");
    assert!(
        bytes.len() < dense_bytes.len(),
        "sparse ({}) should be smaller than dense ({})",
        bytes.len(),
        dense_bytes.len()
    );

    let bin_ra_path = {
        let mut s = text_path.as_os_str().to_os_string();
        s.push(".bin.ra");
        PathBuf::from(s)
    };
    std::fs::File::create(&bin_ra_path)
        .expect("create .bin.ra")
        .write_all(&bytes)
        .expect("write .bin.ra");

    let label_archive = LabelFile::builder()
        .path(text_path.clone())
        .base_only(true)
        .build()
        .expect("sparse archive load");

    assert_eq!(
        label_text.num_specs(),
        label_archive.num_specs(),
        "spec count diverged between text and sparse .bin.ra"
    );

    for (path, want) in &reference {
        let got = label_archive
            .lookup(path, 0)
            .ok()
            .map(|r| r.raw().to_owned());
        assert_eq!(
            &got, want,
            "sparse lookup divergence on {} (text={:?} sparse={:?})",
            path, want, got
        );
    }

    let _ = std::fs::remove_file(&text_path);
    let _ = std::fs::remove_file(&bin_ra_path);
}

#[test]
fn stale_archive_falls_back_to_text() {
    let _ = env_logger::builder()
        .is_test(true)
        .filter_level(log::LevelFilter::Info)
        .try_init();

    let text_path = write_text_fc();
    let bin_ra_path = {
        let mut s = text_path.as_os_str().to_os_string();
        s.push(".bin.ra");
        PathBuf::from(s)
    };

    // Build an archive from one source, but mutate the text on disk
    // afterwards so the sha256 stamps no longer agree.
    let label = LabelFile::builder()
        .path(text_path.clone())
        .base_only(true)
        .build()
        .expect("initial load");
    let bytes = label.to_bin_ra(REPRESENTATIVE_FC).expect("serialize");
    std::fs::File::create(&bin_ra_path)
        .expect("create .bin.ra")
        .write_all(&bytes)
        .expect("write .bin.ra");

    // Mutate the text source: append an extra unrelated rule.
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&text_path)
            .expect("reopen");
        f.write_all(b"\n/tmp/extra_added_after_compile  system_u:object_r:tmp_t:s0\n")
            .expect("append");
    }

    // Reload: archive's stamp no longer matches the text — the loader
    // must log a fallback and parse the text instead. We verify by
    // looking up the newly-added entry, which only the text path
    // knows about.
    let label2 = LabelFile::builder()
        .path(text_path.clone())
        .base_only(true)
        .build()
        .expect("reload");
    let rec = label2
        .lookup("/tmp/extra_added_after_compile", 0)
        .expect("freshly added rule must be picked up after fallback");
    assert!(rec.raw().contains("tmp_t"), "wrong fallback context");

    let _ = std::fs::remove_file(&text_path);
    let _ = std::fs::remove_file(&bin_ra_path);
}

#[test]
fn concurrent_lookups_share_archive_safely() {
    // True zero-copy makes RegexSpec.dfa_bytes a borrow into the
    // mmap region. The archive (Arc<Mmap>) is shared across threads
    // via Arc<Label<_>>, and lookups concurrently exercise:
    //
    //   - OnceLock::get_or_init on a borrowed DFA view
    //     (must be Sync-safe; first thread initializes, others wait)
    //   - `from_bytes_unchecked` over the same mmap bytes
    //     (the read-only mapping guarantees no data race)
    //   - `try_search_fwd` on a shared `CompiledDfa::DenseBorrowed`
    //     (Automaton trait is Sync for the borrowed-storage form)

    let _ = env_logger::builder()
        .is_test(true)
        .filter_level(log::LevelFilter::Warn)
        .try_init();

    let text_path = write_text_fc();

    let label_seed = LabelFile::builder()
        .path(text_path.clone())
        .base_only(true)
        .build()
        .expect("seed load");
    let bytes = label_seed.to_bin_ra(REPRESENTATIVE_FC).expect("serialize");
    let bin_ra_path = {
        let mut s = text_path.as_os_str().to_os_string();
        s.push(".bin.ra");
        PathBuf::from(s)
    };
    std::fs::File::create(&bin_ra_path)
        .expect("create .bin.ra")
        .write_all(&bytes)
        .expect("write .bin.ra");

    let label = std::sync::Arc::new(
        LabelFile::builder()
            .path(text_path.clone())
            .base_only(true)
            .build()
            .expect("archive load"),
    );

    let probes: &[&str] = &[
        "/etc/passwd",
        "/bin/ls",
        "/usr/local/bin/foo",
        "/var/log/messages",
        "/tmp/x",
        "/dev/null",
    ];
    let expected: Vec<Option<String>> = probes
        .iter()
        .map(|p| label.lookup(p, 0).ok().map(|r| r.raw().to_owned()))
        .collect();

    const THREADS: usize = 8;
    const ROUNDS: usize = 2000;
    let mut handles = Vec::with_capacity(THREADS);
    for tid in 0..THREADS {
        let label = label.clone();
        let expected = expected.clone();
        let probes_owned: Vec<String> = probes.iter().map(|s| s.to_string()).collect();
        handles.push(std::thread::spawn(move || {
            for round in 0..ROUNDS {
                for (i, p) in probes_owned.iter().enumerate() {
                    let got = label.lookup(p, 0).ok().map(|r| r.raw().to_owned());
                    assert_eq!(
                        got, expected[i],
                        "tid={} round={} path={} divergence",
                        tid, round, p
                    );
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }

    drop(label);

    let _ = std::fs::remove_file(&text_path);
    let _ = std::fs::remove_file(&bin_ra_path);
}

#[test]
fn drop_cycle_unmaps_cleanly_after_borrowed_lookups() {
    // Sanity-check the drop-order invariant that protects the
    // laundered `'static` borrows: `LabelFile::root` is declared
    // above `mmap_regions`, so RegexSpecs (which hold borrowed
    // slices into mmap) drop before the Arc<Mmap> they point into.
    //
    // We exercise this by force-grafting the archive 50 times, each
    // time calling lookups that drive the `regex()` lazy init
    // (CompiledDfa::DenseBorrowed materializes a `DFA<&'static [u32]>`
    // over the mmap region). The implicit drop at end-of-scope tears
    // the borrowed-bytes RegexSpec down, then the mmap. If field
    // order were reversed, ASan would flag a use-after-free; here
    // we settle for "no panic across 50 cycles."

    let _ = env_logger::builder()
        .is_test(true)
        .filter_level(log::LevelFilter::Warn)
        .try_init();

    let text_path = write_text_fc();

    let bytes = LabelFile::builder()
        .path(text_path.clone())
        .base_only(true)
        .build()
        .expect("seed load")
        .to_bin_ra(REPRESENTATIVE_FC)
        .expect("serialize");

    let bin_ra_path = {
        let mut s = text_path.as_os_str().to_os_string();
        s.push(".bin.ra");
        PathBuf::from(s)
    };
    std::fs::File::create(&bin_ra_path)
        .expect("create .bin.ra")
        .write_all(&bytes)
        .expect("write .bin.ra");

    for _ in 0..50 {
        let label = LabelFile::builder()
            .path(text_path.clone())
            .base_only(true)
            .build()
            .expect("reload");
        for p in ["/etc/passwd", "/bin/ls", "/var/log/messages"] {
            let _ = label.lookup(p, 0);
        }
    }

    let _ = std::fs::remove_file(&text_path);
    let _ = std::fs::remove_file(&bin_ra_path);
}
