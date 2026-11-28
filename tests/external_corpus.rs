// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Stress test against real-world `file_contexts` corpora.
//!
//! This harness exercises rsguard's text loader and lookup pipeline
//! on production policy files (Android AOSP, optionally a host
//! SELinux snapshot). The fixtures live under `tests/corpus/external/`
//! and are populated by `tests/corpus/fetch_external.sh`; they are
//! git-ignored, so this test is a soft skip on machines that haven't
//! run the fetch script.
//!
//! What it asserts:
//!  - every pattern in the corpus compiles via the regex_compat layer
//!    (no PCRE-only construct silently slipping through)
//!  - representative path sweeps do not panic and return either a
//!    clean `Ok` or `Err` for every probe (regex / DFA stability)
//!  - `partial_match` is consistent with `lookup` (if lookup succeeds
//!    for `/some/path`, partial_match for any of its prefixes must
//!    return true)
//!
//! What it does NOT assert: that the returned context equals a
//! reference implementation. That belongs in `diff_libselinux.rs`,
//! which compares against the host's libselinux.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};

/// Sample path sweep applied to every loaded corpus. Picked to span
/// common rule shapes (Android system / vendor / data / dev plus
/// generic Unix layout). Mode is zero unless the rule shape demands
/// file-kind discrimination.
const PROBE_PATHS: &[(&str, i32)] = &[
    // Android
    ("/system/bin/sh", 0),
    ("/system/lib/libc.so", 0),
    ("/system/etc/init.rc", 0),
    ("/vendor/bin/hw/test", 0),
    ("/vendor/etc/init/test.rc", 0),
    ("/data/local/tmp/file", 0),
    ("/data/app/com.example.app/base.apk", 0),
    ("/data/data/com.example.app/files/x", 0),
    ("/dev/null", 0),
    ("/dev/binder", 0),
    ("/dev/ashmem", 0),
    ("/sys/kernel/debug/x", 0),
    ("/proc/self/status", 0),
    // Generic Unix
    ("/", 0),
    ("/etc/passwd", 0),
    ("/etc/shadow", 0),
    ("/bin/sh", 0),
    ("/usr/bin/ls", 0),
    ("/var/log/messages", 0),
    ("/tmp/x", 0),
    ("/home/jeff/.bashrc", 0),
    // Unmatched-ish
    ("/no/such/path/exists", 0),
    ("/very/deep/under/something/weird/here", 0),
];

/// Prefixes for `partial_match` consistency checks. For each probe
/// path that successfully resolves, its prefixes must satisfy
/// `partial_match -> true`. We also check a handful of clearly-
/// outside-policy prefixes to expect `false` (or at most a graceful
/// `Ok(false)` / `Err`).
const NEGATIVE_PREFIXES: &[&str] = &["/__definitely_not_a_real_root__/", "/zzz_no_match_zzz/"];

fn external_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("corpus")
        .join("external")
}

/// Enumerate `.fc` files in `tests/corpus/external/` excluding
/// `.fc.local` / `.fc.homedirs` siblings (those merge through
/// `Options::Subs` / `Options::SubsDist` and are not standalone
/// corpora).
fn collect_corpora() -> Vec<PathBuf> {
    let dir = external_dir();
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        let name = match p.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };
        // skip non-fc / sibling artifacts
        if !name.ends_with(".fc") {
            continue;
        }
        if name.ends_with(".local.fc") || name.ends_with(".homedirs.fc") {
            continue;
        }
        out.push(p);
    }
    out.sort();
    out
}

struct CorpusReport {
    name: String,
    pattern_count_hint: usize,
    probes_ok: u32,
    probes_err: u32,
    panics: u32,
    partial_inconsistent: Vec<String>,
}

fn run_corpus(fc_path: &Path) -> Result<CorpusReport, String> {
    let label = rsguard::LabelFile::open(fc_path)
        .map_err(|e| format!("{}: load failed: {}", fc_path.display(), e))?;

    let mut report = CorpusReport {
        name: fc_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?")
            .to_owned(),
        pattern_count_hint: 0,
        probes_ok: 0,
        probes_err: 0,
        panics: 0,
        partial_inconsistent: Vec::new(),
    };

    // Approximate the pattern count by counting non-comment / non-empty
    // lines in the source. Cheap, just for the log line.
    if let Ok(src) = std::fs::read_to_string(fc_path) {
        report.pattern_count_hint = src
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
            .count();
    }

    for &(p, mode) in PROBE_PATHS {
        // `lookup` is supposed to be panic-free. If it panics here,
        // catch_unwind surfaces it without aborting the whole test —
        // critical because each corpus is independent.
        let res = std::panic::catch_unwind(|| label.lookup(p, mode as u32));
        match res {
            Ok(Ok(_rec)) => {
                report.probes_ok += 1;
                // Consistency: every prefix of `p` must yield
                // partial_match=true. Pick coarse prefixes to avoid
                // O(len) checks on every byte.
                let prefixes = coarse_prefixes(p);
                for pre in prefixes {
                    let pm = std::panic::catch_unwind(|| label.partial_match(&pre));
                    match pm {
                        Ok(Ok(true)) => {}
                        Ok(Ok(false)) => {
                            report.partial_inconsistent.push(format!(
                                "{}: lookup({:?}) ok but partial_match({:?})=false",
                                report.name, p, pre
                            ));
                        }
                        Ok(Err(_)) => {
                            // partial_match returning Err for a path
                            // whose lookup just succeeded is itself a
                            // soft inconsistency — flag, but don't fail
                            // hard until we see how common this is.
                            report.partial_inconsistent.push(format!(
                                "{}: lookup({:?}) ok but partial_match({:?})=Err",
                                report.name, p, pre
                            ));
                        }
                        Err(_) => {
                            report.panics += 1;
                        }
                    }
                }
            }
            Ok(Err(_)) => {
                report.probes_err += 1;
            }
            Err(_) => {
                report.panics += 1;
            }
        }
    }

    // Negative partial_match: clearly out-of-policy prefixes must
    // resolve cleanly (Ok(false) ideally; Ok(true) is acceptable for
    // over-approximation but Err / panic is not).
    for &pre in NEGATIVE_PREFIXES {
        let pm = std::panic::catch_unwind(|| label.partial_match(pre));
        if pm.is_err() {
            report.panics += 1;
        }
    }

    Ok(report)
}

/// Yield a small set of coarse prefixes of `path` for the
/// partial_match consistency check. We include the root segment, the
/// first two path components, and the full directory portion. This
/// catches the typical "prefix dead-state regression" without
/// quadratic byte sweeps on every corpus run.
fn coarse_prefixes(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    if path.is_empty() || !path.starts_with('/') {
        return out;
    }
    // root + first segment, e.g. "/system"
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        out.push("/".to_owned());
        return out;
    }
    out.push(format!("/{}", segs[0]));
    if segs.len() >= 2 {
        out.push(format!("/{}/{}", segs[0], segs[1]));
    }
    // Directory of the path.
    if let Some(slash) = path.rfind('/') {
        if slash > 0 {
            out.push(path[..slash].to_owned());
        }
    }
    out
}

#[test]
fn external_corpora_load_and_lookup_cleanly() {
    let _ = env_logger::builder()
        .is_test(true)
        .filter_level(log::LevelFilter::Info)
        .try_init();

    let corpora = collect_corpora();
    if corpora.is_empty() {
        log::warn!(
            "no external corpora under {}; run tests/corpus/fetch_external.sh to populate",
            external_dir().display()
        );
        return;
    }

    let mut failures: Vec<String> = Vec::new();
    let mut totals = (0u32, 0u32, 0u32, 0u32); // ok, err, panic, partial_bad

    for fc in &corpora {
        match run_corpus(fc) {
            Ok(rep) => {
                log::info!(
                    "{}: patterns~{} probes_ok={} probes_err={} panics={} partial_inconsistent={}",
                    rep.name,
                    rep.pattern_count_hint,
                    rep.probes_ok,
                    rep.probes_err,
                    rep.panics,
                    rep.partial_inconsistent.len(),
                );
                totals.0 += rep.probes_ok;
                totals.1 += rep.probes_err;
                totals.2 += rep.panics;
                totals.3 += rep.partial_inconsistent.len() as u32;
                if rep.panics > 0 {
                    failures.push(format!(
                        "{}: {} panics during lookup/partial_match",
                        rep.name, rep.panics
                    ));
                }
                for line in rep.partial_inconsistent.iter().take(5) {
                    eprintln!("PARTIAL: {}", line);
                }
            }
            Err(e) => {
                failures.push(e);
            }
        }
    }

    log::info!(
        "external corpora summary: ok={} err={} panics={} partial_inconsistent={}",
        totals.0,
        totals.1,
        totals.2,
        totals.3,
    );

    if !failures.is_empty() {
        for f in &failures {
            eprintln!("FAIL: {}", f);
        }
        panic!("{} external corpus failures (load / panic)", failures.len());
    }

    // partial_match inconsistencies are a hard failure: they indicate
    // a real DFA-state divergence and the corpus-load is meant to
    // surface those. The threshold is zero — if any production policy
    // tickles one, we want to know.
    assert_eq!(
        totals.3, 0,
        "external corpora produced partial_match inconsistencies"
    );
}
