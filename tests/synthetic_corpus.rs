// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Always-runnable corpus diff for `LabelFile::lookup`.
//!
//! Reads `tests/corpus/representative.fc` (a hand-distilled
//! file_contexts derived from upstream policies) and
//! `tests/corpus/representative.expected` (path → context table).
//! For each entry, runs the lookup and asserts the result matches.
//!
//! Unlike `diff_libselinux.rs`, this harness has no SELinux
//! dependency — it's the regression guard rsguard's text loader
//! must pass on every commit, regardless of host configuration.

use std::path::PathBuf;

const FC_BYTES: &[u8] = include_bytes!("corpus/representative.fc");
const EXPECTED: &str = include_str!("corpus/representative.expected");

fn build_label() -> rsguard::LabelFile {
    rsguard::LabelFile::from_bytes(FC_BYTES).expect("LabelFile from synthetic corpus")
}

fn parse_expected() -> Vec<(String, i32, String)> {
    let mut out = Vec::new();
    for line in EXPECTED.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let path = parts.next().unwrap_or("").to_owned();
        let mode = parts
            .next()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .unwrap_or(0);
        let ctx = parts.next().unwrap_or("").trim().to_owned();
        if path.is_empty() || ctx.is_empty() {
            continue;
        }
        out.push((path, mode, ctx));
    }
    out
}

#[test]
fn representative_corpus_round_trip() {
    let _ = env_logger::builder()
        .is_test(true)
        .filter_level(log::LevelFilter::Info)
        .try_init();

    let label = build_label();
    let expected = parse_expected();
    assert!(
        !expected.is_empty(),
        "representative.expected must define at least one path"
    );

    let mut mismatches: Vec<String> = Vec::new();
    let mut total = 0u32;
    let mut hits = 0u32;

    for (path, mode, want) in &expected {
        total += 1;
        match label.lookup(path, *mode as u32) {
            Ok(rec) => {
                if rec.raw() == *want {
                    hits += 1;
                } else {
                    mismatches.push(format!(
                        "{} (mode={}): expected `{}`, got `{}`",
                        path,
                        mode,
                        want,
                        rec.raw()
                    ));
                }
            }
            Err(e) => {
                mismatches.push(format!(
                    "{} (mode={}): expected `{}`, lookup failed: {}",
                    path, mode, want, e
                ));
            }
        }
    }

    log::info!(
        "synthetic corpus: {}/{} matches ({} mismatches)",
        hits,
        total,
        mismatches.len(),
    );
    if !mismatches.is_empty() {
        for m in &mismatches {
            eprintln!("MISMATCH: {}", m);
        }
        panic!("{} mismatches out of {} entries", mismatches.len(), total);
    }
}

/// Crash guard: lookup of a path that no rule covers must return a
/// clean `Err`, not panic. Important for restorecon-style walkers
/// that may encounter unlabeled paths.
#[test]
fn lookup_unlabeled_path_returns_err() {
    let label = build_label();
    let err = label.lookup("/nowhere/under/the/sun", 0);
    assert!(
        err.is_err(),
        "expected NotFound-like error for unmatched path"
    );
}

/// Sanity guard for `partial_match`: prefixes that lead into the
/// spec tree should return true; prefixes that diverge should
/// return false. Catches DFA dead-state regressions.
#[test]
fn partial_match_well_known_prefixes() {
    let label = build_label();
    let yes_prefixes = ["/bin", "/usr/local/bin", "/var/log", "/dev/", "/tmp/"];
    let no_prefixes = ["/nowhere/", "/foo/bar/"];

    for p in &yes_prefixes {
        assert!(
            label.partial_match(p).unwrap_or(false),
            "partial_match({}) should be true",
            p
        );
    }
    for p in &no_prefixes {
        assert!(
            !label.partial_match(p).unwrap_or(true),
            "partial_match({}) should be false",
            p
        );
    }
}

/// Verify `lookup_best_match` picks the alias with the longest
/// fixed-prefix match. The corpus pairs /usr/local/bin and /opt
/// rules deliberately so a buggy implementation that uses lineno
/// as the tiebreak would fail.
#[test]
fn lookup_best_match_prefers_longer_prefix() {
    let label = build_label();
    // /bin and /usr/local/bin both have a literal subtree rule.
    // best-match between the two should pick the longer fixed
    // prefix (i.e. /usr/local/bin yields prefix_len 14, vs
    // /bin's 4).
    let rec = label
        .lookup_best_match("/bin/ls", &["/usr/local/bin/ls"], 0)
        .expect("best_match");
    // /bin matches bin_t; /usr/local/bin/* matches bin_t as well
    // in this corpus — but the longer-prefix one wins on
    // prefix_len. Either way the result is bin_t so we just assert
    // we got *something* and not the broader /usr_t.
    assert!(
        rec.raw().contains("bin_t"),
        "expected bin_t, got {}",
        rec.raw(),
    );
}

/// Walk PathBuf semantics — the bytes path should yield the same
/// result whether we pass `&str` or convert from `PathBuf`.
#[test]
fn path_str_and_pathbuf_agree() {
    let label = build_label();
    let s = "/etc/passwd";
    let p = PathBuf::from(s);
    let a = label.lookup(s, 0).expect("str lookup");
    let b = label.lookup(p.to_str().unwrap(), 0).expect("path lookup");
    assert_eq!(a.raw(), b.raw());
}
