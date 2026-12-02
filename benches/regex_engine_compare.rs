// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Head-to-head: **PCRE2 (libselinux's incumbent engine) vs.
//! regex-automata (rsguard's pure-Rust DFA)** on the same patterns
//! and against the same paths an Android device actually relabels.
//!
//! This is the runtime-cost question that matters: regex compile is
//! a build-time step (`sefcontext_compile` for PCRE2,
//! `rsfcontext_compile` for `.bin.ra`), so the cost users actually
//! pay is "load the precompiled form + match a stream of paths."
//! Pattern compile happens once during `setup` here and is never
//! measured.
//!
//! ## Pattern corpus
//!
//! Every pattern from `tests/corpus/external/aosp_private.fc` (731
//! specs after AOSP's private file_contexts is parsed). Patterns
//! are anchored `^...$` for both engines so a "match" means the
//! full path matches a single rule — same semantics libselinux
//! enforces.
//!
//! ## Path corpus
//!
//! `PROBE_PATHS` is a hand-picked sample of paths an actual
//! restorecon walker sees on a typical Android device: system
//! binaries, HALs from `/vendor/bin/hw/...`, app data under
//! `/data/data/com.example.*`, device nodes, sysfs, procfs. Roughly
//! 50 paths spanning the rule shapes rsguard cares about (literal
//! exact match, longest-prefix wildcard, alternation, character
//! classes).

use std::path::PathBuf;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};

/// Paths an Android device's relabel walk actually hits. Picked to
/// exercise the rule shapes most policies share — literal matches,
/// regex matches with `(/.*)?` tails, alternation, character
/// classes, and `<<none>>`-style negative matches.
const PROBE_PATHS: &[&str] = &[
    // /system tree
    "/system/bin/sh",
    "/system/bin/cmd",
    "/system/bin/app_process32",
    "/system/bin/app_process64",
    "/system/bin/linker",
    "/system/bin/linker64",
    "/system/bin/logcat",
    "/system/bin/dumpsys",
    "/system/bin/zygote",
    "/system/bin/zygote64",
    "/system/lib/libc.so",
    "/system/lib/libutils.so",
    "/system/lib/libstdc++.so",
    "/system/lib64/libc.so",
    "/system/lib64/libutils.so",
    "/system/etc/init/atrace.rc",
    "/system/etc/init/bootstat.rc",
    "/system/etc/init/init.rc",
    "/system/etc/init/zygote.rc",
    // /vendor + /system/vendor HALs (both prefixes appear in patterns)
    "/vendor/bin/hw/android.hardware.atrace@1.0-service",
    "/vendor/bin/hw/android.hardware.audio@7.0-service.example",
    "/vendor/bin/hw/android.hardware.bluetooth@1.0-service",
    "/vendor/bin/hw/android.hardware.camera.provider@2.4-service",
    "/vendor/bin/hw/android.hardware.contexthub@1.0-service",
    "/vendor/bin/hw/android.hardware.drm@1.0-service",
    "/system/vendor/bin/hw/android.hardware.gnss@2.0-service",
    "/system/vendor/bin/hw/android.hardware.health@2.0-service",
    "/system/vendor/bin/hw/android.hardware.power@1.0-service",
    // /data — app installs and runtime data
    "/data/app/com.example.myapp/base.apk",
    "/data/app/com.example.gallery/oat/x86_64/base.apk",
    "/data/data/com.android.systemui/cache",
    "/data/data/com.android.settings/databases",
    "/data/local/tmp/build.txt",
    "/data/media/0/DCIM/Camera/IMG_00001.jpg",
    "/data/misc_ce/0/keystore",
    "/data/system_de/0/users.xml",
    "/data/rollback/42/x/foo.apk",
    "/data/rollback/100/y/foo.apex",
    // /dev — many literal rules
    "/dev/null",
    "/dev/binder",
    "/dev/ashmem",
    "/dev/random",
    "/dev/urandom",
    "/dev/socket/zygote",
    "/dev/block/mmcblk0p1",
    // /sys + /proc — usually `<<none>>` or catch-all
    "/sys/kernel/debug/wakeup_sources",
    "/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq",
    "/proc/self/status",
    "/proc/1/cmdline",
    // /
    "/",
    "/init",
    "/build.prop",
    "/default.prop",
    "/fstab.foo",
];

fn corpus_path() -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/external/aosp_private.fc");
    if p.exists() {
        Some(p)
    } else {
        eprintln!("regex_engine_compare: missing corpus — run tests/corpus/fetch_external.sh");
        None
    }
}

/// Extract every (regex_str, _) pair from a file_contexts text. Skips
/// comments and blank lines but otherwise keeps the raw PCRE2 syntax
/// verbatim — that's what libselinux's `sefcontext_compile` feeds
/// PCRE2.
fn parse_patterns(fc: &str) -> Vec<String> {
    fc.lines()
        .filter_map(|line| {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                return None;
            }
            // first whitespace-separated field is the regex
            let mut it = t.split_whitespace();
            it.next().map(str::to_owned)
        })
        .collect()
}

/// Anchor a file_contexts regex the same way libselinux does — the
/// implicit `^...$`. PCRE2 doesn't anchor automatically.
fn anchor(pattern: &str) -> String {
    let mut s = String::with_capacity(pattern.len() + 2);
    if !pattern.starts_with('^') {
        s.push('^');
    }
    s.push_str(pattern);
    if !pattern.ends_with('$') {
        s.push('$');
    }
    s
}

// ===========================================================================
// PCRE2 engine — what libselinux uses today

#[cfg(target_os = "linux")]
fn compile_pcre2(patterns: &[String]) -> Vec<pcre2::bytes::Regex> {
    let mut out = Vec::with_capacity(patterns.len());
    let mut bad = 0usize;
    for p in patterns {
        let anchored = anchor(p);
        // DOTALL, as libselinux compiles every spec.
        match pcre2::bytes::RegexBuilder::new()
            .dotall(true)
            .build(&anchored)
        {
            Ok(re) => out.push(re),
            Err(e) => {
                bad += 1;
                if bad <= 3 {
                    eprintln!("pcre2 reject {:?}: {}", p, e);
                }
            }
        }
    }
    if bad > 0 {
        eprintln!("pcre2: {} patterns rejected (of {})", bad, patterns.len());
    }
    out
}

// ===========================================================================
// regex-automata DFA engine — rsguard's pipeline

/// Translation shared by both dense and sparse DFA pipelines. The
/// `(?s-u)` prefix is what `regex_compat::compat_translate` adds in
/// production (byte mode, `.` matches `\n` as under libselinux's
/// `PCRE2_DOTALL`). Anchoring differs: production wraps the parsed
/// pattern in start/end assertions, while this pastes `^...$` around
/// the text, so a pattern with a top-level `|` (`/a|/b`) reads here as
/// `^/a|/b$`.
#[cfg(target_os = "linux")]
fn translate_pattern(pat: &str) -> String {
    format!("(?s-u){}", anchor(pat))
}

/// Build sparse DFAs from the same patterns dense uses. Sparse DFAs
/// store transitions in a packed run-length form — smaller on disk,
/// smaller in memory, but each byte of input pays a linear-in-arity
/// search through the active transition list instead of a single
/// table indexing.
#[cfg(target_os = "linux")]
fn compile_sparse_dfa(
    dense_dfas: &[regex_automata::dfa::dense::DFA<Vec<u32>>],
) -> Vec<regex_automata::dfa::sparse::DFA<Vec<u8>>> {
    let mut out = Vec::with_capacity(dense_dfas.len());
    let mut bad = 0usize;
    for d in dense_dfas {
        match d.to_sparse() {
            Ok(s) => out.push(s),
            Err(_) => bad += 1,
        }
    }
    if bad > 0 {
        eprintln!("sparse: {} dense → sparse conversions failed", bad);
    }
    out
}

#[cfg(target_os = "linux")]
fn compile_dfa(patterns: &[String]) -> Vec<regex_automata::dfa::dense::DFA<Vec<u32>>> {
    use regex_automata::dfa::dense::Builder;
    use regex_automata::nfa::thompson;
    use regex_automata::util::syntax;

    let mut out = Vec::with_capacity(patterns.len());
    let mut bad = 0usize;
    for p in patterns {
        let translated = translate_pattern(p);
        match Builder::new()
            .syntax(syntax::Config::new().utf8(false))
            .thompson(thompson::Config::new().utf8(false))
            .build(&translated)
        {
            Ok(dfa) => out.push(dfa),
            Err(_) => {
                bad += 1;
            }
        }
    }
    if bad > 0 {
        eprintln!(
            "regex-automata: {} patterns rejected (of {})",
            bad,
            patterns.len()
        );
    }
    out
}

// ===========================================================================
// Benches

#[cfg(target_os = "linux")]
fn bench_first_match_brute_force(c: &mut Criterion) {
    use regex_automata::dfa::Automaton;
    use regex_automata::{Anchored, Input};

    let fc = match corpus_path() {
        Some(p) => p,
        None => return,
    };
    let text = std::fs::read_to_string(&fc).expect("read fc");
    let patterns = parse_patterns(&text);
    eprintln!("regex_engine_compare: {} patterns", patterns.len());

    let pcre = compile_pcre2(&patterns);
    let dfas = compile_dfa(&patterns);
    let sparse = compile_sparse_dfa(&dfas);
    eprintln!(
        "regex_engine_compare: compiled {} pcre2 / {} dense / {} sparse",
        pcre.len(),
        dfas.len(),
        sparse.len()
    );

    let mut group = c.benchmark_group("brute_force_first_match");
    group.throughput(Throughput::Elements(PROBE_PATHS.len() as u64));

    // PCRE2: for each probe path, scan patterns in order, stop on
    // first hit. This is the worst case (no stem-tree prune) and
    // measures pure engine throughput.
    group.bench_function("pcre2", |b| {
        b.iter(|| {
            for &path in PROBE_PATHS {
                let bytes = path.as_bytes();
                for re in &pcre {
                    if re.is_match(bytes).unwrap_or(false) {
                        break;
                    }
                }
            }
        });
    });

    // regex-automata dense DFA, anchored. Same loop shape as PCRE2.
    group.bench_function("regex_automata_dense", |b| {
        b.iter(|| {
            for &path in PROBE_PATHS {
                let bytes = path.as_bytes();
                for dfa in &dfas {
                    let input = Input::new(bytes).anchored(Anchored::Yes);
                    if dfa.try_search_fwd(&input).ok().flatten().is_some() {
                        break;
                    }
                }
            }
        });
    });

    // regex-automata sparse DFA — same algorithm, packed transitions.
    group.bench_function("regex_automata_sparse", |b| {
        b.iter(|| {
            for &path in PROBE_PATHS {
                let bytes = path.as_bytes();
                for dfa in &sparse {
                    let input = Input::new(bytes).anchored(Anchored::Yes);
                    if dfa.try_search_fwd(&input).ok().flatten().is_some() {
                        break;
                    }
                }
            }
        });
    });

    group.finish();
}

/// All-patterns sweep (no early break) — measures the cost of running
/// the *entire* policy against every path, which is essentially what
/// happens when nothing matches and the engine must say "fall through
/// to default." For nothing-matches paths this is the true worst case.
#[cfg(target_os = "linux")]
fn bench_full_sweep(c: &mut Criterion) {
    use regex_automata::dfa::Automaton;
    use regex_automata::{Anchored, Input};

    let fc = match corpus_path() {
        Some(p) => p,
        None => return,
    };
    let text = std::fs::read_to_string(&fc).expect("read fc");
    let patterns = parse_patterns(&text);

    let pcre = compile_pcre2(&patterns);
    let dfas = compile_dfa(&patterns);
    let sparse = compile_sparse_dfa(&dfas);

    // Pick paths that won't short-circuit too early in pattern order.
    // The "/" root + /proc/* are unlikely to match early AOSP rules.
    const SWEEP_PATHS: &[&str] = &[
        "/proc/self/status",
        "/sys/kernel/debug/x",
        "/data/foo/bar/baz",
        "/never/matches/anything",
    ];

    let mut group = c.benchmark_group("full_sweep_no_break");
    group.throughput(Throughput::Elements(SWEEP_PATHS.len() as u64));

    group.bench_function("pcre2", |b| {
        b.iter(|| {
            let mut hits = 0u32;
            for &path in SWEEP_PATHS {
                let bytes = path.as_bytes();
                for re in &pcre {
                    if re.is_match(bytes).unwrap_or(false) {
                        hits += 1;
                    }
                }
            }
            std::hint::black_box(hits);
        });
    });

    group.bench_function("regex_automata_dense", |b| {
        b.iter(|| {
            let mut hits = 0u32;
            for &path in SWEEP_PATHS {
                let bytes = path.as_bytes();
                for dfa in &dfas {
                    let input = Input::new(bytes).anchored(Anchored::Yes);
                    if dfa.try_search_fwd(&input).ok().flatten().is_some() {
                        hits += 1;
                    }
                }
            }
            std::hint::black_box(hits);
        });
    });

    group.bench_function("regex_automata_sparse", |b| {
        b.iter(|| {
            let mut hits = 0u32;
            for &path in SWEEP_PATHS {
                let bytes = path.as_bytes();
                for dfa in &sparse {
                    let input = Input::new(bytes).anchored(Anchored::Yes);
                    if dfa.try_search_fwd(&input).ok().flatten().is_some() {
                        hits += 1;
                    }
                }
            }
            std::hint::black_box(hits);
        });
    });

    group.finish();
}

/// End-to-end: load the precompiled archive from disk + match every
/// probe path. This is the realistic "boot path" — process A loads
/// the labeler, asks for a context, then exits. Includes file IO,
/// deserialize cost, and match cost.
///
/// The PCRE2 arm compiles in setup and times matching only; it has no
/// `selabel_open` load cost.
#[cfg(target_os = "linux")]
fn bench_load_plus_match(c: &mut Criterion) {
    let fc = match corpus_path() {
        Some(p) => p,
        None => return,
    };
    let bin_ra = {
        let mut s = fc.as_os_str().to_os_string();
        s.push(".bin.ra");
        PathBuf::from(s)
    };
    if !bin_ra.exists() {
        eprintln!(
            "load_plus_match: skip — run `cargo run --release --bin rsfcontext_compile -- {}`",
            fc.display()
        );
        return;
    }

    // rsguard side: read .bin.ra → graft → run probe sweep.
    let text = std::fs::read_to_string(&fc).expect("read fc");
    // A stale or old-format archive makes `LabelFile::open` parse the
    // text instead, and the archive arm would time that.
    let want_sha = rsguard::__bench::sha256_of(text.as_bytes());
    let raw = std::fs::read(&bin_ra).expect("read .bin.ra");
    if let Err(e) = rsguard::__bench::read_archive(&raw, Some(&want_sha)) {
        eprintln!(
            "load_plus_match: skip — {} unusable ({e}); rerun rsfcontext_compile",
            bin_ra.display()
        );
        return;
    }
    let patterns = parse_patterns(&text);

    // For PCRE2 we still need to compile the patterns once (the
    // libselinux equivalent of reading the .bin would also restore
    // them); we hide that one-time compile in setup so the bench
    // measures the steady-state "warm" match cost a typical process
    // pays after `selabel_open` returns.
    let pcre_set = compile_pcre2(&patterns);

    let mut group = c.benchmark_group("end_to_end");
    group.sample_size(30);

    use rsguard::label_file::LabelFile;

    group.bench_function("rsguard_archive_load_then_lookup", |b| {
        b.iter(|| {
            let label = LabelFile::open(fc.clone()).expect("load");
            for &path in PROBE_PATHS {
                let _ = label.lookup(path, 0);
            }
        });
    });

    // The PCRE2 baseline is *match-only after compile* — we can't
    // emulate `selabel_open` without re-implementing the tree, so
    // this is an upper bound on libselinux's runtime cost (PCRE2
    // brute-force, no stem prune).
    group.bench_function("pcre2_match_only_brute_force", |b| {
        b.iter(|| {
            for &path in PROBE_PATHS {
                let bytes = path.as_bytes();
                for re in &pcre_set {
                    if re.is_match(bytes).unwrap_or(false) {
                        break;
                    }
                }
            }
        });
    });

    group.finish();
}

// ===========================================================================
// Deserialize cost: PCRE2 `pcre2_serialize_decode_8` vs `.bin.ra`
// `DFA::from_bytes`. This is the "load precompiled cache
// off disk and restore in-memory state" hot path. PCRE2's serialized
// form is what libselinux's `file_contexts.bin` v6 embeds; the
// rsguard side uses dense DFA bytes from `.bin.ra`.

#[cfg(target_os = "linux")]
fn build_pcre2_serialized(patterns: &[String]) -> Vec<u8> {
    use pcre2_sys::*;
    use std::ptr;

    // Compile each pattern with raw pcre2_compile_8.
    let mut codes: Vec<*mut pcre2_code_8> = Vec::with_capacity(patterns.len());
    for p in patterns {
        let anchored = anchor(p);
        let mut errcode: i32 = 0;
        let mut erroffset: usize = 0;
        // PCRE2_DOTALL is the option libselinux's `regex_prepare_data`
        // (src/regex.c) compiles every spec with.
        const PCRE2_DOTALL: u32 = 0x0000_0020;
        // SAFETY: `anchored` lives across the call and ptr/len describe
        // its bytes (explicit length, so no NUL is needed); errcode and
        // erroffset are valid out-params; a null compile context selects
        // the defaults.
        let code = unsafe {
            pcre2_compile_8(
                anchored.as_ptr(),
                anchored.len(),
                PCRE2_DOTALL,
                &mut errcode,
                &mut erroffset,
                ptr::null_mut(),
            )
        };
        if code.is_null() {
            // Pattern rejected — skip (matches pcre2 crate's behavior).
            continue;
        }
        codes.push(code);
    }
    eprintln!("pcre2 raw: serialized {} compiled patterns", codes.len());

    // serialize_encode all at once.
    let mut blob: *mut u8 = ptr::null_mut();
    let mut blob_len: usize = 0;
    let codes_const: Vec<*const pcre2_code_8> = codes.iter().map(|&c| c as *const _).collect();
    // SAFETY: `codes_const` holds `codes.len()` non-null codes from
    // pcre2_compile_8, none freed yet; PCRE2 only reads the array (the C
    // parameter is `const pcre2_code **`; the `*mut` cast is the
    // binding's signature). blob and blob_len are valid out-params; a
    // null general context selects malloc/free.
    let rc = unsafe {
        pcre2_serialize_encode_8(
            codes_const.as_ptr() as *mut *const pcre2_code_8,
            codes.len() as i32,
            &mut blob,
            &mut blob_len,
            ptr::null_mut(),
        )
    };
    assert!(rc > 0, "pcre2_serialize_encode_8 returned {}", rc);

    // Copy the blob out so we own it after `pcre2_serialize_free_8`.
    // SAFETY: rc > 0 (asserted above), so encode set `blob` to a
    // non-null allocation of `blob_len` initialized bytes, which stays
    // valid until pcre2_serialize_free_8 below; the slice is copied
    // before that.
    let owned = unsafe { std::slice::from_raw_parts(blob, blob_len).to_vec() };

    // Free the C-allocated blob and the compiled patterns.
    // SAFETY: `blob` came from pcre2_serialize_encode_8 and each code
    // from pcre2_compile_8; `codes` is consumed, so each is freed once.
    // The blob holds copies of the codes, so `owned` does not depend on
    // them.
    unsafe {
        pcre2_serialize_free_8(blob);
        for code in codes {
            pcre2_code_free_8(code);
        }
    }
    owned
}

#[cfg(target_os = "linux")]
fn bench_deserialize_only(c: &mut Criterion) {
    use pcre2_sys::*;
    use std::ptr;

    let fc = match corpus_path() {
        Some(p) => p,
        None => return,
    };
    let bin_ra = {
        let mut s = fc.as_os_str().to_os_string();
        s.push(".bin.ra");
        PathBuf::from(s)
    };
    if !bin_ra.exists() {
        eprintln!(
            "deserialize bench: missing .bin.ra ({}); skip",
            bin_ra.display()
        );
        return;
    }

    let text = std::fs::read_to_string(&fc).expect("read fc");
    let patterns = parse_patterns(&text);

    // Precompute serialized forms once outside the bench.
    let pcre_blob = build_pcre2_serialized(&patterns);
    let bin_ra_raw = std::fs::read(&bin_ra).expect("read .bin.ra");

    // Extract dense dfa_bytes list out of the .bin.ra (pure deserialize).
    let archive = rsguard::__bench::read_archive(&bin_ra_raw, None).expect("parse archive");
    let dense_blobs: Vec<Vec<u8>> = archive.regex_blobs().map(<[u8]>::to_vec).collect();
    // An archive written with `rsfcontext_compile --sparse` holds sparse
    // DFAs, which the dense arm below cannot read.
    if let Some(Err(e)) = dense_blobs
        .first()
        .map(|b| regex_automata::dfa::dense::DFA::from_bytes(b))
    {
        eprintln!(
            "deserialize bench: {} holds no dense DFA ({e}); skip",
            bin_ra.display()
        );
        return;
    }

    // Build sparse DFA blobs from the same patterns. This is the
    // "what if .bin.ra used sparse instead of dense" measurement —
    // sparse trades a smaller on-disk footprint for slower matching.
    let dense_dfas = compile_dfa(&patterns);
    let sparse_dfas = compile_sparse_dfa(&dense_dfas);
    // sparse `to_bytes_little_endian` returns Vec<u8> directly,
    // unlike dense's `(Vec<u8>, usize)` tuple.
    let sparse_blobs: Vec<Vec<u8>> = sparse_dfas
        .iter()
        .map(|s| s.to_bytes_little_endian())
        .collect();

    let dense_total: usize = dense_blobs.iter().map(|b| b.len()).sum();
    let sparse_total: usize = sparse_blobs.iter().map(|b| b.len()).sum();
    eprintln!(
        "deserialize bench sizes:\n\
         \tpcre2 single blob = {} bytes ({} patterns)\n\
         \tdense  dfa blobs   = {} bytes across {} dfas\n\
         \tsparse dfa blobs   = {} bytes across {} dfas ({:.0}% of dense)",
        pcre_blob.len(),
        patterns.len(),
        dense_total,
        dense_blobs.len(),
        sparse_total,
        sparse_blobs.len(),
        (sparse_total as f64 / dense_total as f64) * 100.0,
    );

    let mut group = c.benchmark_group("deserialize");
    group.sample_size(50);

    let pcre_n = patterns.len() as i32;
    group.bench_function("pcre2_serialize_decode_all", |b| {
        b.iter(|| {
            // Null-initialized: the free loop below relies on it.
            let mut codes: Vec<*mut pcre2_code_8> = vec![ptr::null_mut(); pcre_n as usize];
            // SAFETY: `codes` has `pcre_n` writable slots. The blob may
            // hold fewer codes (rejected patterns are skipped); decode
            // clamps the count to the blob's own (pcre2_serialize.c,
            // `number_of_codes > data->number_of_codes`) and leaves the
            // rest null. `pcre_blob` came from pcre2_serialize_encode_8
            // in this process with the same library, so its magic,
            // version and config match; its `Vec<u8>` buffer comes from
            // malloc, aligned for the header struct decode reads. A
            // null general context selects malloc/free.
            let rc = unsafe {
                pcre2_serialize_decode_8(
                    codes.as_mut_ptr(),
                    pcre_n,
                    pcre_blob.as_ptr(),
                    ptr::null_mut(),
                )
            };
            assert!(rc > 0, "decode returned {}", rc);
            // Free each restored pattern so we don't leak across iters.
            // SAFETY: each non-null slot is a code decode allocated in
            // this iteration; `codes` is consumed, so each is freed once,
            // and null slots are skipped.
            unsafe {
                for code in codes {
                    if !code.is_null() {
                        pcre2_code_free_8(code);
                    }
                }
            }
        });
    });

    group.bench_function("regex_automata_dense_from_bytes_all", |b| {
        use regex_automata::dfa::dense::DFA;
        b.iter(|| {
            for blob in &dense_blobs {
                // A borrowed view, as rsguard's lookup path builds
                // (`DenseBorrowed`); no copy into a `Vec<u32>`.
                let (dfa, _) = DFA::from_bytes(blob).expect("from_bytes");
                std::hint::black_box(dfa);
            }
        });
    });

    group.bench_function("regex_automata_sparse_from_bytes_all", |b| {
        use regex_automata::dfa::sparse::DFA;
        b.iter(|| {
            for blob in &sparse_blobs {
                // Checked, as the dense arm and rsguard's own sparse
                // load (`SparseDFA::from_bytes`) are.
                let (dfa, _) = DFA::from_bytes(blob).expect("from_bytes");
                std::hint::black_box(dfa);
            }
        });
    });

    group.finish();
}

#[cfg(target_os = "linux")]
criterion_group!(
    benches,
    bench_first_match_brute_force,
    bench_full_sweep,
    bench_load_plus_match,
    bench_deserialize_only,
);

#[cfg(not(target_os = "linux"))]
fn noop(_: &mut Criterion) {}
#[cfg(not(target_os = "linux"))]
criterion_group!(benches, noop);

criterion_main!(benches);
