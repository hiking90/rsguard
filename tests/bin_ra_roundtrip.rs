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

use rsguard::__bench::grafted_archives;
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
    // A rejected archive falls back to the text, and the comparisons
    // below would then compare the text with itself.
    assert_eq!(grafted_archives(&label_archive), 1, "archive not grafted");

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
        grafted_archives(&label_archive),
        1,
        "sparse archive not grafted"
    );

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
        f.write_all(b"\n/tmp/extra_added_after_compile  system_u:object_r:extra_t:s0\n")
            .expect("append");
    }

    // Reload: archive's stamp no longer matches the text — the loader
    // must log a fallback and parse the text instead. We verify by
    // looking up the newly-added entry: no corpus rule yields
    // `extra_t`, so a grafted stale archive answers `tmp_t` from
    // `/tmp(/.*)?`.
    let label2 = LabelFile::builder()
        .path(text_path.clone())
        .base_only(true)
        .build()
        .expect("reload");
    assert_eq!(grafted_archives(&label2), 0, "stale archive was grafted");
    let rec = label2
        .lookup("/tmp/extra_added_after_compile", 0)
        .expect("freshly added rule must be picked up after fallback");
    assert_eq!(
        rec.raw(),
        "system_u:object_r:extra_t:s0",
        "stale archive was grafted"
    );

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
    assert_eq!(grafted_archives(&label), 1, "archive not grafted");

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
        assert_eq!(grafted_archives(&label), 1, "archive not grafted");
        for p in ["/etc/passwd", "/bin/ls", "/var/log/messages"] {
            let _ = label.lookup(p, 0);
        }
    }

    let _ = std::fs::remove_file(&text_path);
    let _ = std::fs::remove_file(&bin_ra_path);
}

/// `rsfcontext_compile` replaces its output by rename, with the input's
/// mode. A `LabelFile` that has the old archive mapped keeps reading the
/// old inode, so recompiling to different bytes (sparse over dense)
/// leaves its answers unchanged. Linux only: `CARGO_BIN_EXE_*` is a host
/// path the Android runner does not push.
#[cfg(target_os = "linux")]
#[test]
fn compile_replaces_the_archive_by_rename() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = tmp_path("compile");
    std::fs::create_dir(&dir).expect("create dir");
    let fc = dir.join("file_contexts");
    std::fs::write(&fc, REPRESENTATIVE_FC).expect("write fc");
    // An execute bit: `fs::write` (0o666 & !umask) cannot produce this
    // mode under any umask, so only a copied mode passes.
    std::fs::set_permissions(&fc, std::fs::Permissions::from_mode(0o750)).expect("chmod fc");
    let archive = dir.join("file_contexts.bin.ra");
    let compile = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_rsfcontext_compile"))
            .args(args)
            .arg(&fc)
            .output()
            .expect("run rsfcontext_compile");
        assert!(out.status.success(), "{out:?}");
        let meta = std::fs::metadata(&archive).expect("archive written");
        assert_eq!(
            meta.mode() & 0o7777,
            0o750,
            "archive takes the input's mode"
        );
        meta.ino()
    };

    let first = compile(&[]);
    // Load with the text moved away, so the archive is the only source
    // and the label is known to read its DFAs from the mapping.
    let away = dir.join("away");
    std::fs::rename(&fc, &away).expect("move fc away");
    let label = LabelFile::builder()
        .path(fc.clone())
        .base_only(true)
        .build()
        .expect("archive-only load");
    std::fs::rename(&away, &fc).expect("move fc back");
    let probes = [
        "/etc/passwd",
        "/bin/ls",
        "/usr/local/bin/foo",
        "/var/log/messages",
    ];
    let answers = |label: &LabelFile| -> Vec<Option<String>> {
        probes
            .iter()
            .map(|p| label.lookup(p, 0).ok().map(|r| r.raw().to_owned()))
            .collect()
    };
    let before = answers(&label);

    let second = compile(&["--sparse"]);
    assert_ne!(first, second, "the archive is a new inode");
    assert_eq!(answers(&label), before, "the mapped archive did not change");

    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .expect("read dir")
        .map(|e| e.expect("dir entry").file_name())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["file_contexts", "file_contexts.bin.ra"],
        "no temporary file left"
    );

    drop(label);
    std::fs::remove_dir_all(&dir).expect("clean up");
}

/// `rsfcontext_compile` compiles the text input, not the `.bin.ra` it
/// wrote earlier: a sparse archive's specs cannot be re-serialized, so
/// recompiling after `--sparse` fails if the tool loads the archive.
/// Linux only, as above.
#[cfg(target_os = "linux")]
#[test]
fn compile_reads_the_text_over_an_existing_sparse_archive() {
    let dir = tmp_path("recompile");
    std::fs::create_dir(&dir).expect("create dir");
    let fc = dir.join("file_contexts");
    std::fs::write(&fc, REPRESENTATIVE_FC).expect("write fc");
    for args in [&["--sparse"][..], &[], &["--sparse"], &["--sparse"]] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_rsfcontext_compile"))
            .args(args)
            .arg(&fc)
            .output()
            .expect("run rsfcontext_compile");
        assert!(out.status.success(), "{args:?}: {out:?}");
    }
    std::fs::remove_dir_all(&dir).expect("clean up");
}

/// `rsfcontext_compile` takes an input and an `-o` path that are not
/// UTF-8, as Linux paths may be. Linux only, as above.
#[cfg(target_os = "linux")]
#[test]
fn compile_accepts_non_utf8_paths() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = tmp_path("non-utf8");
    let sub = dir.join(OsStr::from_bytes(b"\xff"));
    std::fs::create_dir_all(&sub).expect("create dir");
    let fc = sub.join("file_contexts");
    std::fs::write(&fc, REPRESENTATIVE_FC).expect("write fc");
    let compile = |args: &[&OsStr]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_rsfcontext_compile"))
            .args(args)
            .arg(&fc)
            .output()
            .expect("run rsfcontext_compile");
        assert!(out.status.success(), "{args:?}: {out:?}");
    };

    compile(&[]);
    let mut archive = fc.as_os_str().to_os_string();
    archive.push(".bin.ra");
    assert!(PathBuf::from(archive).is_file(), "default output written");

    let named = sub.join(OsStr::from_bytes(b"out-\xfe.bin.ra"));
    compile(&[OsStr::new("-o"), named.as_os_str()]);
    assert!(named.is_file(), "-o output written");

    std::fs::remove_dir_all(&dir).expect("clean up");
}

/// After `--`, an input whose name starts with `-` is compiled, as
/// getopt-based `sefcontext_compile` takes it; without `--` it is an
/// unknown option. `-o<path>` and a lone `-` follow getopt too. Both
/// usage messages print the full usage line. Linux only, as above.
#[cfg(target_os = "linux")]
#[test]
fn compile_takes_the_input_after_double_dash() {
    let dir = tmp_path("double-dash");
    std::fs::create_dir_all(&dir).expect("create dir");
    std::fs::write(dir.join("-fc"), REPRESENTATIVE_FC).expect("write fc");
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_rsfcontext_compile"))
            .args(args)
            .current_dir(&dir)
            .output()
            .expect("run rsfcontext_compile")
    };

    let out = run(&["--", "-fc"]);
    assert!(out.status.success(), "{out:?}");
    assert!(dir.join("-fc.bin.ra").is_file(), "archive written");

    let out = run(&["-fc"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown option: -fc"));

    let out = run(&["--", "-fc", "other"]);
    assert_eq!(out.status.code(), Some(2), "one input only: {out:?}");

    // getopt's other two forms: the value attached to -o, and a lone
    // `-` as a path.
    let out = run(&["-oattached.bin.ra", "--", "-fc"]);
    assert!(out.status.success(), "{out:?}");
    assert!(dir.join("attached.bin.ra").is_file(), "-o<path> output");
    let out = run(&["--output=equals.bin.ra", "--", "-fc"]);
    assert!(out.status.success(), "{out:?}");
    assert!(
        dir.join("equals.bin.ra").is_file(),
        "--output=<path> output"
    );
    std::fs::write(dir.join("-"), REPRESENTATIVE_FC).expect("write -");
    let out = run(&["-"]);
    assert!(out.status.success(), "{out:?}");
    assert!(dir.join("-.bin.ra").is_file(), "lone - is the input");

    let no_input = run(&[]);
    let help = run(&["--help"]);
    assert_eq!(no_input.status.code(), Some(2));
    assert!(help.status.success());
    let usage = "usage: rsfcontext_compile [--sparse | --dense] [-o <out>] [--] <file_contexts>";
    let no_input = String::from_utf8_lossy(&no_input.stderr);
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(no_input.contains(usage), "{no_input}");
    assert!(help.contains(usage), "{help}");
    for line in ["\t--sparse ", "\t--dense ", "\t-o, --output <path> "] {
        assert!(help.contains(line), "help lacks {line:?}: {help}");
    }

    std::fs::remove_dir_all(&dir).expect("clean up");
}

/// `rsfcontext_compile -o` replaces the regular file a symlink ends at
/// and keeps the symlink, so `-o /dev/stdout` with stdout redirected to
/// a file replaces that file. Outputs that do not end at a regular file
/// (a pipe on stdout, a directory) are refused before a temporary file
/// is created. Linux only, as above.
#[cfg(target_os = "linux")]
#[test]
fn compile_output_follows_symlinks_and_refuses_non_regular_files() {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::process::{Command, Output, Stdio};

    let dir = tmp_path("compile-out");
    std::fs::create_dir(&dir).expect("create dir");
    let fc = dir.join("file_contexts");
    std::fs::write(&fc, REPRESENTATIVE_FC).expect("write fc");
    let run = |output: &Path, stdout: Stdio| -> Output {
        Command::new(env!("CARGO_BIN_EXE_rsfcontext_compile"))
            .arg("-o")
            .arg(output)
            .arg(&fc)
            .stdout(stdout)
            .output()
            .expect("run rsfcontext_compile")
    };

    let real = dir.join("real.bin.ra");
    let out = run(&real, Stdio::piped());
    assert!(out.status.success(), "{out:?}");
    let archive = std::fs::read(&real).expect("read archive");
    // Each old file is held open, so its inode number cannot be reused
    // by the file that replaces it.
    let held = std::fs::File::open(&real).expect("hold archive");
    let first = held.metadata().expect("stat archive").ino();

    let link = dir.join("link");
    std::os::unix::fs::symlink("real.bin.ra", &link).expect("symlink");
    let out = run(&link, Stdio::piped());
    assert!(out.status.success(), "{out:?}");
    let link_meta = std::fs::symlink_metadata(&link).expect("lstat link");
    assert!(link_meta.file_type().is_symlink(), "the symlink stays");
    assert_ne!(
        std::fs::metadata(&real).expect("stat archive").ino(),
        first,
        "the file the symlink ends at is a new inode"
    );

    // `/dev/stdout` needs `/proc`, which a sandbox may not mount.
    if Path::new("/dev/stdout").exists() {
        let redirected = dir.join("redirected");
        let file = std::fs::File::create(&redirected).expect("create redirect target");
        let held = file.try_clone().expect("hold redirect target");
        let out = run(Path::new("/dev/stdout"), Stdio::from(file));
        assert!(out.status.success(), "{out:?}");
        assert_ne!(
            std::fs::metadata(&redirected)
                .expect("stat redirect target")
                .ino(),
            held.metadata().expect("stat held file").ino(),
            "the redirect target is replaced, not written through stdout"
        );
        let got = std::fs::read(&redirected).expect("read redirect target");
        assert!(
            got == archive,
            "redirect target holds the archive: {} bytes, archive {} bytes",
            got.len(),
            archive.len()
        );

        let out = run(Path::new("/dev/stdout"), Stdio::piped());
        assert!(
            !out.status.success(),
            "a pipe on stdout is refused: {out:?}"
        );
        assert!(out.stdout.is_empty(), "nothing written to the pipe");
        // Refused by the output check, not by a failed temporary file.
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("symlink does not resolve to a file"),
            "{stderr}"
        );
    }

    let sub = dir.join("sub");
    std::fs::create_dir(&sub).expect("create subdir");
    let out = run(&sub, Stdio::piped());
    assert!(!out.status.success(), "a directory is refused: {out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not a regular file"), "{stderr}");

    let temps: Vec<_> = std::fs::read_dir(&dir)
        .expect("read dir")
        .map(|e| {
            e.expect("dir entry")
                .file_name()
                .into_string()
                .expect("utf-8 name")
        })
        .filter(|n| n.contains('.') && !n.ends_with(".bin.ra"))
        .collect();
    assert!(temps.is_empty(), "temporary files left: {temps:?}");

    std::fs::remove_dir_all(&dir).expect("clean up");
}

/// An archive keeps each literal's line number, so the 3.0–3.7
/// `security.sehash` input (Android's), which orders specs by line, and
/// `LookupRecord::lineno` are the text's.
#[test]
fn archive_keeps_literal_line_numbers() {
    use rsguard::restorecon::{SehashAlgorithm, SehashFormat, SehashInput};

    let text = b"/a/x\tsystem_u:object_r:x_t:s0\n\
                 /a/b/c\tsystem_u:object_r:c_t:s0\n\
                 /a/y\tsystem_u:object_r:y_t:s0\n";
    let path = tmp_path("fc-lineno");
    std::fs::write(&path, text).expect("write fc");
    let open = || {
        LabelFile::builder()
            .path(&path)
            .base_only(true)
            .build()
            .expect("load")
    };
    let from_text = open();
    let mut archive_path = path.clone().into_os_string();
    archive_path.push(".bin.ra");
    let bytes = LabelFile::builder()
        .build_from_bytes(text)
        .expect("load text")
        .to_bin_ra(text)
        .expect("compile");
    std::fs::write(&archive_path, bytes).expect("write archive");
    let from_archive = open();
    assert_eq!(grafted_archives(&from_archive), 1);

    for input in [SehashInput::V3_0, SehashInput::V3_0Mode16] {
        let format = SehashFormat::new(input, SehashAlgorithm::Sha1);
        assert_eq!(
            from_archive
                .partial_match_digest("/a", format)
                .expect("archive digest"),
            from_text
                .partial_match_digest("/a", format)
                .expect("text digest"),
            "{input:?}"
        );
    }
    let lineno = |label: &LabelFile| label.lookup("/a/y", 0).expect("hit").lineno();
    assert_eq!(lineno(&from_text), 3);
    assert_eq!(lineno(&from_archive), 3);

    std::fs::remove_file(&archive_path).expect("clean up");
    std::fs::remove_file(&path).expect("clean up");
}

/// An archive load keeps only the subset's specs, as a text load does,
/// and refuses a subset the text load refuses.
#[test]
fn archive_load_applies_the_subset() {
    let text = b"/a/x\tsystem_u:object_r:x_t:s0\n\
                 /a/b/.*\tsystem_u:object_r:ab_t:s0\n\
                 /b/z\tsystem_u:object_r:z_t:s0\n\
                 /b/.*\tsystem_u:object_r:b_t:s0\n\
                 .*\tsystem_u:object_r:default_t:s0\n";
    let path = tmp_path("fc-subset");
    std::fs::write(&path, text).expect("write fc");
    let open = |subset: &str| {
        LabelFile::builder()
            .path(&path)
            .base_only(true)
            .subset(subset)
            .build()
    };
    let from_text = open("/a").expect("text load");
    let mut archive_path = path.clone().into_os_string();
    archive_path.push(".bin.ra");
    let bytes = LabelFile::builder()
        .build_from_bytes(text)
        .expect("load text")
        .to_bin_ra(text)
        .expect("compile");
    std::fs::write(&archive_path, bytes).expect("write archive");
    let from_archive = open("/a").expect("archive load");
    assert_eq!(grafted_archives(&from_archive), 1);

    assert_eq!(from_archive.num_specs(), from_text.num_specs());
    assert_eq!(from_text.num_specs(), 3);
    for key in ["/a/x", "/a/b/c", "/b/z", "/c"] {
        let raw = |label: &LabelFile| label.lookup(key, 0).ok().map(|r| r.raw().to_owned());
        assert_eq!(raw(&from_archive), raw(&from_text), "{key}");
    }
    assert!(
        open("nope").is_err(),
        "an invalid subset fails the archive load"
    );

    // A validating load does not check the specs the subset leaves out:
    // a check that rejects them passes with the archive as with the text.
    let validated = || {
        LabelFile::builder()
            .path(&path)
            .base_only(true)
            .subset("/a")
            .validate_with(|ctx: &str| {
                Ok(if ctx.contains(":b_t:") || ctx.contains(":z_t:") {
                    rsguard::label_file::ContextValidation::Invalid
                } else {
                    rsguard::label_file::ContextValidation::Valid
                })
            })
            .build()
    };
    let from_archive = validated().expect("validating archive load");
    assert_eq!(grafted_archives(&from_archive), 1);
    std::fs::remove_file(&archive_path).expect("clean up");
    validated().expect("validating text load");

    std::fs::remove_file(&path).expect("clean up");
}

/// `to_bin_ra` refuses a store that is not exactly one file's specs,
/// because the archive would stand in for that file with other specs.
#[test]
fn to_bin_ra_refuses_a_store_that_is_not_one_whole_file() {
    let text = b"/a/x\tsystem_u:object_r:x_t:s0\n/b/y\tsystem_u:object_r:y_t:s0\n";

    let whole = LabelFile::builder()
        .build_from_bytes(text)
        .expect("load whole file");
    whole.to_bin_ra(text).expect("one whole file compiles");

    let subset = LabelFile::builder()
        .subset("/a")
        .build_from_bytes(text)
        .expect("load subset");
    assert!(subset.to_bin_ra(text).is_err(), "a subset is refused");

    let dropped = b"/a/x\tsystem_u:object_r:x_t:s0\n/a/(?=y).*\tsystem_u:object_r:y_t:s0\n";
    let lossy = LabelFile::builder()
        .build_from_bytes(dropped)
        .expect("load with a dropped spec");
    assert_eq!(lossy.stats().dropped_specs, 1);
    assert!(
        lossy.to_bin_ra(dropped).is_err(),
        "a dropped spec is refused"
    );

    let first = tmp_path("fc-first");
    let second = tmp_path("fc-second");
    std::fs::write(&first, &text[..30]).expect("write first");
    std::fs::write(&second, &text[30..]).expect("write second");
    let two = LabelFile::builder()
        .paths([&first, &second])
        .base_only(true)
        .build()
        .expect("load two files");
    assert_eq!(two.num_specs(), 2);
    assert!(two.to_bin_ra(text).is_err(), "two inputs are refused");
    for p in [first, second] {
        std::fs::remove_file(p).expect("clean up");
    }
}
