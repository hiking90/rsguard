// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Measures the memory that N processes use when each loads the same
//! `file_contexts`, to compare a text load with a `.bin.ra` load.
//!
//! A load from text builds every regex DFA on the process's heap. A
//! load from a `.bin.ra` archive maps the archive and reads the DFAs
//! from that mapping, so their pages are shared through the page cache
//! by every process that maps the same file.
//!
//! Each child loads the file, compiles every regex spec, reports ready
//! and waits; the parent then reads each child's
//! `/proc/<pid>/smaps_rollup` and prints:
//!
//! - **`Private_Clean` + `Private_Dirty`**: pages only this process
//!   uses, including the heap. DFAs built from text count here.
//! - **`Shared_Clean`**: file-backed pages that other processes also
//!   map. An archive's DFAs count here.
//! - **`Pss`**: proportional set size; a page shared by N processes
//!   adds `1/N` to each.
//!
//! Usage:
//!   cargo run --release --example multiproc_rss -- <file_contexts> [N]
//!
//! `N` defaults to 20. A load uses `<file_contexts>.bin.ra` when it
//! exists and matches the text; otherwise it reads the text. To compare
//! the two, run once without the archive and once after
//! `rsfcontext_compile <file_contexts>`; the first line printed says
//! whether the archive exists. An archive that cannot be used is
//! reported at info level and the text is read instead.
//!
//! With `RSGUARD_BASELINE` set, the children do not load anything, so
//! the output is the fixed per-process overhead (binary, libc,
//! allocator) to subtract from a measured run.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

use rsguard::label_file::LabelFile;

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let mut args = std::env::args().skip(1);
    let fc = match args.next() {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!(
                "usage: multiproc_rss <file_contexts> [N]\n\n\
                 <file_contexts>.bin.ra is used when it exists. Build it with\n\
                 `cargo run --release --bin rsfcontext_compile -- <file_contexts>`."
            );
            std::process::exit(2);
        }
    };
    let n: usize = args
        .next()
        .as_deref()
        .map(|s| s.parse().unwrap_or(20))
        .unwrap_or(20);

    // Child mode: a hidden subcommand the parent invokes per child.
    // The child loads the labeler, prints "READY\n" to its stdout,
    // then blocks reading stdin so it stays alive long enough for
    // the parent to read its smaps.
    if std::env::var_os("RSGUARD_MULTIPROC_CHILD").is_some() {
        let baseline = std::env::var("RSGUARD_MULTIPROC_CHILD").as_deref() == Ok("baseline");
        run_child(&fc, baseline);
        return;
    }

    run_parent(&fc, n);
}

fn run_child(fc: &std::path::Path, baseline: bool) {
    // Baseline mode loads nothing, which isolates the fixed per-process
    // overhead (binary text, libc, allocator arena).
    let label = (!baseline).then(|| {
        LabelFile::builder()
            .path(fc)
            .base_only(true)
            .build()
            .expect("child LabelFile::builder failed")
    });
    // A regex spec's DFA is built, or read from the archive, on its
    // first match. This hidden helper (not part of the API) does it
    // for every spec, so the RSS does not depend on which paths
    // happened to be looked up.
    let n_ok = label
        .as_ref()
        .map_or(0, LabelFile::__force_compile_all_regex);

    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "READY {}", n_ok).expect("READY write");
    stdout.flush().expect("flush");

    // Block on stdin so the parent can read /proc/<pid>/smaps_rollup
    // while this process is still alive and still holds `label`.
    let mut buf = [0u8; 1];
    let _ = std::io::stdin().read_exact(&mut buf);
    drop(label);
}

fn run_parent(fc: &PathBuf, n: usize) {
    let exe = std::env::current_exe().expect("current_exe");

    let archive = LabelFile::bin_ra_path(fc);
    eprintln!(
        "multiproc_rss: {} {}",
        archive.display(),
        if archive.exists() {
            "exists; a usable archive is loaded instead of the text"
        } else {
            "does not exist; the text is loaded"
        }
    );
    eprintln!(
        "multiproc_rss: spawning {} children for {}",
        n,
        fc.display()
    );

    let baseline = std::env::var_os("RSGUARD_BASELINE").is_some();
    let child_env = if baseline { "baseline" } else { "1" };

    if baseline {
        eprintln!("  (baseline: children load nothing; this is the fixed overhead)");
    }

    let mut children: Vec<(Child, ChildStdout)> = Vec::with_capacity(n);
    for i in 0..n {
        let mut c = Command::new(&exe)
            .arg(fc)
            .env("RSGUARD_MULTIPROC_CHILD", child_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn child");
        let stdout = c.stdout.take().expect("child stdout");
        children.push((c, stdout));
        if i % 10 == 9 {
            eprintln!("  spawned {}", i + 1);
        }
    }

    // Wait until every child has loaded the file and built its DFAs.
    for (i, (_, ref mut out)) in children.iter_mut().enumerate() {
        let mut reader = BufReader::new(out);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read READY");
        if !line.starts_with("READY") {
            panic!("child {} did not signal READY: {:?}", i, line);
        }
    }
    eprintln!("multiproc_rss: all {} children ready, sampling smaps…", n);

    // Give the page cache a beat to settle.
    std::thread::sleep(Duration::from_millis(200));

    // Sample smaps_rollup from each child.
    let mut totals: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut per_child: Vec<BTreeMap<&'static str, u64>> = Vec::with_capacity(n);

    for (c, _) in &children {
        let pid = c.id();
        let rollup = format!("/proc/{}/smaps_rollup", pid);
        let txt = match std::fs::read_to_string(&rollup) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("  warn: read {}: {}", rollup, e);
                continue;
            }
        };
        let mut m: BTreeMap<&'static str, u64> = BTreeMap::new();
        for line in txt.lines() {
            // Format: "Pss:           1234 kB"
            for key in [
                "Rss",
                "Pss",
                "Shared_Clean",
                "Shared_Dirty",
                "Private_Clean",
                "Private_Dirty",
                "Referenced",
                "Anonymous",
            ] {
                if let Some(rest) = line.strip_prefix(&format!("{}:", key)) {
                    if let Some(num) = rest.split_whitespace().next() {
                        if let Ok(kb) = num.parse::<u64>() {
                            m.insert(key, kb);
                            *totals.entry(key).or_default() += kb;
                        }
                    }
                }
            }
        }
        per_child.push(m);
    }

    // Per-child mean.
    let count = per_child.len() as u64;
    if count == 0 {
        eprintln!("multiproc_rss: no smaps data collected, aborting");
        return;
    }
    eprintln!("\nmultiproc_rss: {} processes, per-child mean (kB):", count);
    eprintln!("  {:<15} {:>10} {:>10}", "metric", "per child", "total");
    for key in [
        "Rss",
        "Pss",
        "Private_Clean",
        "Private_Dirty",
        "Shared_Clean",
        "Shared_Dirty",
        "Anonymous",
    ] {
        let total = totals.get(key).copied().unwrap_or(0);
        let mean = total / count;
        eprintln!("  {:<15} {:>10} {:>10}", key, mean, total);
    }
    let private_total = totals.get("Private_Clean").copied().unwrap_or(0)
        + totals.get("Private_Dirty").copied().unwrap_or(0);
    let shared_total = totals.get("Shared_Clean").copied().unwrap_or(0);
    eprintln!(
        "\n  Private total (heap; DFAs built from text):      {} kB",
        private_total
    );
    eprintln!(
        "  Shared_Clean total (file mappings; archive DFAs): {} kB",
        shared_total
    );

    // Tear children down: close stdin → child unblocks → exits.
    for (mut c, _) in children {
        let _ = c.stdin.as_mut().map(|s: &mut ChildStdin| {
            let _ = s.write_all(b"q");
        });
        let _ = c.wait();
    }
}
