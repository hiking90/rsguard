// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Phase 0 measurement for the [`true_zero_copy_dfa`] plan: how much
//! RSS is *actually* duplicated across N processes that each load
//! the same `.bin.ra` archive?
//!
//! The fork shape is realistic for the workloads the plan calls out:
//! Android `init` spawning service processes, container orchestrators
//! launching identical workloads, `selinuxd` + `restorecond` + …
//! consumers running side-by-side. Each child calls
//! `Label::<LabelFile>::new` and then sleeps; the parent reads
//! `/proc/<pid>/smaps_rollup` to attribute RSS into:
//!
//! - **`Private_Clean` + `Private_Dirty`** — process-private heap.
//!   Today's `OnceLock<CompiledDfa>` lives here because
//!   `DFA::to_owned()` allocates `Vec<u32>` on the process heap.
//! - **`Shared_Clean`** — pages backed by a file mapping shared
//!   across processes (page cache). The mmap of `.bin.ra` is here.
//! - **`Pss`** — proportional set size; a page shared by N processes
//!   contributes `1/N` to each. Best single-number summary.
//!
//! [`true_zero_copy_dfa`]: ../plans/true_zero_copy_dfa.md
//!
//! Usage:
//!   cargo run --release --example multiproc_rss -- <file_contexts> [N]
//!
//! `<file_contexts>` is the text source; the sibling `.bin.ra` is
//! probed automatically (you must precompile it first with
//! `rsfcontext_compile`). `N` defaults to 20.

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
                 The sibling .bin.ra is auto-probed. Precompile with\n\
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
    let n_ok = if baseline {
        // Baseline mode: do NOT load the labeler. This isolates the
        // fixed per-process overhead (binary text, libc, allocator
        // arena) so the parent can subtract it from the labeled
        // measurement to get the labeler's actual contribution.
        0
    } else {
        let label = LabelFile::builder()
            .path(fc)
            .base_only(true)
            .build()
            .expect("child LabelFile::builder failed");
        label.__force_compile_all_regex()
    };

    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "READY {}", n_ok).expect("READY write");
    stdout.flush().expect("flush");

    // Block on stdin so the parent can read /proc/<pid>/smaps_rollup
    // while this process is still alive.
    let mut buf = [0u8; 1];
    let _ = std::io::stdin().read_exact(&mut buf);
}

fn run_parent(fc: &PathBuf, n: usize) {
    let exe = std::env::current_exe().expect("current_exe");

    eprintln!(
        "multiproc_rss: spawning {} children for {}",
        n,
        fc.display()
    );

    let baseline = std::env::var_os("RSGUARD_BASELINE").is_some();
    let child_env = if baseline { "baseline" } else { "1" };

    if baseline {
        eprintln!("  (BASELINE mode: children skip Label::new — measures fixed overhead)");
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

    // Wait until every child has finished `Label::new + __force_compile_all_regex`.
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
                "File",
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
        "File",
    ] {
        let total = totals.get(key).copied().unwrap_or(0);
        let mean = total / count;
        eprintln!("  {:<15} {:>10} {:>10}", key, mean, total);
    }
    let private_total = totals.get("Private_Clean").copied().unwrap_or(0)
        + totals.get("Private_Dirty").copied().unwrap_or(0);
    let shared_total = totals.get("Shared_Clean").copied().unwrap_or(0);
    eprintln!(
        "\n  → Private (heap, owned `Vec<u32>` lives here) total:  {} kB",
        private_total
    );
    eprintln!(
        "  → Shared_Clean (file-backed mmap, page-cache shared): {} kB",
        shared_total
    );
    eprintln!(
        "  → If true zero-copy moved Private → Shared_Clean, the\n     {} kB above would drop ~proportionally.",
        private_total
    );

    // Tear children down: close stdin → child unblocks → exits.
    for (mut c, _) in children {
        let _ = c.stdin.as_mut().map(|s: &mut ChildStdin| {
            let _ = s.write_all(b"q");
        });
        let _ = c.wait();
    }
}
