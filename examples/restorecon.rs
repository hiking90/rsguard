// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Mini `restorecon`: walk one or more paths and reset their SELinux
//! context according to the running policy's `file_contexts`. Defaults
//! to dry-run mode so the example never silently mutates a system —
//! pass `--apply` to actually write xattrs.

use rsguard::label_file::LabelFile;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let apply = args.iter().any(|a| a == "--apply");
    args.retain(|a| a != "--apply");
    if args.is_empty() {
        eprintln!("usage: restorecon [--apply] <path>...");
        std::process::exit(2);
    }

    let label = LabelFile::open_default()?;
    // `restorecon` accepts any iterable of path-like items thanks to
    // the `AsRef<Path>` bound — `Vec<String>` works directly.
    let stats = label
        .restorecon(&args)
        .recursive(true)
        .verbose(true)
        .dry_run(!apply)
        .run()?;
    println!(
        "examined={} changed={} skipped={} errors={} (dry_run={})",
        stats.examined, stats.changed, stats.skipped, stats.errors, !apply
    );
    Ok(())
}
