// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! `rsrestorecon_xattr`: list and remove the `security.sehash` xattrs
//! restorecon leaves on directories, through
//! [`LabelFile::sehash_entries`]. Options and output follow
//! `restorecon_xattr(8)`:
//!
//! ```text
//! rsrestorecon_xattr -r /            # list every digest, with Match / No Match
//! rsrestorecon_xattr -rd /home       # remove the digests that no longer match
//! rsrestorecon_xattr -rD -e /var /   # remove all digests outside /var
//! ```
//!
//! `-v` (print the digest of the spec files) is not supported.
//! `--sehash-libselinux X.Y` compares the values with the digests
//! libselinux X.Y computes (see `SehashInput`).

use std::path::PathBuf;
use std::process::ExitCode;

use rsguard::label_file::LabelFile;
use rsguard::restorecon::{SehashDelete, SehashInput, SehashRemoval};

mod common;

fn usage(prog: &str) -> ! {
    eprintln!(
        "\nusage: {prog} [-nrmdD] [-e directory] [-f specfile] pathname\n\
         \nWhere:\n\t\
         -n  Do not append \"Match\" or \"No Match\" to displayed digests.\n\t\
         -r  Recursively descend directories.\n\t\
         -m  Do not skip filesystems mounted without seclabel.\n\t\
         -d  Delete non-matching digest entries.\n\t\
         -D  Delete all digest entries.\n\t\
         -e  Directory to exclude (repeat option for more than one directory).\n\t\
         -f  Optional specfile for calculating the digest.\n\t\
         --sehash-libselinux X.Y  Compute digests as libselinux X.Y does\n\t    \
         (3.0 to 3.11; default 3.11, or init's on Android).\n\t\
         pathname  Path to search for xattr \"security.sehash\" entries.\n"
    );
    std::process::exit(255);
}

#[derive(Default)]
struct Cli {
    no_comment: bool,
    recursive: bool,
    ignore_mounts: bool,
    delete_nonmatch: bool,
    delete_all: bool,
    excludes: Vec<PathBuf>,
    fc_path: Option<PathBuf>,
    path: Option<PathBuf>,
    sehash_input: SehashInput,
}

fn parse_args() -> Cli {
    let mut args = std::env::args();
    let prog = args.next().unwrap_or_else(|| "rsrestorecon_xattr".into());
    let mut cli = Cli::default();
    while let Some(a) = args.next() {
        if a == "--" {
            cli.path = args.next().map(PathBuf::from);
            break;
        }
        if a == "--sehash-libselinux" {
            let value = args.next().unwrap_or_else(|| usage(&prog));
            cli.sehash_input = common::sehash_input(&value, 255);
            continue;
        }
        let Some(flags) = a.strip_prefix('-').filter(|f| !f.is_empty()) else {
            cli.path.get_or_insert(PathBuf::from(a));
            continue;
        };
        for (i, c) in flags.char_indices() {
            match c {
                'n' => cli.no_comment = true,
                'r' => cli.recursive = true,
                'm' => cli.ignore_mounts = true,
                'd' => cli.delete_nonmatch = true,
                'D' => cli.delete_all = true,
                'e' | 'f' => {
                    // getopt style: the value is the rest of this
                    // argument, or the next one.
                    let rest = &flags[i + 1..];
                    let value = if rest.is_empty() {
                        args.next().unwrap_or_else(|| usage(&prog))
                    } else {
                        rest.to_owned()
                    };
                    if c == 'f' {
                        cli.fc_path = Some(PathBuf::from(value));
                    } else if std::fs::symlink_metadata(&value)
                        .is_err_and(|e| e.kind() != std::io::ErrorKind::PermissionDenied)
                    {
                        eprintln!("Can't stat exclude path \"{value}\" - ignoring.");
                    } else {
                        cli.excludes.push(PathBuf::from(value));
                    }
                    break;
                }
                _ => usage(&prog),
            }
        }
    }
    if cli.path.is_none() {
        eprintln!("No pathname specified");
        std::process::exit(255);
    }
    cli
}

fn main() -> ExitCode {
    let cli = parse_args();
    common::init_logger(log::LevelFilter::Warn);

    if !rsguard::Selinux::is_enabled() {
        eprintln!("SELinux must be enabled to perform this operation.");
        return ExitCode::from(255);
    }

    let mut builder = LabelFile::builder();
    if let Some(p) = cli.fc_path.clone() {
        builder = builder.path(p);
    }
    let label = match builder.build() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Error: loading file_contexts: {e}");
            return ExitCode::from(255);
        }
    };

    let path = cli.path.expect("checked in parse_args");
    let path = match std::fs::canonicalize(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "rsrestorecon_xattr: realpath({}) failed: {e}",
                path.display()
            );
            return ExitCode::from(255);
        }
    };

    let delete = if cli.delete_all {
        SehashDelete::All
    } else if cli.delete_nonmatch {
        SehashDelete::NonMatching
    } else {
        SehashDelete::None
    };
    let mut scan = label
        .sehash_entries(path)
        .recursive(cli.recursive)
        .delete(delete)
        .skip_non_seclabel(!cli.ignore_mounts)
        .sehash_input(cli.sehash_input);
    for e in cli.excludes {
        scan = scan.exclude(e);
    }
    let entries = match scan.run() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error selinux_restorecon_xattr: {e}");
            return ExitCode::from(255);
        }
    };

    for entry in entries {
        let comment = match (cli.no_comment, entry.matches) {
            (true, _) => "",
            (false, true) => " Match",
            (false, false) => " No Match",
        };
        let path = entry.path.display();
        let hex = entry.digest_hex();
        match entry.removal {
            SehashRemoval::Kept => println!("{path} Digest: {hex}{comment}"),
            SehashRemoval::Deleted => println!("{path} Deleted Digest: {hex}{comment}"),
            SehashRemoval::Failed(_) => println!("{path} Digest: {hex} Error removing xattr"),
        }
    }
    ExitCode::SUCCESS
}
