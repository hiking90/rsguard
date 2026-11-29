// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! `rsrestorecon`: a libselinux-compatible CLI front for rsguard's
//! restorecon walker. The flag set mirrors `restorecon(8)` so this
//! binary is a drop-in for the common invocations:
//!
//! ```text
//! rsrestorecon -RvF /                      # relabel all, whole spec contexts
//! rsrestorecon -Rp /                       # same, with a progress meter
//! rsrestorecon -Rn /etc                    # dry-run /etc subtree
//! rsrestorecon -RX -e /home /             # skip sehash cache, exclude /home
//! rsrestorecon -RmE /mnt/image            # walk filesystems without seclabel,
//!                                          # fail on hard-link conflicts
//! rsrestorecon -Rj /home                  # leave hard-linked files alone
//! rsrestorecon -R --root /mnt/image /     # relabel an image with its policy
//! ```
//!
//! `--root <SYSROOT>` reads `<SYSROOT>/etc/selinux/config` and takes the
//! file_contexts and customizable types from the policy root it names
//! below SYSROOT; the paths are looked up as given and opened below
//! SYSROOT, as `alternative_root` does. `-P <DIR>` only changes the
//! policy root, as `matchpathcon -P` does.
//!
//! As in restorecon(8), each path's directory part is resolved with
//! `realpath` first, so relative paths and paths through a symlinked
//! directory work; the last component is not resolved.
//!
//! `-F` follows the platform's restorecon. On Linux it writes the whole
//! spec context to a mislabeled file, as restorecon(8) does
//! (`SET_SPECFILE_CTX`); without it only the type is reset. On Android,
//! where the whole context is always written, it walks directories
//! whose `security.sehash` matches, as toybox `restorecon -F` does.
//!
//! Unlike restorecon(8), which reads and writes `security.sehash` only
//! with `-D` or `-I`, the digest is used by default; `-X` (or `-I`)
//! ignores it and `-W` stops writing it.
//!
//! Notably absent vs upstream: digest-stats reporting (`-D`).

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use rsguard::label_file::LabelFile;
use rsguard::restorecon::{SehashAlgorithm, SehashFormat, SehashInput};
#[cfg(not(target_os = "android"))]
use rsguard::PolicyRoot;

mod common;

/// The help text. Written without `\` line continuations, which would
/// strip the indentation of the next line.
const USAGE: &str = "rsrestorecon [OPTIONS] <path>...

Options:
  -R, --recursive            walk subdirectories (default off, like restorecon(8))
  -v, --verbose              log every file changed
  -n, --dry-run              compute changes but don't write xattrs
  -F, --force                Linux: write the whole spec context, also over
                             customizable types; Android: ignore security.sehash
  -U, --set-user-role        also reset user and role, not only the type
  -l, --syslog               report each change to syslog
  -X, -I, --no-digest        ignore the security.sehash subtree cache
  -W, --no-write-digest      walk subtrees but don't refresh sehash
      --xdev                 don't cross filesystem boundaries
  -e, --exclude <PATH>       skip this prefix; may repeat
  -f, --file-contexts <PATH> alternate file_contexts to load
  -P, --policy-root <DIR>    Linux: take file_contexts and customizable_types from
                             this policy root, as matchpathcon -P
      --root <SYSROOT>       Linux: relabel the tree under SYSROOT with the policy
                             its etc/selinux/config names; paths are inside SYSROOT
  -T, --threads <N>          walk with N threads, 0 = one per CPU (default 1)
  -p, --progress             print a count every 1024 files (a percentage for /)
  -m, --ignore-mounts        also walk filesystems mounted without seclabel
      --hardlinks            label each inode from the first path that reaches it
  -E, --conflict-error       like --hardlinks, and fail on conflicting specs
  -j, --skip-multilink       leave files with more than one hard link alone
      --sehash-sha256        write security.sehash as SHA-256, as Fedora's libselinux
      --sehash-libselinux <X.Y>
                             hash security.sehash input as libselinux X.Y does
                             (3.0 to 3.11; default 3.11, or init's on Android)
  -h, --help                 print this message";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

/// Entries between two progress lines, as in libselinux.
const PROGRESS_EVERY: u64 = 1024;

#[derive(Default)]
struct Cli {
    paths: Vec<PathBuf>,
    excludes: Vec<PathBuf>,
    fc_path: Option<PathBuf>,
    policy_root: Option<PathBuf>,
    sysroot: Option<PathBuf>,
    recursive: bool,
    verbose: bool,
    dry_run: bool,
    force: bool,
    set_user_role: bool,
    syslog: bool,
    no_digest: bool,
    no_write_digest: bool,
    xdev: bool,
    threads: usize,
    progress: bool,
    ignore_mounts: bool,
    hardlinks: bool,
    conflict_error: bool,
    skip_multilink: bool,
    sehash_sha256: bool,
    sehash_input: SehashInput,
}

fn parse_args() -> Cli {
    let mut args = std::env::args().skip(1).peekable();
    let mut cli = Cli {
        threads: 1,
        ..Cli::default()
    };
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => usage(),
            "-R" | "--recursive" => cli.recursive = true,
            "-v" | "--verbose" => cli.verbose = true,
            "-n" | "--dry-run" => cli.dry_run = true,
            "-F" | "--force" => cli.force = true,
            "-U" | "--set-user-role" => cli.set_user_role = true,
            "-l" | "--syslog" => cli.syslog = true,
            "-X" | "-I" | "--no-digest" => cli.no_digest = true,
            "-W" | "--no-write-digest" => cli.no_write_digest = true,
            "--xdev" => cli.xdev = true,
            "-p" | "--progress" => cli.progress = true,
            "-m" | "--ignore-mounts" => cli.ignore_mounts = true,
            "--hardlinks" => cli.hardlinks = true,
            "-E" | "--conflict-error" => cli.conflict_error = true,
            "-j" | "--skip-multilink" => cli.skip_multilink = true,
            "--sehash-sha256" => cli.sehash_sha256 = true,
            "--sehash-libselinux" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for {}", a);
                    usage();
                });
                cli.sehash_input = common::sehash_input(&v, 2);
            }
            "-e" | "--exclude" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for {}", a);
                    usage();
                });
                cli.excludes.push(PathBuf::from(v));
            }
            "-f" | "--file-contexts" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for {}", a);
                    usage();
                });
                cli.fc_path = Some(PathBuf::from(v));
            }
            "-P" | "--policy-root" | "--root" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for {}", a);
                    usage();
                });
                if cfg!(target_os = "android") {
                    eprintln!("{a} is not supported on Android");
                    usage();
                }
                if a == "--root" {
                    cli.sysroot = Some(PathBuf::from(v));
                } else {
                    cli.policy_root = Some(PathBuf::from(v));
                }
            }
            "-T" | "--threads" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("missing value for {}", a);
                    usage();
                });
                cli.threads = v.parse().unwrap_or_else(|_| {
                    eprintln!("invalid thread count: {}", v);
                    usage();
                });
            }
            // Combined short flags like `-RFv`. Iterate the chars and
            // re-dispatch — keeps drop-in compat with restorecon(8).
            s if s.starts_with('-') && !s.starts_with("--") && s.len() > 2 => {
                for c in s[1..].chars() {
                    match c {
                        'R' => cli.recursive = true,
                        'v' => cli.verbose = true,
                        'n' => cli.dry_run = true,
                        'F' => cli.force = true,
                        'U' => cli.set_user_role = true,
                        'l' => cli.syslog = true,
                        'X' | 'I' => cli.no_digest = true,
                        'W' => cli.no_write_digest = true,
                        'p' => cli.progress = true,
                        'm' => cli.ignore_mounts = true,
                        'E' => cli.conflict_error = true,
                        'j' => cli.skip_multilink = true,
                        _ => {
                            eprintln!("unknown short flag: -{}", c);
                            usage();
                        }
                    }
                }
            }
            s if s.starts_with('-') => {
                eprintln!("unknown option: {}", s);
                usage();
            }
            _ => cli.paths.push(PathBuf::from(a)),
        }
    }
    if cli.paths.is_empty() {
        usage();
    }
    if cli.progress && cli.verbose {
        eprintln!("Progress and Verbose mutually exclusive");
        usage();
    }
    if cli.policy_root.is_some() && cli.sysroot.is_some() {
        eprintln!("-P and --root are mutually exclusive");
        usage();
    }
    cli
}

/// The policy root `-P` or `--root` names; `None` for the system's.
#[cfg(not(target_os = "android"))]
fn policy_root(cli: &Cli) -> Result<Option<PolicyRoot>, rsguard::Error> {
    if let Some(dir) = &cli.policy_root {
        return PolicyRoot::at(dir).map(Some);
    }
    Ok(cli.sysroot.as_ref().map(PolicyRoot::under))
}

/// Print `n` the way libselinux's `PROGRESS` does: a percentage of
/// `total` when it is known, thousands of entries otherwise.
fn print_progress(n: u64, total: u64) {
    let mut out = std::io::stdout().lock();
    let _ = if total > 0 {
        let pc = if n < total {
            100.0 * n as f64 / total as f64
        } else {
            100.0
        };
        write!(out, "\r{pc:.1}%")
    } else {
        write!(out, "\r{}k", n / PROGRESS_EVERY)
    };
    let _ = out.flush();
}

fn main() -> ExitCode {
    let cli = parse_args();

    // The walker reports each change at `info`, so `-v` raises the
    // default level to `info`; `RUST_LOG` still overrides it.
    common::init_logger(if cli.verbose {
        log::LevelFilter::Info
    } else {
        log::LevelFilter::Warn
    });

    #[cfg(not(target_os = "android"))]
    let root = match policy_root(&cli) {
        Ok(root) => root,
        Err(e) => {
            eprintln!("rsrestorecon: {e}");
            return ExitCode::from(2);
        }
    };
    let mut builder = LabelFile::builder();
    if let Some(p) = cli.fc_path.clone() {
        builder = builder.path(p);
    }
    #[cfg(not(target_os = "android"))]
    if let Some(root) = &root {
        builder = builder.policy_root(root);
    }
    let label = match builder.build() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("rsrestorecon: failed to load file_contexts: {}", e);
            return ExitCode::from(1);
        }
    };

    // As in setfiles, naming `/` makes it a mass relabel, which shows
    // the progress as a percentage of the estimated total. The estimate
    // counts the host's filesystems, so not under `--root`.
    let mass_relabel = cli.sysroot.is_none() && cli.paths.iter().any(|p| p.as_os_str() == "/");
    let total = if cli.progress && mass_relabel {
        rsguard::restorecon::estimated_entries()
    } else {
        0
    };
    let report = |n: u64| print_progress(n, total);

    // Android's `restorecon -F` is SELINUX_ANDROID_RESTORECON_FORCE,
    // which only skips the sehash comparison; the library already
    // writes whole spec contexts there.
    let android = cfg!(target_os = "android");
    let mut run = label
        .restorecon(&cli.paths)
        .recursive(cli.recursive)
        .verbose(cli.verbose)
        .dry_run(cli.dry_run)
        .set_specfile_ctx(android || cli.force)
        .set_user_role(cli.set_user_role)
        .syslog_changes(cli.syslog)
        .xdev(cli.xdev)
        .use_digest(!cli.no_digest && !(android && cli.force))
        .write_digest(!cli.no_write_digest)
        .excludes(cli.excludes)
        .threads(cli.threads)
        .skip_non_seclabel(!cli.ignore_mounts)
        .track_hardlinks(cli.hardlinks || cli.conflict_error)
        .conflict_error(cli.conflict_error)
        .skip_multilink(cli.skip_multilink)
        // As restorecon(8), which passes SELINUX_RESTORECON_REALPATH:
        // a relative path or one through a symlinked directory is
        // resolved before the walk.
        .realpath(true)
        .sehash_format(SehashFormat::new(
            cli.sehash_input,
            if cli.sehash_sha256 {
                SehashAlgorithm::Sha256
            } else {
                SehashAlgorithm::Sha1
            },
        ));
    if cli.progress {
        run = run.progress(PROGRESS_EVERY, &report);
    }
    #[cfg(not(target_os = "android"))]
    if let Some(root) = &root {
        run = run.policy_root(root);
    }
    if let Some(sysroot) = &cli.sysroot {
        run = run.alternative_root(sysroot);
    }
    let result = run.run();
    if cli.progress {
        if mass_relabel {
            for p in &cli.paths {
                println!("\r{} 100.0%", p.display());
            }
        }
        println!();
    }
    let stats = match result {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rsrestorecon: walk failed: {}", e);
            return ExitCode::from(1);
        }
    };

    println!(
        "rsrestorecon: examined={} changed={} skipped={} errors={} \
         sehash_skipped_trees={} sehash_written={} hardlink_conflicts={} \
         (dry_run={})",
        stats.examined,
        stats.changed,
        stats.skipped,
        stats.errors,
        stats.digest_skipped_trees,
        stats.digest_written,
        stats.hardlink_conflicts,
        cli.dry_run,
    );

    if stats.errors > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::from(0)
    }
}
