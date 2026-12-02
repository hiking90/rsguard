// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! `rsfcontext_compile`: precompile a text `file_contexts` into
//! rsguard's pure-Rust `.bin.ra` archive.
//!
//! The output file lives next to the input as `<input>.bin.ra`.
//! Subsequent [`LabelFile::open`](rsguard::LabelFile::open) calls probe
//! the archive first, deserializing per-spec DFAs straight from disk
//! instead of re-parsing and re-compiling.
//!
//! ```text
//! rsfcontext_compile <file_contexts>           # dense (default)
//! rsfcontext_compile --sparse <file_contexts>  # ~50% smaller, 2× slower match
//! rsfcontext_compile -o /tmp/out.bin.ra <file>
//! rsfcontext_compile -- -file-  # after `--`, the input even if it starts with `-`
//! ```
//!
//! The archive is written to a new file in the directory of the file
//! being replaced, given the input's mode, synced, and renamed over
//! that file, as `sefcontext_compile` does (it checks `fclose` where
//! this syncs). A process that loaded the old archive keeps it mapped
//! and reads its DFAs from the mapping on every lookup; rewriting the
//! file in place would change those bytes under it, and truncating it
//! would make the lookup raise `SIGBUS`. The output is never written
//! in place.
//!
//! An output that is a symlink is resolved, and the regular file it
//! ends at is replaced while the symlink stays (`sefcontext_compile`
//! replaces the symlink itself). So `-o /dev/stdout` with stdout
//! redirected to a file replaces that file, but a `>` redirect has
//! the shell truncate the file before this tool runs; to replace an
//! archive that may be mapped, name it with `-o`. An output that is
//! neither absent nor a regular file at the end of its symlinks (a
//! pipe on stdout, a FIFO, a device, a directory, a dangling symlink)
//! is refused.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

mod common;

/// The path [`replace_file`] renames over: `output` when it is absent
/// or a regular file, the regular file it ends at when it is a symlink.
/// Anything else is an `InvalidInput` error.
fn target_path(output: &Path) -> std::io::Result<PathBuf> {
    let refuse = |msg: String| std::io::Error::new(ErrorKind::InvalidInput, msg);
    match std::fs::symlink_metadata(output) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(output.to_path_buf()),
        Err(e) => Err(e),
        Ok(m) if m.is_file() => Ok(output.to_path_buf()),
        Ok(m) if m.file_type().is_symlink() => {
            // A pipe behind /dev/stdout resolves to `pipe:[N]`, which
            // names no file, so canonicalize fails with ENOENT; so does
            // a dangling symlink.
            let target = std::fs::canonicalize(output)
                .map_err(|e| refuse(format!("symlink does not resolve to a file: {e}")))?;
            if std::fs::metadata(&target)?.is_file() {
                Ok(target)
            } else {
                let at = target.display();
                Err(refuse(format!("symlink ends at {at}, not a regular file")))
            }
        }
        Ok(_) => Err(refuse("not a regular file".to_owned())),
    }
}

/// Replace `output` with `bytes` by rename: the bytes go to a new file
/// next to the [`target_path`], given mode `perm` and synced, which is
/// then renamed over it; the new file is removed again if a step fails.
fn replace_file(output: &Path, bytes: &[u8], perm: Permissions) -> std::io::Result<()> {
    let output = target_path(output)?;
    // std has no mkstemp; `create_new` (O_EXCL) gives the same
    // guarantee that the name is not someone else's file, and mode 0600
    // the same guarantee that no other user opens it for writing before
    // `set_permissions` gives it the input's mode.
    let mut n = 0u32;
    let (tmp, mut file) = loop {
        let mut name = output.as_os_str().to_os_string();
        name.push(format!(".{}.{n}", std::process::id()));
        let tmp = PathBuf::from(name);
        let opened = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp);
        match opened {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 100 => n += 1,
            Err(e) => {
                let msg = format!("create {}: {e}", tmp.display());
                return Err(std::io::Error::new(e.kind(), msg));
            }
        }
    };
    // `File`'s drop discards a close error; `sync_all` reports a
    // deferred write error (NFS, FUSE) before the rename instead.
    let context = |step: String| {
        move |e: std::io::Error| std::io::Error::new(e.kind(), format!("{step}: {e}"))
    };
    let at = tmp.display();
    let replaced = file
        .set_permissions(perm)
        .map_err(context(format!("fchmod {at}")))
        .and_then(|()| {
            file.write_all(bytes)
                .map_err(context(format!("write {at}")))
        })
        .and_then(|()| file.sync_all().map_err(context(format!("fsync {at}"))))
        .and_then(|()| {
            std::fs::rename(&tmp, &output)
                .map_err(context(format!("rename {at} -> {}", output.display())))
        });
    if replaced.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    replaced
}

/// Read `input` and its mode through one open file.
fn read_input(input: &Path) -> std::io::Result<(Vec<u8>, Permissions)> {
    let mut file = File::open(input)?;
    let perm = file.metadata()?.permissions();
    let mut src = Vec::new();
    file.read_to_end(&mut src)?;
    Ok((src, perm))
}

const USAGE: &str =
    "usage: rsfcontext_compile [--sparse | --dense] [-o <out>] [--] <file_contexts>";

fn main() -> std::process::ExitCode {
    use std::process::ExitCode;

    use rsguard::label_file::{BinRaEncoding, LabelFile};

    common::init_logger(log::LevelFilter::Info);

    // `args_os`: a path need not be UTF-8, and `args` panics on one that
    // is not.
    let mut args = std::env::args_os().skip(1);
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut encoding = BinRaEncoding::Dense;
    // Arguments are read as getopt (and so `sefcontext_compile`) reads
    // them: after `--` every argument is the input path, even one
    // starting with `-`; a lone `-` is a path; `-o` takes its value
    // attached or as the next argument.
    let mut options_done = false;
    while let Some(a) = args.next() {
        let option = if options_done { None } else { a.to_str() };
        match option {
            Some("-h" | "--help") => {
                println!(
                    "{USAGE}\n\
                     \n\
                     options:\n\
                     \t--sparse            use sparse DFA encoding (~50% smaller, ~2× slower match)\n\
                     \t--dense             use dense DFA encoding (default)\n\
                     \t-o, --output <path> output path (default: <input>.bin.ra)"
                );
                return ExitCode::from(0);
            }
            Some("--") => options_done = true,
            Some("-o" | "--output") => match args.next() {
                Some(p) => output = Some(PathBuf::from(p)),
                None => {
                    eprintln!("missing value for {}", a.to_string_lossy());
                    return ExitCode::from(2);
                }
            },
            Some("--sparse") => encoding = BinRaEncoding::Sparse,
            Some("--dense") => encoding = BinRaEncoding::Dense,
            // `-o<path>` and `--output=<path>`, the value attached, as
            // getopt and getopt_long take them.
            _ if !options_done && a.len() > 2 && a.as_bytes().starts_with(b"-o") => {
                output = Some(PathBuf::from(OsStr::from_bytes(&a.as_bytes()[2..])));
            }
            _ if !options_done && a.as_bytes().starts_with(b"--output=") => {
                output = Some(PathBuf::from(OsStr::from_bytes(&a.as_bytes()[9..])));
            }
            // A lone `-` is an operand to getopt, not an option.
            _ if !options_done && a.len() > 1 && a.as_bytes().starts_with(b"-") => {
                eprintln!("unknown option: {}", a.to_string_lossy());
                return ExitCode::from(2);
            }
            _ => {
                if input.is_some() {
                    eprintln!("only one input path supported");
                    return ExitCode::from(2);
                }
                input = Some(PathBuf::from(a));
            }
        }
    }

    let input = match input {
        Some(p) => p,
        None => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let output = output.unwrap_or_else(|| {
        // <input>.bin.ra
        let mut s = input.as_os_str().to_os_string();
        s.push(".bin.ra");
        PathBuf::from(s)
    });

    let (src, perm) = match read_input(&input) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rsfcontext_compile: cannot read {}: {}", input.display(), e);
            return ExitCode::from(1);
        }
    };
    // Compile the bytes the archive is stamped with. A load from the
    // path would graft the `<input>.bin.ra` this tool wrote earlier
    // (whose sparse specs cannot be re-serialized) or pick a newer
    // `<input>.bin` over the text. The name puts the input path in the
    // load's warnings (a dropped spec) instead of `<memory>`.
    let label = match LabelFile::builder().build_from_bytes_named(&src, &input) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "rsfcontext_compile: load failed: {}: {}",
                input.display(),
                e
            );
            return ExitCode::from(1);
        }
    };
    let bytes = match label.to_bin_ra_with(&src, encoding) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("rsfcontext_compile: serialize failed: {}", e);
            return ExitCode::from(1);
        }
    };
    if let Err(e) = replace_file(&output, &bytes, perm) {
        eprintln!(
            "rsfcontext_compile: cannot write {}: {}",
            output.display(),
            e
        );
        return ExitCode::from(1);
    }
    log::info!(
        "rsfcontext_compile: wrote {} ({} specs, {} bytes, {:?})",
        output.display(),
        label.num_specs(),
        bytes.len(),
        encoding,
    );
    ExitCode::from(0)
}
