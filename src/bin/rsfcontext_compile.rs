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
//! ```

mod common;

fn main() -> std::process::ExitCode {
    use std::path::PathBuf;
    use std::process::ExitCode;

    use rsguard::label_file::{BinRaEncoding, LabelFile};

    common::init_logger(log::LevelFilter::Info);

    let mut args = std::env::args().skip(1);
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut encoding = BinRaEncoding::Dense;
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!(
                    "usage: rsfcontext_compile [--sparse] [-o <out>] <file_contexts>\n\
                     \n\
                     options:\n\
                     \t--sparse    use sparse DFA encoding (~50% smaller, ~2× slower match)\n\
                     \t-o <path>   output path (default: <input>.bin.ra)"
                );
                return ExitCode::from(0);
            }
            "-o" | "--output" => match args.next() {
                Some(p) => output = Some(PathBuf::from(p)),
                None => {
                    eprintln!("missing value for {}", a);
                    return ExitCode::from(2);
                }
            },
            "--sparse" => encoding = BinRaEncoding::Sparse,
            "--dense" => encoding = BinRaEncoding::Dense,
            s if s.starts_with('-') => {
                eprintln!("unknown option: {}", s);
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
            eprintln!("usage: rsfcontext_compile [-o <out>] <file_contexts>");
            return ExitCode::from(2);
        }
    };
    let output = output.unwrap_or_else(|| {
        // <input>.bin.ra
        let mut s = input.as_os_str().to_os_string();
        s.push(".bin.ra");
        PathBuf::from(s)
    });

    let src = match std::fs::read(&input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("rsfcontext_compile: cannot read {}: {}", input.display(), e);
            return ExitCode::from(1);
        }
    };
    let label = match LabelFile::builder()
        .path(input.clone())
        .base_only(true)
        .build()
    {
        Ok(l) => l,
        Err(e) => {
            eprintln!("rsfcontext_compile: load failed: {}", e);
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
    if let Err(e) = std::fs::write(&output, &bytes) {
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
