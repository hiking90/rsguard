// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Print the SELinux context for each path on the command line. Mirrors
//! the libselinux `getfilecon(3)` example. Equivalent to running
//! `getfattr -n security.selinux <path>` but skips the xattr scaffolding.

use std::path::Path;

use rsguard::xattr::{SelinuxXattr, Symlink};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: getfilecon <path>...");
        std::process::exit(2);
    }
    let mut exit = 0;
    for arg in &args {
        match Symlink(Path::new(arg)).get_label() {
            Ok(ctx) => println!("{}\t{}", arg, ctx.raw()),
            Err(e) => {
                eprintln!("{}: {}", arg, e);
                exit = 1;
            }
        }
    }
    std::process::exit(exit);
}
