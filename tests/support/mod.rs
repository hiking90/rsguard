// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Directories the integration tests read fixtures from and write
//! scratch files to.
//!
//! cargo bakes `CARGO_MANIFEST_DIR` and `CARGO_TARGET_TMPDIR` in as host
//! paths, which do not exist on an Android device. A variable of the
//! same name set at run time wins, so `scripts/android/test.sh` can point
//! the tests at the copy it pushed.

#![allow(dead_code)] // each test crate uses only some of these

use std::path::PathBuf;

fn at_run_time(name: &str, built: &str) -> PathBuf {
    std::env::var_os(name)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(built))
}

/// The package root; fixtures live under `tests/corpus`.
pub fn manifest_dir() -> PathBuf {
    at_run_time("CARGO_MANIFEST_DIR", env!("CARGO_MANIFEST_DIR"))
}

/// A directory for scratch files, on disk rather than a tmpfs.
pub fn target_tmpdir() -> PathBuf {
    at_run_time("CARGO_TARGET_TMPDIR", env!("CARGO_TARGET_TMPDIR"))
}
