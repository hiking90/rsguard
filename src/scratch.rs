// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Scratch directories for unit tests.

use std::ops::Deref;
use std::path::{Path, PathBuf};

/// A fresh, empty directory `rsguard-<name>-<pid>` in the system's temp
/// directory, removed on drop, so also when the test panics. The tests
/// of one binary run in parallel, so `name` must differ between them.
///
/// Integration tests have `tests/support::Scratch`, which can put its
/// directory under `CARGO_TARGET_TMPDIR`; Cargo does not set that
/// variable for unit tests.
pub(crate) struct Scratch(PathBuf);

impl Scratch {
    pub(crate) fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rsguard-{name}-{}", std::process::id()));
        // Left over from a run of the same pid that did not drop it.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Scratch(dir)
    }

    /// Write `body` to `rel` below the directory, creating its parents,
    /// and return its path.
    pub(crate) fn write(&self, rel: &str, body: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create scratch parent");
        }
        std::fs::write(&path, body).expect("write scratch file");
        path
    }
}

impl Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
