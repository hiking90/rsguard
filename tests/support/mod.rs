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

use std::path::{Path, PathBuf};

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

/// A fresh, empty directory `<test binary>/<name>-<pid>` under
/// [`target_tmpdir`], removed on drop. Tests run in parallel, so `name`
/// must differ between the tests of one binary.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Self {
        let dir = target_tmpdir()
            .join(env!("CARGO_CRATE_NAME"))
            .join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Scratch(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Write `body` to `name` in the directory and return its path.
    pub fn write(&self, name: &str, body: &(impl AsRef<[u8]> + ?Sized)) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, body).expect("write fixture");
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The logger of a test binary, installed by [`init_logger`]. It prints
/// each line to stderr, which libtest captures per test, and also keeps
/// the lines of a thread inside [`logged`].
struct TestLog;

std::thread_local! {
    // clippy 0.1.100 reports this already `const` initializer on Android
    // targets only; 0.1.85 does not.
    #[allow(clippy::missing_const_for_thread_local)]
    static CAPTURED: std::cell::RefCell<Option<Vec<String>>> =
        const { std::cell::RefCell::new(None) };
}

impl log::Log for TestLog {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &log::Record<'_>) {
        let line = record.args().to_string();
        eprintln!("[{} {}] {line}", record.level(), record.target());
        CAPTURED.with_borrow_mut(|c| {
            if let Some(lines) = c {
                lines.push(line);
            }
        });
    }
    fn flush(&self) {}
}

/// Install [`TestLog`] at `info`, once per process.
pub fn init_logger() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        log::set_logger(&TestLog).expect("only init_logger sets the logger");
        log::set_max_level(log::LevelFilter::Info);
    });
}

/// Run `f` and return the lines rsguard logged on this thread meanwhile.
/// A one-thread restorecon walks on the calling thread.
pub fn logged<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    init_logger();
    CAPTURED.with_borrow_mut(|c| *c = Some(Vec::new()));
    let out = f();
    let lines = CAPTURED.with_borrow_mut(Option::take).unwrap_or_default();
    (out, lines)
}
