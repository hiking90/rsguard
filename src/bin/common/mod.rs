// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Helpers shared by the rsguard command-line tools.
//!
//! The tools log through the `log` facade like the library does. This
//! module provides the backend, so installing the tools pulls in no
//! logging crate beyond `log`.

use log::{LevelFilter, Log, Metadata, Record};
use rsguard::restorecon::SehashInput;

/// The [`SehashInput`] of the libselinux release `version` names
/// (`--sehash-libselinux`); prints an error and exits with `status`
/// when it is not one rsguard knows.
#[allow(dead_code)] // rsfcontext_compile writes no sehash
pub fn sehash_input(version: &str, status: i32) -> SehashInput {
    SehashInput::for_release_str(version).unwrap_or_else(|| {
        eprintln!(
            "unsupported libselinux release {version:?} for --sehash-libselinux \
             (3.0 to 3.12 are known)"
        );
        std::process::exit(status);
    })
}

/// Log to stderr, filtered by `RUST_LOG`, or by `default` when it is
/// unset.
///
/// `RUST_LOG` is a comma-separated list. Each item is either a level
/// (`warn`, `info`, …), which sets the level for every target, or
/// `target=level`, which sets it for targets starting with `target`;
/// the longest matching target wins. This is the part of `env_logger`'s
/// syntax the tools need; its `/regex` filter is not supported.
pub fn init_logger(default: LevelFilter) {
    let spec = std::env::var("RUST_LOG").unwrap_or_default();
    let logger = StderrLogger::parse(&spec, default);
    let max = logger
        .targets
        .iter()
        .map(|(_, level)| *level)
        .chain([logger.global])
        .max()
        .unwrap_or(default);
    // Leaked once per process; `set_boxed_logger` would need `log`'s
    // `std` feature, which the library does not enable.
    if log::set_logger(Box::leak(Box::new(logger))).is_ok() {
        log::set_max_level(max);
    }
}

struct StderrLogger {
    global: LevelFilter,
    /// `(target prefix, level)`, longest prefix first.
    targets: Vec<(String, LevelFilter)>,
}

impl StderrLogger {
    fn parse(spec: &str, default: LevelFilter) -> Self {
        let mut global = default;
        let mut targets = Vec::new();
        for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match item.split_once('=') {
                Some((target, level)) => {
                    if let Ok(level) = level.trim().parse() {
                        targets.push((target.trim().to_owned(), level));
                    }
                }
                None => {
                    if let Ok(level) = item.parse() {
                        global = level;
                    }
                }
            }
        }
        targets.sort_by_key(|(t, _)| std::cmp::Reverse(t.len()));
        StderrLogger { global, targets }
    }

    fn level_for(&self, target: &str) -> LevelFilter {
        self.targets
            .iter()
            .find(|(prefix, _)| target.starts_with(prefix.as_str()))
            .map_or(self.global, |(_, level)| *level)
    }
}

impl Log for StderrLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= self.level_for(metadata.target())
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) {
            eprintln!("[{} {}] {}", record.level(), record.target(), record.args());
        }
    }

    fn flush(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_levels_and_target_levels() {
        let spec = "warn, rsguard=debug,rsguard::restorecon=trace";
        let l = StderrLogger::parse(spec, LevelFilter::Info);
        assert_eq!(l.level_for("other"), LevelFilter::Warn);
        assert_eq!(l.level_for("rsguard::label_file"), LevelFilter::Debug);
        assert_eq!(l.level_for("rsguard::restorecon"), LevelFilter::Trace);

        let l = StderrLogger::parse("", LevelFilter::Info);
        assert_eq!(l.level_for("rsguard"), LevelFilter::Info);
        // Unparsable items are ignored.
        let l = StderrLogger::parse("loud,rsguard=noisy", LevelFilter::Warn);
        assert_eq!(l.level_for("rsguard"), LevelFilter::Warn);
    }
}
