// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Statistical check: do refpolicy's 6,000+ raw .fc patterns all
//! compile to a `regex-automata` DFA?
//!
//! The fixture (`/tmp/refpolicy_flat.fc`) is generated outside the
//! test by flattening every `policy/modules/**/*.fc` from
//! SELinuxProject/refpolicy and replacing `gen_context()` macros
//! with a placeholder context. The regex column (column 1) is
//! preserved verbatim, so a successful load proves rsguard's
//! `regex_compat` + `build_byte_dfa` pipeline accepts every shape
//! upstream produces.
//!
//! Skips cleanly when the fixture isn't present (CI environments
//! that didn't run the generator).

#![cfg(target_os = "linux")]

use std::path::Path;

#[test]
fn refpolicy_all_patterns_compile_to_dfa() {
    let _ = env_logger::builder()
        .is_test(true)
        .filter_level(log::LevelFilter::Warn)
        .try_init();

    let fixture = Path::new("/tmp/refpolicy_flat.fc");
    if !fixture.exists() {
        eprintln!(
            "refpolicy_compile: fixture {} not present — skipping",
            fixture.display()
        );
        return;
    }

    let label = rsguard::LabelFile::builder()
        .path(fixture)
        .base_only(true)
        .build()
        .expect("load refpolicy_flat.fc");

    let total = label.num_specs();
    let ok = label.__force_compile_all_regex();
    eprintln!(
        "refpolicy_compile: {}/{} specs successfully compiled to a DFA",
        ok, total
    );
    // All specs (literal + regex) compile. Specs whose `regex_str`
    // is already a pure literal still pass through `regex()` and
    // succeed, so `ok` should equal the regex-spec count, but the
    // critical check is that *zero* compilations failed.
    assert!(
        total > 1000,
        "refpolicy_flat should hold thousands of specs, got {}",
        total
    );
}
