// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Which file a `file_contexts` load reads: `<path>` or `<path>.bin` by
//! mtime, overlays present only as `.bin`, `subs` next to a path with an
//! extension, and the retry with the other candidate. The rules follow
//! upstream libselinux's `open_file` / `process_file` (label_file.c).

#![cfg(any(target_os = "linux", target_os = "android"))]

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rsguard::LabelFile;

mod support;

/// v6 compiled from `typed_kinds.fc`: `/test/reg` is `reg_t`.
const TYPED_KINDS_V6_BIN: &[u8] = include_bytes!("corpus/typed_kinds.fc.bin");
const BIN_REG: &str = "system_u:object_r:reg_t:s0";
const TEXT_REG: &str = "system_u:object_r:text_t:s0";

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = support::target_tmpdir().join(format!(
            "label_file_candidates-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Dir(dir)
    }

    fn write(&self, name: &str, body: &[u8], mtime_secs: u64) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, body).expect("write fixture");
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(mtime_secs);
        std::fs::File::options()
            .write(true)
            .open(&p)
            .and_then(|f| f.set_modified(t))
            .expect("set mtime");
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text_reg() -> String {
    format!("/test/reg\t--\t{TEXT_REG}\n")
}

fn reg_of(fc: &Path) -> String {
    let label = LabelFile::builder()
        .path(fc)
        .base_only(true)
        .build()
        .expect("load");
    label
        .lookup("/test/reg", 0o100000)
        .expect("lookup")
        .raw()
        .to_owned()
}

#[test]
fn the_newer_of_text_and_bin_is_read() {
    let dir = Dir::new("newer");
    let fc = dir.write("file_contexts", text_reg().as_bytes(), 1_000);
    dir.write("file_contexts.bin", TYPED_KINDS_V6_BIN, 2_000);
    assert_eq!(reg_of(&fc), BIN_REG);

    dir.write("file_contexts", text_reg().as_bytes(), 3_000);
    assert_eq!(reg_of(&fc), TEXT_REG);

    // On equal mtimes libselinux picks `.bin` first.
    dir.write("file_contexts", text_reg().as_bytes(), 2_000);
    assert_eq!(reg_of(&fc), BIN_REG);
}

/// `.rctx`, the name earlier rsguard versions read, competes by mtime
/// with the other two and wins a tie; its content is told apart by
/// magic like any candidate.
#[test]
fn rctx_is_a_third_candidate() {
    let dir = Dir::new("rctx");
    let fc = dir.write("file_contexts", text_reg().as_bytes(), 1_000);
    dir.write("file_contexts.bin", TYPED_KINDS_V6_BIN, 1_000);
    let rctx_reg = "system_u:object_r:rctx_t:s0";
    let rctx = format!("/test/reg\t--\t{rctx_reg}\n");
    dir.write("file_contexts.rctx", rctx.as_bytes(), 1_000);
    assert_eq!(reg_of(&fc), rctx_reg);

    dir.write("file_contexts.bin", TYPED_KINDS_V6_BIN, 2_000);
    assert_eq!(reg_of(&fc), BIN_REG);

    // Alone, and in compiled form.
    let dir = Dir::new("rctx_only");
    let fc = dir.0.join("file_contexts");
    dir.write("file_contexts.rctx", TYPED_KINDS_V6_BIN, 1_000);
    assert_eq!(reg_of(&fc), BIN_REG);

    // As an overlay.
    let dir = Dir::new("rctx_local");
    let fc = dir.write("file_contexts", b"/x\t<<none>>\n", 1_000);
    dir.write("file_contexts.local.rctx", rctx.as_bytes(), 1_000);
    let label = LabelFile::builder().path(&fc).build().expect("load");
    let reg = label.lookup("/test/reg", 0o100000).expect("lookup");
    assert_eq!(reg.raw(), rctx_reg);
}

#[test]
fn a_bin_alone_is_read() {
    let dir = Dir::new("bin_only");
    let fc = dir.0.join("file_contexts");
    dir.write("file_contexts.bin", TYPED_KINDS_V6_BIN, 1_000);
    assert_eq!(reg_of(&fc), BIN_REG);
}

/// The newest candidate fails to parse, so the oldest one is read. Only
/// the oldest one's specs may remain: the text file's first line also
/// labels `/test/reg`, and as a later literal it would outrank the
/// compiled one if it were left in the tree.
#[test]
fn a_failed_candidate_leaves_nothing_behind() {
    let dir = Dir::new("retry");
    let broken = format!("{}/test/broken\n", text_reg());
    let fc = dir.write("file_contexts", broken.as_bytes(), 2_000);
    dir.write("file_contexts.bin", TYPED_KINDS_V6_BIN, 1_000);

    let label = LabelFile::builder()
        .path(&fc)
        .base_only(true)
        .build()
        .expect("the .bin loads after the text fails");
    let reg = label.lookup("/test/reg", 0o100000).expect("lookup");
    assert_eq!(reg.raw(), BIN_REG);
    // typed_kinds has 8 specs; the text attempt added one before failing.
    assert_eq!(label.num_specs(), 8);
}

#[test]
fn an_overlay_present_only_as_bin_is_read() {
    let dir = Dir::new("local_bin");
    let fc = dir.write("file_contexts", b"/x\t<<none>>\n", 1_000);
    dir.write("file_contexts.local.bin", TYPED_KINDS_V6_BIN, 1_000);
    let label = LabelFile::builder().path(&fc).build().expect("load");
    let reg = label.lookup("/test/reg", 0o100000).expect("lookup");
    assert_eq!(reg.raw(), BIN_REG);
}

/// Sibling files are named by appending, as libselinux does: `x.fc`
/// gives `x.fc.subs` and `x.fc.local`, not `x.subs` and `x.local`.
#[test]
fn siblings_keep_the_extension() {
    let dir = Dir::new("ext");
    let fc = dir.write("x.fc", b"/real(/.*)?\tu:object_r:real_t:s0\n", 1_000);
    dir.write("x.fc.subs", b"/alias /real\n", 1_000);
    dir.write("x.fc.local", b"/local\tu:object_r:local_t:s0\n", 1_000);
    // Decoys at the names the old code built.
    dir.write("x.subs", b"/decoy /real\n", 1_000);
    dir.write("x.local", b"/decoy\tu:object_r:decoy_t:s0\n", 1_000);

    let label = LabelFile::open(&fc).expect("load");
    let raw = |key: &str| label.lookup(key, 0).ok().map(|r| r.raw().to_owned());
    // libselinux built for Android reads no subs tables (label_file.c,
    // `!defined(ANDROID)`), and neither does rsguard there.
    let alias = (!cfg!(target_os = "android")).then(|| "u:object_r:real_t:s0".to_owned());
    assert_eq!(raw("/alias/f"), alias);
    assert_eq!(raw("/local"), Some("u:object_r:local_t:s0".to_owned()));
    assert_eq!(raw("/decoy"), None);
    assert_eq!(raw("/decoy/f"), None);
}
