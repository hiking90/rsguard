// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Checks against the policy installed on an Android device, with the
//! device's own tools as reference: `getprop -Z` for property contexts
//! (what init resolved) and toybox `restorecon` for file contexts (the
//! device's libselinux). Run by `scripts/android/test.sh`; everything
//! here prints SKIP when SELinux is off.

#![cfg(target_os = "android")]

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use rsguard::android_contexts::{ContextKind, PropertyContexts, ServiceContexts};
use rsguard::xattr::{SelinuxXattr, Symlink};
use rsguard::{LabelFile, SecurityContext, Selinux};

mod support;

/// Read-only partitions, labeled at build time from the same
/// `file_contexts` the device loads.
const PARTITIONS: &[&str] = &["/system", "/system_ext", "/product", "/vendor", "/odm"];

fn selinux_or_skip(test: &str) -> bool {
    if Selinux::is_enabled() {
        return true;
    }
    eprintln!("SKIP {test}: SELinux is disabled");
    false
}

fn root_or_skip(test: &str) -> bool {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    eprintln!("SKIP {test}: needs root (adb root)");
    false
}

fn tool(argv: &[&str]) -> String {
    let out = Command::new(argv[0])
        .args(&argv[1..])
        .output()
        .unwrap_or_else(|e| panic!("run {argv:?}: {e}"));
    assert!(out.status.success(), "{argv:?} failed: {out:?}");
    String::from_utf8(out.stdout).expect("utf-8 output")
}

/// `set_enforcing` flips the mode that toybox `getenforce` and the
/// status page report, and puts it back. The device's policy is not
/// reloaded: init owns that state.
#[test]
fn set_enforcing_matches_getenforce() {
    let test = "set_enforcing_matches_getenforce";
    if !selinux_or_skip(test) || !root_or_skip(test) {
        return;
    }
    let selinux = Selinux::as_self().unwrap();
    let before = selinux.is_enforcing().unwrap();
    let word = |enforcing: bool| if enforcing { "Enforcing" } else { "Permissive" };
    assert_eq!(tool(&["/system/bin/getenforce"]).trim(), word(before));

    struct Restore<'a>(&'a Selinux, bool);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            self.0
                .set_enforcing(self.1)
                .expect("restore the enforcing mode");
        }
    }
    let _restore = Restore(selinux, before);
    selinux.set_enforcing(!before).unwrap();
    assert_eq!(tool(&["/system/bin/getenforce"]).trim(), word(!before));
    assert_eq!(rsguard::Status::new().unwrap().is_enforcing(), !before);
    selinux.set_enforcing(before).unwrap();
    assert_eq!(tool(&["/system/bin/getenforce"]).trim(), word(before));
}

/// `[name]: [context]` lines of `getprop -Z`.
fn getprop_contexts() -> BTreeMap<String, String> {
    tool(&["/system/bin/getprop", "-Z"])
        .lines()
        .filter_map(|line| {
            let (name, ctx) = line.split_once("]: [")?;
            Some((
                name.strip_prefix('[')?.to_owned(),
                ctx.strip_suffix(']')?.to_owned(),
            ))
        })
        .collect()
}

/// The output of toybox `restorecon` with `flags` on `paths`, stdout
/// and stderr together: libselinux logs to stderr, toybox prints its
/// own lines to stdout.
fn device_restorecon(flags: &str, paths: &[&Path]) -> String {
    let mut argv = vec!["/system/bin/restorecon", flags];
    argv.extend(paths.iter().map(|p| p.to_str().expect("utf-8 path")));
    let out = Command::new(argv[0])
        .args(&argv[1..])
        .output()
        .unwrap_or_else(|e| panic!("run {argv:?}: {e}"));
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

/// What toybox `restorecon -nRv` would change: path -> new context. It
/// skips a directory whose `security.sehash` matches; `force` (`-F`)
/// walks it anyway.
fn device_restorecon_plan(paths: &[&Path], force: bool) -> BTreeMap<PathBuf, String> {
    let text = device_restorecon(if force { "-nRFv" } else { "-nRv" }, paths);
    text.lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("SELinux:")?.trim();
            let rest = rest.strip_prefix("Relabeling ")?;
            let (path, rest) = rest.split_once(" from ")?;
            let (_, to) = rest.split_once(" to ")?;
            Some((PathBuf::from(path), to.trim_end_matches('.').to_owned()))
        })
        .collect()
}

/// Every entry under `root`, without following symlinks, as
/// libselinux's restorecon walks it.
fn walk(root: &Path, out: &mut Vec<(PathBuf, u32)>) {
    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return;
    };
    out.push((root.to_owned(), meta.mode()));
    if !meta.is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        walk(&entry.path(), out);
    }
}

/// Paths whose label differs from what rsguard's lookup prescribes:
/// path -> prescribed context.
fn rsguard_plan(label: &LabelFile, roots: &[&Path]) -> BTreeMap<PathBuf, String> {
    let mut entries = Vec::new();
    for root in roots {
        walk(root, &mut entries);
    }
    eprintln!("comparing {} entries under {roots:?}", entries.len());
    let mut plan = BTreeMap::new();
    for (path, mode) in entries {
        let Ok(rec) = label.lookup(&path, mode) else {
            continue; // no match or <<none>>: restorecon leaves it alone
        };
        let Ok(current) = Symlink(&path).get_label() else {
            continue;
        };
        if current.raw() != rec.raw() {
            plan.insert(path, rec.raw().to_owned());
        }
    }
    plan
}

#[test]
fn property_contexts_match_getprop() {
    if !selinux_or_skip("property_contexts_match_getprop") {
        return;
    }
    let props = PropertyContexts::open_default().expect("open property_contexts");
    let device = getprop_contexts();
    assert!(
        device.len() > 100,
        "getprop -Z listed {} entries",
        device.len()
    );
    // init gives a name no entry matches the trie root's context; `*`
    // in plat_property_contexts is a literal prefix there.
    let ours = |name: &str| {
        props
            .lookup(name)
            .unwrap_or(PropertyContexts::DEFAULT_CONTEXT)
    };
    let differ: Vec<_> = device
        .iter()
        .filter(|(name, ctx)| ours(name) != ctx.as_str())
        .map(|(name, ctx)| format!("{name}: device {ctx}, rsguard {}", ours(name)))
        .collect();
    assert!(
        differ.is_empty(),
        "{} of {} properties differ:\n{}",
        differ.len(),
        device.len(),
        differ.join("\n")
    );
}

#[test]
fn file_contexts_match_device_restorecon() {
    if !selinux_or_skip("file_contexts_match_device_restorecon") {
        return;
    }
    let label = LabelFile::open_default().expect("open file_contexts");
    let roots: Vec<&Path> = PARTITIONS
        .iter()
        .map(Path::new)
        .filter(|p| p.is_dir())
        .collect();
    // The partitions carry no security.sehash, so the device walks them.
    let device = device_restorecon_plan(&roots, false);
    let ours = rsguard_plan(&label, &roots);
    assert_eq!(
        ours, device,
        "rsguard and the device's restorecon disagree on {roots:?}"
    );
}

/// Names whose context is the same in AOSP's plat policy on API 29 and
/// 34. (`manager` is not: API 29 has no entry for it.)
#[test]
fn service_contexts_resolve_plat_names() {
    if !selinux_or_skip("service_contexts_resolve_plat_names") {
        return;
    }
    let services = ServiceContexts::open_default(ContextKind::Service).expect("service_contexts");
    assert_eq!(
        services.lookup("activity"),
        Some("u:object_r:activity_service:s0")
    );
    assert_eq!(
        services.lookup("rsguard.no.such.service"),
        Some("u:object_r:default_android_service:s0")
    );
    // `shell` may not read plat_hwservice_contexts; open_default then
    // loads only the readable files, as libselinux's handle does.
    let plat_hw = "/system/etc/selinux/plat_hwservice_contexts";
    if std::fs::File::open(plat_hw).is_err() {
        eprintln!("SKIP service_contexts_resolve_plat_names: {plat_hw} is not readable");
        return;
    }
    let hw = ServiceContexts::open_default(ContextKind::HwService).expect("hwservice_contexts");
    assert_eq!(
        hw.lookup("android.hidl.manager::IServiceManager"),
        Some("u:object_r:hidl_manager_hwservice:s0")
    );
}

/// rsguard relabels a mislabeled tree under /data/local/tmp, after
/// which the device's restorecon finds nothing to change; the second
/// run skips the tree by its `security.sehash`.
/// Directories under `root` down to `depth` levels below it, without
/// following symlinks.
fn dirs(root: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return;
    };
    if !meta.is_dir() {
        return;
    }
    out.push(root.to_owned());
    if depth == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        dirs(&entry.path(), depth - 1, out);
    }
}

/// rsguard's default sehash format is the device's libselinux's: every
/// `security.sehash` value found under `/data`, which init's
/// `restorecon --recursive` writes at boot, equals the digest rsguard
/// computes for that directory. `/data/local/tmp`, where the tests
/// run, is left out.
#[test]
fn sehash_matches_the_values_the_device_wrote() {
    use rsguard::restorecon::{SehashAlgorithm, SehashFormat};
    let test = "sehash_matches_the_values_the_device_wrote";
    if !selinux_or_skip(test) || !root_or_skip(test) {
        return;
    }
    let label = LabelFile::open_default().expect("open file_contexts");
    let mut candidates = Vec::new();
    dirs(Path::new("/data"), 3, &mut candidates);
    let mut compared = 0;
    let mut differ = Vec::new();
    for dir in candidates
        .iter()
        .filter(|d| !d.starts_with("/data/local/tmp"))
    {
        let mut buf = [0u8; 64];
        let Ok(n) = rustix::fs::lgetxattr(dir, "security.sehash", &mut buf) else {
            continue;
        };
        let Some(algorithm) = SehashAlgorithm::of_len(n) else {
            differ.push((dir.clone(), format!("{n}-byte value")));
            continue;
        };
        let ours = label
            .partial_match_digest(dir, SehashFormat::default().with_algorithm(algorithm))
            .expect("rsguard digest");
        compared += 1;
        if ours != buf[..n] {
            differ.push((dir.clone(), "differs".to_owned()));
        }
    }
    eprintln!(
        "{test}: {compared} values in {} directories, {} differ",
        candidates.len(),
        differ.len()
    );
    if compared == 0 {
        eprintln!("SKIP {test}: no security.sehash under /data");
        return;
    }
    assert!(differ.is_empty(), "{differ:?}");
}

/// Under the app data trees rsguard plans the same relabels as toybox
/// `restorecon -nRFv`, which takes package labels from
/// `seapp_contexts`: `skip_app_data`, on by default, leaves those paths
/// alone. Without it rsguard would replace them with `file_contexts`
/// labels.
#[test]
fn app_data_is_left_like_the_device() {
    let test = "app_data_is_left_like_the_device";
    if !selinux_or_skip(test) || !root_or_skip(test) {
        return;
    }
    let roots: Vec<&Path> = ["/data/data", "/data/user_de/0", "/data/misc/profiles"]
        .iter()
        .map(Path::new)
        .filter(|p| p.is_dir())
        .collect();
    let label = LabelFile::open_default().expect("open file_contexts");
    let device = device_restorecon_plan(&roots, true);

    let dry_run = || {
        label
            .restorecon(&roots)
            .dry_run(true)
            .use_digest(false)
            .verbose(true)
    };
    let (stats, lines) = support::logged(|| dry_run().run().expect("restorecon"));
    let ours: BTreeMap<PathBuf, String> = lines
        .iter()
        .filter_map(|line| {
            let rest = line.strip_prefix("Would relabel ")?;
            let (path, rest) = rest.split_once(" from ")?;
            let (_, to) = rest.split_once(" to ")?;
            Some((PathBuf::from(path), to.to_owned()))
        })
        .collect();
    eprintln!("{test}: {stats:?}");
    assert_eq!(ours, device, "rsguard and the device disagree on {roots:?}");
    assert_eq!(stats.errors, 0, "{stats:?}");

    let all = dry_run()
        .verbose(false)
        .skip_app_data(false)
        .run()
        .expect("restorecon");
    assert!(all.changed > stats.changed, "{all:?}");
}

#[test]
fn restorecon_relabels_like_the_device() {
    let test = "restorecon_relabels_like_the_device";
    if !selinux_or_skip(test) || !root_or_skip(test) {
        return;
    }
    let dir = support::target_tmpdir().join(format!("android_device-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("a/b")).unwrap();
    std::fs::write(dir.join("f"), b"").unwrap();
    std::fs::write(dir.join("a/b/g"), b"").unwrap();
    std::os::unix::fs::symlink("f", dir.join("l")).unwrap();
    let wrong = SecurityContext::parse_raw("u:object_r:system_file:s0").unwrap();
    for p in ["f", "a", "a/b/g"] {
        dir.join(p).as_path().set_label(&wrong).unwrap();
    }
    let label = LabelFile::open_default().expect("open file_contexts");
    // `a/b` keeps the spec's type with another range. The device writes
    // the whole spec context, where libselinux's type-only rule would
    // leave it.
    let b = dir.join("a/b");
    let mode = std::fs::symlink_metadata(&b).unwrap().mode();
    let spec_b = label.lookup(&b, mode).expect("spec of a/b").into_context();
    let other_range = spec_b.with_range("s0:c1").unwrap();
    let other_range = SecurityContext::parse_raw(other_range.raw()).expect("policy takes s0:c1");
    b.as_path().set_label(&other_range).unwrap();

    let before = device_restorecon_plan(&[&dir], false);
    assert_eq!(before.len(), 4, "device plan: {before:?}");
    assert_eq!(rsguard_plan(&label, &[&dir]), before);

    let stats = label.restorecon([&dir]).run().expect("restorecon");
    assert_eq!(stats.changed, 4, "{stats:?}");
    assert_eq!(stats.errors, 0, "{stats:?}");
    assert!(stats.digest_written >= 1, "{stats:?}");
    assert!(device_restorecon_plan(&[&dir], true).is_empty());

    let again = label.restorecon([&dir]).run().expect("restorecon");
    assert_eq!(again.digest_skipped_trees, 1, "{again:?}");
    assert_eq!(again.changed, 0, "{again:?}");

    // The device's restorecon takes the values rsguard wrote: it skips
    // the tree, leaving a wrong label below it.
    let f = dir.join("f");
    f.as_path().set_label(&wrong).unwrap();
    let out = device_restorecon("-nRv", &[&dir]);
    let skipping = format!("Skipping restorecon on directory({})", dir.display());
    assert!(out.contains(&skipping), "{out}");
    assert!(!out.contains("Relabeling"), "{out}");

    // rsguard takes the values the device wrote.
    let removed = label
        .sehash_entries(&dir)
        .recursive(true)
        .delete(rsguard::restorecon::SehashDelete::All)
        .run()
        .unwrap();
    assert_eq!(removed.len(), stats.digest_written as usize, "{removed:?}");
    let out = device_restorecon("-Rv", &[&dir]);
    assert!(out.contains("Relabeling"), "{out}");
    let entries = label.sehash_entries(&dir).recursive(true).run().unwrap();
    assert_eq!(entries.len(), removed.len(), "{entries:?}");
    assert!(entries.iter().all(|e| e.matches), "{entries:?}");
    f.as_path().set_label(&wrong).unwrap();
    let third = label.restorecon([&dir]).run().expect("restorecon");
    assert_eq!(
        (third.digest_skipped_trees, third.changed),
        (1, 0),
        "{third:?}"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}
