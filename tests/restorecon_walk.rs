// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Walker behavior that does not depend on SELinux being enabled.
//!
//! Every run is `dry_run` with the sehash cache off, so the counters
//! depend only on which entries the walker reaches: a file without a
//! `security.selinux` xattr and a file whose label has a different
//! type both count as `changed`.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rsguard::restorecon::RestoreconStats;
use rsguard::LabelFile;

mod support;
use support::Scratch;

/// A mount point detached on drop, so a failed assertion leaves no
/// mount behind.
struct Unmount(PathBuf);

impl Drop for Unmount {
    fn drop(&mut self) {
        let _ = rustix::mount::unmount(&self.0, rustix::mount::UnmountFlags::DETACH);
    }
}

/// `true` after printing SKIP when the policy refuses to create a test
/// fixture: Android's `shell` domain may not make FIFOs or hard links
/// under /data/local/tmp. Any other error fails the test.
fn refused(test: &str, what: &str, result: std::io::Result<()>) -> bool {
    match result {
        Ok(()) => false,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!("SKIP {test}: creating {what}: {e}");
            true
        }
        Err(e) => panic!("creating {what}: {e}"),
    }
}

/// A policy with one spec matching every path.
fn match_all_policy(scratch: &Scratch) -> LabelFile {
    let fc = scratch.0.join("file_contexts");
    std::fs::write(&fc, "/.*\tsystem_u:object_r:etc_t:s0\n").expect("write file_contexts");
    LabelFile::open(&fc).expect("load file_contexts")
}

fn dry_run(label: &LabelFile, root: &Path) -> RestoreconStats {
    dry_run_threads(label, root, 1)
}

fn dry_run_threads(label: &LabelFile, root: &Path, threads: usize) -> RestoreconStats {
    label
        .restorecon([root])
        .dry_run(true)
        .use_digest(false)
        .write_digest(false)
        .threads(threads)
        .run()
        .expect("walk")
}

/// The counters that must not depend on the thread count.
fn counters(s: &RestoreconStats) -> [u64; 5] {
    [
        s.examined,
        s.changed,
        s.skipped,
        s.errors,
        s.skipped_no_entry,
    ]
}

#[test]
fn reaches_non_utf8_names_and_never_follows_symlinks() {
    let scratch = Scratch::new("names");
    let label = match_all_policy(&scratch);

    let outside = scratch.0.join("outside");
    std::fs::create_dir(&outside).unwrap();
    for name in ["x", "y", "z"] {
        std::fs::write(outside.join(name), b"").unwrap();
    }

    let root = scratch.0.join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("a"), b"").unwrap();
    std::fs::write(root.join(OsStr::from_bytes(b"\xff\xfe")), b"").unwrap();
    std::fs::create_dir(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/b"), b"").unwrap();
    std::os::unix::fs::symlink(".", root.join("loop")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("out")).unwrap();
    let fifo = rustix::fs::mknodat(
        rustix::fs::CWD,
        root.join("fifo"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    );
    if refused(
        "reaches_non_utf8_names_and_never_follows_symlinks",
        "a FIFO",
        fifo.map_err(Into::into),
    ) {
        return;
    }

    for threads in [1, 4] {
        let stats = dry_run_threads(&label, &root, threads);
        // root, a, \xff\xfe, sub, sub/b, loop, out, fifo. Following
        // either symlink would add entries; opening the FIFO for
        // reading would block the test.
        assert_eq!(stats.examined, 8, "threads={threads} {stats:?}");
        assert_eq!(stats.changed, 8, "threads={threads} {stats:?}");
        assert_eq!(stats.errors, 0, "threads={threads} {stats:?}");
        assert_eq!(stats.skipped, 0, "threads={threads} {stats:?}");
    }
}

/// A non-directory is looked up by its `d_type` when the walk does not
/// `fstat` it, and by `st_mode` when an option needs the `fstat`
/// (`skip_multilink`, `track_hardlinks`); specs for one file kind must
/// see the same kind either way.
#[test]
fn file_kind_specs_match_with_and_without_fstat() {
    let test = "file_kind_specs_match_with_and_without_fstat";
    let scratch = Scratch::new("kinds");
    let fc = scratch.0.join("file_contexts");
    std::fs::write(
        &fc,
        "/.*\t-d\tsystem_u:object_r:etc_t:s0\n\
         /.*\t-l\tsystem_u:object_r:etc_t:s0\n\
         /.*\t-p\tsystem_u:object_r:etc_t:s0\n",
    )
    .unwrap();
    let label = LabelFile::open(&fc).unwrap();

    let root = scratch.0.join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("file"), b"").unwrap();
    std::os::unix::fs::symlink("file", root.join("link")).unwrap();
    let fifo = rustix::fs::mknodat(
        rustix::fs::CWD,
        root.join("fifo"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    );
    if refused(test, "a FIFO", fifo.map_err(Into::into)) {
        return;
    }

    for threads in [1, 4] {
        for (skip_multilink, track_hardlinks) in [(false, false), (true, false), (false, true)] {
            let stats = label
                .restorecon([&root])
                .dry_run(true)
                .use_digest(false)
                .write_digest(false)
                .threads(threads)
                .skip_multilink(skip_multilink)
                .track_hardlinks(track_hardlinks)
                .run()
                .expect("walk");
            let case =
                format!("threads={threads} multilink={skip_multilink} hardlinks={track_hardlinks}");
            // root, link and fifo have a spec; file has none.
            assert_eq!(stats.examined, 4, "{case} {stats:?}");
            assert_eq!(stats.changed, 3, "{case} {stats:?}");
            assert_eq!(stats.skipped, 1, "{case} {stats:?}");
            assert_eq!(stats.errors, 0, "{case} {stats:?}");
        }
    }
}

/// A starting path is opened one component at a time, as libselinux's
/// `safe_open`: a symlink among its directories fails it with `ELOOP`,
/// a symlink as its last component is relabeled itself, and `realpath`
/// resolves the directories first.
#[test]
fn starting_paths_do_not_follow_directory_symlinks() {
    let scratch = Scratch::new("start");
    let label = match_all_policy(&scratch);
    let root = scratch.0.join("root");
    std::fs::create_dir_all(root.join("real")).unwrap();
    std::fs::write(root.join("real/f"), b"").unwrap();
    std::os::unix::fs::symlink("real", root.join("link")).unwrap();

    let run = |path: PathBuf| {
        label
            .restorecon([path])
            .dry_run(true)
            .use_digest(false)
            .write_digest(false)
    };
    let through = run(root.join("link/f")).run().unwrap();
    assert_eq!((through.examined, through.errors), (0, 1), "{through:?}");

    let resolved = run(root.join("link/f")).realpath(true).run().unwrap();
    assert_eq!(
        (resolved.examined, resolved.changed),
        (1, 1),
        "{resolved:?}"
    );

    // The symlink itself, not what it points to.
    let link = run(root.join("link")).run().unwrap();
    assert_eq!((link.examined, link.errors), (1, 0), "{link:?}");
    let link = run(root.join("link")).realpath(true).run().unwrap();
    assert_eq!((link.examined, link.errors), (1, 0), "{link:?}");

    // `..` resolves the whole path: root, real, real/f, link.
    let up = run(root.join("real/..")).realpath(true).run().unwrap();
    assert_eq!((up.examined, up.errors), (4, 0), "{up:?}");

    let missing = run(root.join("none/f"))
        .realpath(true)
        .ignore_no_entry(true)
        .run()
        .unwrap();
    assert_eq!(
        (missing.errors, missing.skipped_no_entry),
        (0, 1),
        "{missing:?}"
    );
}

/// Under an alternative root, `realpath` keeps the result inside it.
#[test]
fn realpath_stays_under_the_alternative_root() {
    let scratch = Scratch::new("altroot");
    let label = match_all_policy(&scratch);
    let image = scratch.0.join("image");
    std::fs::create_dir_all(image.join("real")).unwrap();
    std::fs::write(image.join("real/f"), b"").unwrap();
    std::os::unix::fs::symlink("real", image.join("link")).unwrap();
    std::fs::create_dir(scratch.0.join("host")).unwrap();
    std::fs::write(scratch.0.join("host/f"), b"").unwrap();
    std::os::unix::fs::symlink(scratch.0.join("host"), image.join("escape")).unwrap();

    let run = |path: &'static str| {
        label
            .restorecon([path])
            .alternative_root(&image)
            .dry_run(true)
            .use_digest(false)
            .write_digest(false)
    };
    assert_eq!(run("/link/f").run().unwrap().errors, 1);
    let inside = run("/link/f").realpath(true).run().unwrap();
    assert_eq!((inside.examined, inside.errors), (1, 0), "{inside:?}");
    assert_eq!(run("/escape/f").run().unwrap().errors, 1);
    let outside = run("/escape/f").realpath(true).run().unwrap();
    assert_eq!((outside.examined, outside.errors), (0, 1), "{outside:?}");
}

/// `skip_app_data` leaves package paths alone, labels a directory of
/// package directories without walking it, and walks a profile
/// directory without labeling it. Paths are matched without the
/// alternative root. On Android the device's release decides two of the
/// rules; elsewhere the latest release's rules apply.
#[test]
fn app_data_is_left_to_installd() {
    let scratch = Scratch::new("appdata");
    let label = match_all_policy(&scratch);
    let image = scratch.0.join("image");
    for dir in [
        "data/data/com.c",
        "data/user/0/com.a",
        "data/user_de/0",
        "data/misc/profiles/cur/0",
        "data/other",
    ] {
        std::fs::create_dir_all(image.join(dir)).unwrap();
    }
    for file in [
        "data/data/com.c/f",
        "data/data/stray",
        "data/user/0/com.a/f",
        "data/misc/profiles/cur/0/p",
        "data/other/f",
    ] {
        std::fs::write(image.join(file), b"").unwrap();
    }

    let api: u32 = if cfg!(target_os = "android") {
        let out = std::process::Command::new("/system/bin/getprop")
            .arg("ro.build.version.sdk")
            .output()
            .expect("getprop");
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
    } else {
        u32::MAX
    };
    // Android 12 added the profile rule; from Android 13 `/data/data` is
    // walked and the package paths below it skipped one by one.
    let profiles = u64::from(api >= 31);
    let below_data_data = if api >= 33 { 2 } else { 0 };

    let run = |path: &'static str, skip: bool, threads: usize| {
        label
            .restorecon([path])
            .alternative_root(&image)
            .skip_app_data(skip)
            .dry_run(true)
            .use_digest(false)
            .write_digest(false)
            .threads(threads)
            .run()
            .unwrap()
    };
    for threads in [1, 4] {
        // data, data/data, data/user, data/user/0, data/user_de,
        // data/user_de/0, data/misc, .../profiles, .../cur, .../cur/0,
        // .../cur/0/p, data/other, data/other/f.
        let on = run("/data", true, threads);
        assert_eq!(
            counters(&on),
            [13, 13 - profiles, profiles + below_data_data, 0, 0],
            "threads={threads} {on:?}"
        );
        // Every one of the 18 entries.
        let off = run("/data", false, threads);
        assert_eq!(
            counters(&off),
            [18, 18, 0, 0, 0],
            "threads={threads} {off:?}"
        );
    }

    let package = run("/data/user/0/com.a/f", true, 1);
    assert_eq!(counters(&package), [0, 0, 1, 0, 0], "{package:?}");
    let container = run("/data/user/0", true, 1);
    assert_eq!(counters(&container), [1, 1, 0, 0, 0], "{container:?}");
    let profile = run("/data/misc/profiles/cur/0", true, 1);
    assert_eq!(
        counters(&profile),
        [2, 2 - profiles, profiles, 0, 0],
        "{profile:?}"
    );
    // Not recursive: the profile directory is labeled, as in AOSP.
    let single = label
        .restorecon(["/data/misc/profiles/cur/0"])
        .alternative_root(&image)
        .skip_app_data(true)
        .recursive(false)
        .dry_run(true)
        .run()
        .unwrap();
    assert_eq!(counters(&single), [1, 1, 0, 0, 0], "{single:?}");
}

/// A directory reached again below itself through a bind mount is left
/// alone with a warning, as libselinux 3.12 does. Needs `mount`, so it
/// runs as root (the VM's root stage, Android with `adb root`).
#[test]
fn bind_mount_cycles_are_skipped() {
    let scratch = Scratch::new("cycle");
    let label = match_all_policy(&scratch);
    let root = scratch.0.join("root");
    let looped = root.join("a/b/loop");
    std::fs::create_dir_all(&looped).unwrap();
    std::fs::write(root.join("a/f"), b"").unwrap();

    if let Err(e) = rustix::mount::mount_bind(root.join("a"), &looped) {
        eprintln!("SKIP bind_mount_cycles_are_skipped: mount: {e}");
        return;
    }
    let _unmount = Unmount(looped.clone());

    for threads in [1, 4] {
        let stats = dry_run_threads(&label, &root, threads);
        // root, a, a/f, a/b; a/b/loop is `a` again and is skipped.
        assert_eq!(stats.examined, 4, "threads={threads} {stats:?}");
        assert_eq!(stats.skipped, 1, "threads={threads} {stats:?}");
        assert_eq!(stats.errors, 0, "threads={threads} {stats:?}");
    }
}

/// On a read-only mount, a label that cannot be written is skipped with
/// an info line rather than counted as an error, as libselinux 3.11
/// does (fd411d50). `setxattr` checks the mount before any LSM, so this
/// holds without SELinux too. Needs `mount`, so it runs as root or in
/// `unshare -rm`.
#[test]
fn read_only_mount_is_skipped() {
    let scratch = Scratch::new("erofs");
    let label = match_all_policy(&scratch);
    let root = scratch.0.join("ro");
    std::fs::create_dir_all(root.join("d")).unwrap();
    std::fs::write(root.join("f"), b"").unwrap();
    std::fs::write(root.join("d/g"), b"").unwrap();

    if let Err(e) = rustix::mount::mount_bind(&root, &root) {
        eprintln!("SKIP read_only_mount_is_skipped: mount: {e}");
        return;
    }
    let _unmount = Unmount(root.clone());
    rustix::mount::mount_remount(
        &root,
        rustix::mount::MountFlags::BIND | rustix::mount::MountFlags::RDONLY,
        "",
    )
    .expect("remount read-only");

    for threads in [1, 4] {
        let stats = label
            .restorecon([&root])
            .use_digest(false)
            .write_digest(false)
            .skip_non_seclabel(false)
            .threads(threads)
            .run()
            .expect("walk");
        // ro, d, d/g, f: every label differs from etc_t or is missing.
        assert_eq!(
            (stats.examined, stats.changed, stats.skipped, stats.errors),
            (4, 0, 4, 0),
            "threads={threads} {stats:?}"
        );
    }
}

/// A wide, nested tree gives several workers entries to race over; the
/// counters must come out the same for every thread count, `0` (one
/// per CPU) included.
#[test]
fn parallel_walks_count_like_a_sequential_walk() {
    let scratch = Scratch::new("wide");
    let label = match_all_policy(&scratch);
    let root = scratch.0.join("root");
    for d in 0..24 {
        let dir = root.join(format!("d{d}"));
        std::fs::create_dir_all(dir.join("inner/leaf")).unwrap();
        for f in 0..20 {
            std::fs::write(dir.join(format!("f{f}")), b"").unwrap();
        }
        std::fs::write(dir.join("inner/leaf/x"), b"").unwrap();
        std::os::unix::fs::symlink("..", dir.join("inner/up")).unwrap();
    }
    std::fs::create_dir_all(root.join("excluded/deep")).unwrap();

    let run = |threads| {
        label
            .restorecon([&root])
            .dry_run(true)
            .use_digest(false)
            .write_digest(false)
            .exclude(root.join("excluded"))
            .threads(threads)
            .run()
            .expect("walk")
    };
    let sequential = run(1);
    // root + 24 * (dir, 20 files, inner, leaf, x, up).
    assert_eq!(sequential.examined, 1 + 24 * 25, "{sequential:?}");
    assert_eq!(sequential.skipped, 1, "{sequential:?}");
    for threads in [2, 8, 0] {
        let parallel = run(threads);
        assert_eq!(
            counters(&parallel),
            counters(&sequential),
            "threads={threads}: {parallel:?} vs {sequential:?}"
        );
    }
}

#[test]
fn walks_deeper_than_the_old_recursion_cap() {
    const DEPTH: usize = 1100;
    let (soft, hard) = {
        let lim = rustix::process::getrlimit(rustix::process::Resource::Nofile);
        (lim.current, lim.maximum)
    };
    let want = (DEPTH as u64) + 64;
    if soft.is_some_and(|s| s < want) {
        if hard.is_some_and(|h| h < want) {
            eprintln!("skip: RLIMIT_NOFILE hard limit {hard:?} is below {want}");
            return;
        }
        rustix::process::setrlimit(
            rustix::process::Resource::Nofile,
            rustix::process::Rlimit {
                current: Some(want),
                maximum: hard,
            },
        )
        .expect("raise RLIMIT_NOFILE");
    }

    let scratch = Scratch::new("deep");
    let label = match_all_policy(&scratch);
    let root = scratch.0.join("root");
    let mut leaf = root.clone();
    for _ in 0..DEPTH {
        leaf.push("d");
    }
    std::fs::create_dir_all(&leaf).expect("create deep tree");

    for threads in [1, 4] {
        let stats = dry_run_threads(&label, &root, threads);
        assert_eq!(
            stats.examined,
            DEPTH as u64 + 1,
            "threads={threads} {stats:?}"
        );
        assert_eq!(stats.errors, 0, "threads={threads} {stats:?}");
    }
}

#[test]
fn missing_root_honours_ignore_no_entry() {
    let scratch = Scratch::new("missing");
    let label = match_all_policy(&scratch);
    let gone = scratch.0.join("gone");

    let stats = dry_run(&label, &gone);
    assert_eq!(stats.errors, 1, "{stats:?}");

    let stats = label
        .restorecon([&gone])
        .dry_run(true)
        .ignore_no_entry(true)
        .run()
        .expect("walk");
    assert_eq!(stats.errors, 0, "{stats:?}");
    assert_eq!(stats.skipped_no_entry, 1, "{stats:?}");

    for threads in [1, 4] {
        let err = label
            .restorecon([&gone])
            .dry_run(true)
            .abort_on_error(true)
            .threads(threads)
            .run();
        assert!(err.is_err(), "threads={threads}");
    }
}

/// Under `abort_on_error` a parallel walk stops at the first error and
/// returns it, like a sequential one. The unreadable directory is the
/// error; `0o000` does not stop root, so the test needs a non-root user.
#[test]
fn abort_on_error_stops_a_parallel_walk() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skip: root can read a 0o000 directory");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new("abort");
    let label = match_all_policy(&scratch);
    let root = scratch.0.join("root");
    for d in 0..8 {
        std::fs::create_dir_all(root.join(format!("d{d}"))).unwrap();
    }
    let locked = root.join("d3");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

    for threads in [1, 4] {
        let counted = dry_run_threads(&label, &root, threads);
        assert_eq!(counted.errors, 1, "threads={threads} {counted:?}");
        // The directory itself is still relabeled.
        assert_eq!(counted.examined, 9, "threads={threads} {counted:?}");

        let aborted = label
            .restorecon([&root])
            .dry_run(true)
            .abort_on_error(true)
            .threads(threads)
            .run();
        assert!(aborted.is_err(), "threads={threads}");
    }
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn excludes_and_non_recursive_runs() {
    let scratch = Scratch::new("opts");
    let label = match_all_policy(&scratch);
    let root = scratch.0.join("root");
    std::fs::create_dir_all(root.join("keep")).unwrap();
    std::fs::create_dir_all(root.join("skip/inner")).unwrap();

    let stats = label
        .restorecon([&root])
        .dry_run(true)
        .use_digest(false)
        .write_digest(false)
        .exclude(root.join("skip"))
        .run()
        .unwrap();
    // root, keep; `skip` is counted as skipped and not entered.
    assert_eq!(stats.examined, 2, "{stats:?}");
    assert_eq!(stats.skipped, 1, "{stats:?}");

    let stats = label
        .restorecon([&root])
        .dry_run(true)
        .recursive(false)
        .run()
        .unwrap();
    assert_eq!(stats.examined, 1, "{stats:?}");
}

/// A lookup that fails for another reason than "no spec" is the entry's
/// error, as in libselinux's `restorecon_sb`: here a regex spec that
/// cannot be compiled (`EINVAL`), which the lookups reach before `/.*`.
/// The scratch path is deeper than the spec tree's three levels, so the
/// spec sits in a node above `root` and both entries meet it.
#[test]
fn a_failed_lookup_is_an_error_not_a_skip() {
    let scratch = Scratch::new("lookup-error");
    let root = scratch.0.join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("f"), b"").unwrap();
    let fc = scratch.0.join("file_contexts");
    let text = format!(
        "/.*\tsystem_u:object_r:etc_t:s0\n{}/.*)|(/q\tsystem_u:object_r:bin_t:s0\n",
        root.display()
    );
    std::fs::write(&fc, text).unwrap();
    let label = LabelFile::open(&fc).unwrap();
    let err = label
        .lookup(root.join("f"), 0)
        .expect_err("the lookup fails");
    assert_eq!(err.errno(), Some(rustix::io::Errno::INVAL), "{err}");

    let stats = dry_run(&label, &root);
    assert_eq!(stats.examined, 2, "{stats:?}");
    assert_eq!(stats.errors, 2, "{stats:?}");
    assert_eq!(stats.changed + stats.skipped, 0, "{stats:?}");
}

/// Two inodes with two links each. The links of `x` get different
/// contexts, so exactly one of them conflicts, whichever `readdir`
/// returns first; the links of `y` agree.
#[test]
fn hardlinks_take_the_first_path_and_report_conflicts() {
    let scratch = Scratch::new("hardlinks");
    let root = scratch.0.join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("x0"), b"").unwrap();
    if refused(
        "hardlinks_take_the_first_path_and_report_conflicts",
        "a hard link",
        std::fs::hard_link(root.join("x0"), root.join("x1")),
    ) {
        return;
    }
    std::fs::write(root.join("y0"), b"").unwrap();
    std::fs::hard_link(root.join("y0"), root.join("y1")).unwrap();
    let fc = scratch.0.join("file_contexts");
    std::fs::write(
        &fc,
        format!(
            "/.*\tsystem_u:object_r:etc_t:s0\n{}/x1\tsystem_u:object_r:bin_t:s0\n",
            root.display()
        ),
    )
    .unwrap();
    let label = LabelFile::open(&fc).unwrap();

    for threads in [1, 4] {
        let run = || {
            label
                .restorecon([&root])
                .dry_run(true)
                .use_digest(false)
                .write_digest(false)
                .threads(threads)
        };
        let untracked = run().run().unwrap();
        assert_eq!(untracked.examined, 5, "threads={threads} {untracked:?}");
        assert_eq!(untracked.changed, 5, "threads={threads} {untracked:?}");
        assert_eq!(untracked.hardlink_conflicts, 0);

        let tracked = run().track_hardlinks(true).run().unwrap();
        // root and the first link of each inode; the second links are
        // skipped.
        assert_eq!(tracked.changed, 3, "threads={threads} {tracked:?}");
        assert_eq!(tracked.skipped, 2, "threads={threads} {tracked:?}");
        assert_eq!(
            tracked.hardlink_conflicts, 1,
            "threads={threads} {tracked:?}"
        );
        assert_eq!(tracked.errors, 0, "threads={threads} {tracked:?}");

        let strict = run()
            .track_hardlinks(true)
            .conflict_error(true)
            .run()
            .unwrap();
        assert_eq!(strict.changed, 3, "threads={threads} {strict:?}");
        assert_eq!(strict.skipped, 1, "threads={threads} {strict:?}");
        assert_eq!(strict.hardlink_conflicts, 1, "threads={threads} {strict:?}");
        assert_eq!(strict.errors, 1, "threads={threads} {strict:?}");

        let aborted = run()
            .track_hardlinks(true)
            .conflict_error(true)
            .abort_on_error(true)
            .run();
        assert!(
            matches!(aborted, Err(rsguard::Error::HardlinkConflict { .. })),
            "threads={threads} {aborted:?}"
        );
    }
}

/// `skip_multilink` leaves files with several hard links alone, before
/// their spec is looked up, and never a directory.
#[test]
fn skip_multilink_leaves_hard_linked_files_alone() {
    let scratch = Scratch::new("multilink");
    let root = scratch.0.join("root");
    std::fs::create_dir_all(root.join("d")).unwrap();
    std::fs::write(root.join("x0"), b"").unwrap();
    if refused(
        "skip_multilink_leaves_hard_linked_files_alone",
        "a hard link",
        std::fs::hard_link(root.join("x0"), root.join("x1")),
    ) {
        return;
    }
    std::fs::write(root.join("s"), b"").unwrap();
    // x1's spec disagrees with x0's, which track_hardlinks would report.
    let fc = scratch.0.join("file_contexts");
    std::fs::write(
        &fc,
        format!(
            "/.*\tsystem_u:object_r:etc_t:s0\n{}/x1\tsystem_u:object_r:bin_t:s0\n",
            root.display()
        ),
    )
    .unwrap();
    let label = LabelFile::open(&fc).unwrap();

    for threads in [1, 4] {
        let run = |path: &Path| {
            label
                .restorecon([path.to_path_buf()])
                .dry_run(true)
                .use_digest(false)
                .write_digest(false)
                .threads(threads)
        };
        let all = run(&root).run().unwrap();
        assert_eq!(all.changed, 5, "threads={threads} {all:?}");

        // root, d and s are relabeled; x0 and x1 are skipped.
        let skipped = run(&root).skip_multilink(true).run().unwrap();
        assert_eq!(skipped.examined, 5, "threads={threads} {skipped:?}");
        assert_eq!(skipped.changed, 3, "threads={threads} {skipped:?}");
        assert_eq!(skipped.skipped, 2, "threads={threads} {skipped:?}");
        assert_eq!(skipped.errors, 0, "threads={threads} {skipped:?}");

        let tracked = run(&root)
            .skip_multilink(true)
            .track_hardlinks(true)
            .conflict_error(true)
            .run()
            .unwrap();
        assert_eq!(
            tracked.hardlink_conflicts, 0,
            "threads={threads} {tracked:?}"
        );
        assert_eq!(tracked.errors, 0, "threads={threads} {tracked:?}");
        assert_eq!(counters(&tracked), counters(&skipped), "threads={threads}");

        // A starting path is checked too.
        let file = run(&root.join("x0")).skip_multilink(true).run().unwrap();
        assert_eq!(
            (file.changed, file.skipped),
            (0, 1),
            "threads={threads} {file:?}"
        );
    }
}

#[test]
fn progress_reports_every_nth_matched_entry() {
    let scratch = Scratch::new("progress");
    let label = match_all_policy(&scratch);
    let root = scratch.0.join("root");
    std::fs::create_dir(&root).unwrap();
    for f in 0..10 {
        std::fs::write(root.join(format!("f{f}")), b"").unwrap();
    }

    for threads in [1, 4] {
        let seen = std::sync::Mutex::new(Vec::new());
        let report = |n: u64| seen.lock().unwrap().push(n);
        let stats = label
            .restorecon([&root])
            .dry_run(true)
            .use_digest(false)
            .write_digest(false)
            .threads(threads)
            .progress(3, &report)
            .run()
            .unwrap();
        assert_eq!(stats.examined, 11);
        let mut seen = seen.into_inner().unwrap();
        seen.sort_unstable();
        assert_eq!(seen, [3, 6, 9], "threads={threads}");
    }
}

/// Without a `security.sehash` anywhere, a scan finds nothing; a
/// missing path is not an error, as in libselinux. Writing the xattr
/// needs `CAP_SYS_ADMIN`, so the populated case is in
/// `diff_libselinux.rs`.
#[test]
fn sehash_scan_of_an_unmarked_tree_is_empty() {
    let scratch = Scratch::new("sehash-scan");
    let label = match_all_policy(&scratch);
    let root = scratch.0.join("root");
    std::fs::create_dir_all(root.join("a/b")).unwrap();

    for recursive in [false, true] {
        let entries = label
            .sehash_entries(&root)
            .recursive(recursive)
            .run()
            .unwrap();
        assert!(entries.is_empty(), "{entries:?}");
    }
    let entries = label
        .sehash_entries(scratch.0.join("gone"))
        .recursive(true)
        .run()
        .unwrap();
    assert!(entries.is_empty());
}
