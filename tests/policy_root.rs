// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! A policy root other than the system's: `PolicyRoot::at` against
//! libselinux's `selinux_set_policy_root`, and an image relabeled with
//! the policy its own `etc/selinux/config` names.
//!
//! `selinux_set_policy_root` changes libselinux's process-wide root, so
//! only one test here calls it, and no other test of this binary uses
//! libselinux.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};

use rsguard::xattr::{SelinuxXattr, Symlink};
use rsguard::{LabelFile, PolicyRoot};

mod support;

/// A fresh directory under cargo's per-target temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = support::target_tmpdir()
            .join("policy_root")
            .join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write(path: &Path, data: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, data).unwrap();
}

/// Every path of `PolicyRoot::at(dir)` equals libselinux's after
/// `selinux_set_policy_root(dir)`, and so does the type.
#[test]
fn at_matches_selinux_set_policy_root() {
    let dir = Path::new("/srv/rsguard-policy-root/mls");
    let ours = PolicyRoot::at(dir).unwrap();
    selinux::policy::set_root_path(dir).expect("selinux_set_policy_root");
    let paths = ours.paths();
    let theirs: [(&Path, selinux::errors::Result<&Path>); 18] = [
        (paths.binary_policy(), selinux::policy::binary_policy_path()),
        (paths.contexts(), selinux::path::contexts()),
        (paths.file_context(), selinux::path::file_context()),
        (paths.home_dir_context(), selinux::path::home_dir_context()),
        (paths.default_context(), selinux::path::default_context()),
        (paths.user_contexts(), selinux::path::user_contexts()),
        (
            paths.fail_safe_context(),
            selinux::path::fail_safe_context(),
        ),
        (paths.default_type(), selinux::path::default_type_path()),
        (paths.media_context(), selinux::path::media_context()),
        (
            paths.customizable_types(),
            selinux::path::customizable_types(),
        ),
        (paths.users_conf(), selinux::path::users_conf()),
        (
            paths.file_context_local(),
            selinux::path::file_context_local(),
        ),
        (paths.securetty_types(), selinux::path::securetty_types()),
        (paths.x_context(), selinux::path::x_context()),
        (
            paths.file_context_subs(),
            selinux::path::file_context_subs(),
        ),
        (
            paths.file_context_subs_dist(),
            selinux::path::file_context_subs_dist(),
        ),
        (paths.sepgsql_context(), selinux::path::sepgsql_context()),
        (paths.systemd_contexts(), selinux::path::systemd_contexts()),
    ];
    for (ours, theirs) in theirs {
        assert_eq!(ours, theirs.expect("libselinux path"));
    }
    assert_eq!(ours.dir(), selinux::policy::root_path().unwrap());
    let their_type = selinux::policy::policy_type().unwrap();
    assert_eq!(ours.policy_type(), their_type.as_c_str().to_str().unwrap());
}

/// An image whose `etc/selinux/config` names the policy `img`. Its
/// `file_contexts` labels everything `etc_t` but `/skip`, which a
/// `.subs` line aliases `/alias` to.
fn image(scratch: &Scratch) -> PathBuf {
    let img = scratch.0.join("image");
    write(&img.join("etc/selinux/config"), "SELINUXTYPE=img\n");
    let files = img.join("etc/selinux/img/contexts/files");
    write(
        &files.join("file_contexts"),
        "/.*\tsystem_u:object_r:etc_t:s0\n/skip(/.*)?\t<<none>>\n",
    );
    write(&files.join("file_contexts.subs"), "/alias /skip\n");
    write(&img.join("a"), "");
    write(&img.join("skip/b"), "");
    write(&img.join("alias/c"), "");
    img
}

#[test]
fn an_image_is_relabeled_with_its_own_policy() {
    let scratch = Scratch::new("image");
    let img = image(&scratch);
    let root = PolicyRoot::under(&img);
    assert_eq!(root.policy_type(), "img");
    let label = LabelFile::builder().policy_root(&root).build().unwrap();
    assert_eq!(
        label.paths(),
        [img.join("etc/selinux/img/contexts/files/file_contexts")]
    );
    assert_eq!(
        label.lookup("/a", libc::S_IFREG).unwrap().raw(),
        "system_u:object_r:etc_t:s0"
    );
    assert!(label.lookup("/alias/c", libc::S_IFREG).is_err());

    // /a is relabeled; /skip, /skip/b, /alias and /alias/c have no spec.
    let stats = label
        .restorecon(["/a", "/skip", "/alias"])
        .alternative_root(&img)
        .policy_root(&root)
        .dry_run(true)
        .use_digest(false)
        .write_digest(false)
        .run()
        .unwrap();
    assert_eq!(
        (stats.examined, stats.changed, stats.skipped, stats.errors),
        (5, 1, 4, 0),
        "{stats:?}"
    );

    // rsrestorecon --root does the same from the image's config.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_rsrestorecon"))
        .args(["-Rn", "--root"])
        .arg(&img)
        .args(["/a", "/skip", "/alias"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(
        stdout.contains("examined=5 changed=1 skipped=4 errors=0"),
        "{stdout}"
    );
}

/// A file whose type the policy root's `customizable_types` lists keeps
/// it; the system's list is not consulted. Needs a readable label, so
/// it SKIPs on a host without SELinux.
#[test]
fn customizable_types_come_from_the_policy_root() {
    let scratch = Scratch::new("customizable");
    let img = scratch.0.join("image");
    write(&img.join("f"), "");
    let Ok(current) = Symlink(&img.join("f")).get_label() else {
        eprintln!("SKIP customizable_types_come_from_the_policy_root: no label to read");
        return;
    };
    let current_type = current.type_().unwrap().to_owned();
    let files = img.join("etc/selinux/targeted/contexts/files");
    // A spec that differs from the label; a dry run never writes it.
    write(
        &files.join("file_contexts"),
        "/f\tsystem_u:object_r:rsguard_spec_t:s0\n",
    );
    let root = PolicyRoot::under(&img);
    let label = LabelFile::builder().policy_root(&root).build().unwrap();
    let run = || {
        label
            .restorecon(["/f"])
            .alternative_root(&img)
            .policy_root(&root)
            .set_specfile_ctx(false)
            .dry_run(true)
            .run()
            .unwrap()
    };

    let customizable = img.join("etc/selinux/targeted/contexts/customizable_types");
    write(&customizable, &format!("{current_type}\n"));
    let kept = run();
    assert_eq!((kept.changed, kept.skipped), (0, 1), "{kept:?}");

    write(&customizable, "");
    let reset = run();
    assert_eq!((reset.changed, reset.skipped), (1, 0), "{reset:?}");
}

/// A policy root with one entry in each file the root's lookups read.
fn lookup_root(scratch: &Scratch) -> PathBuf {
    let root = scratch.0.join("etc/selinux/store");
    write(
        &root.join("seusers"),
        "alice:staff_u:s0\n__default__:user_u:s0\n",
    );
    write(&root.join("logins/alice"), "sshd:guest_u:s0\n");
    write(&root.join("contexts/default_type"), "staff_r:staff_t\n");
    write(
        &root.join("contexts/files/media"),
        "cdrom system_u:object_r:removable_device_t:s0\n",
    );
    write(&root.join("contexts/customizable_types"), "custom_t\n");
    write(&root.join("contexts/securetty_types"), "tty_device_t\n");
    write(&root.join("booleans.subs_dist"), "old_name new_name\n");
    write(
        &root.join("contexts/x_contexts"),
        "property WM_NAME system_u:object_r:x_wm_t:s0\n",
    );
    write(
        &root.join("contexts/sepgsql_contexts"),
        "db_table *.*.secret system_u:object_r:secret_table_t:s0\n",
    );
    write(&root.join("contexts/default_contexts"), "");
    write(
        &root.join("contexts/failsafe_context"),
        "unconfined_r:unconfined_t:s0-s0:c0.c1023\n",
    );
    root
}

/// Each lookup of a [`PolicyRoot`] reads that root's file. None of
/// these asks the kernel, so they run on every host.
#[test]
fn lookups_read_the_given_root() {
    use rsguard::object_contexts::{DbContexts, DbObjectKind, XContexts, XObjectKind};
    use rsguard::SecurityContext;
    let scratch = Scratch::new("lookups");
    let root = PolicyRoot::at(lookup_root(&scratch)).unwrap();

    assert_eq!(root.getseuserbyname("alice").unwrap().seuser, "staff_u");
    assert_eq!(root.getseuserbyname("bob").unwrap().seuser, "user_u");
    assert_eq!(
        root.getseuser("alice", Some("sshd")).unwrap().seuser,
        "guest_u"
    );
    assert_eq!(
        root.getseuser("alice", Some("login")).unwrap().seuser,
        "staff_u"
    );
    assert_eq!(
        root.default_type_for_role("staff_r").unwrap().as_deref(),
        Some("staff_t")
    );
    assert_eq!(
        root.context_for_media("cdrom").unwrap().unwrap().raw(),
        "system_u:object_r:removable_device_t:s0"
    );
    // A context without asking the kernel: a spec's.
    let ctx = |ty: &str| -> SecurityContext {
        LabelFile::from_bytes(format!("/a\tu:object_r:{ty}:s0\n").as_bytes())
            .unwrap()
            .lookup("/a", libc::S_IFREG)
            .unwrap()
            .into_context()
    };
    assert!(root.is_customizable(&ctx("custom_t")).unwrap());
    assert!(!root.is_customizable(&ctx("etc_t")).unwrap());
    assert!(root.check_securetty(&ctx("tty_device_t")).unwrap());
    assert!(!root.check_securetty(&ctx("etc_t")).unwrap());
    assert_eq!(root.boolean_sub("old_name"), "new_name");
    assert_eq!(root.boolean_sub("other"), "other");
    let x = XContexts::open_in(&root).unwrap();
    assert_eq!(
        x.lookup(XObjectKind::Property, "WM_NAME"),
        Some("system_u:object_r:x_wm_t:s0")
    );
    let db = DbContexts::open_in(&root).unwrap();
    assert_eq!(
        db.lookup(DbObjectKind::Table, "pg.public.secret"),
        Some("system_u:object_r:secret_table_t:s0")
    );
}

/// With the policy installed under `usr/lib/selinux` and nothing in
/// `etc/selinux` but the config, every lookup of `PolicyRoot::under`
/// reads the `usr/lib` file, as libselinux 3.12 opens it through
/// `selinux_policy_fopen`.
#[test]
fn lookups_find_the_files_in_usr_lib() {
    use rsguard::object_contexts::{DbContexts, DbObjectKind, XContexts, XObjectKind};
    let scratch = Scratch::new("usr-lib-lookups");
    let vendor = scratch.0.join("usr/lib/selinux");
    std::fs::create_dir_all(&vendor).unwrap();
    std::fs::rename(lookup_root(&scratch), vendor.join("store")).unwrap();
    write(&scratch.0.join("etc/selinux/config"), "SELINUXTYPE=store\n");
    let root = PolicyRoot::under(&scratch.0);
    assert_eq!(root.dir(), scratch.0.join("etc/selinux/store"));

    assert_eq!(root.getseuserbyname("alice").unwrap().seuser, "staff_u");
    assert_eq!(
        root.getseuser("alice", Some("sshd")).unwrap().seuser,
        "guest_u"
    );
    assert_eq!(
        root.default_type_for_role("staff_r").unwrap().as_deref(),
        Some("staff_t")
    );
    assert!(root.context_for_media("cdrom").unwrap().is_some());
    assert_eq!(root.boolean_sub("old_name"), "new_name");
    let x = XContexts::open_in(&root).unwrap();
    assert!(x.lookup(XObjectKind::Property, "WM_NAME").is_some());
    assert_eq!(
        x.path(),
        Some(vendor.join("store/contexts/x_contexts").as_path())
    );
    let db = DbContexts::open_in(&root).unwrap();
    assert!(db.lookup(DbObjectKind::Table, "pg.public.secret").is_some());
    // A root made by `at` searches nowhere else.
    let at = PolicyRoot::at(root.dir()).unwrap();
    assert!(XContexts::open_in(&at).is_err());
}

/// The default `file_contexts` inputs are found one by one: here the
/// base and `.subs_dist` ship under `usr/lib`, while the admin's `.local`
/// and `.subs` are in `etc`, as on a system that keeps its policy in
/// `/usr` (libselinux 3.12, 27280a14).
#[test]
fn file_contexts_inputs_are_found_root_by_root() {
    let scratch = Scratch::new("usr-lib-file-contexts");
    let etc = scratch.0.join("etc/selinux/img/contexts/files");
    let usr = scratch.0.join("usr/lib/selinux/img/contexts/files");
    write(&scratch.0.join("etc/selinux/config"), "SELINUXTYPE=img\n");
    write(
        &usr.join("file_contexts"),
        "/.*\tsystem_u:object_r:etc_t:s0\n/real(/.*)?\tsystem_u:object_r:real_t:s0\n",
    );
    write(&usr.join("file_contexts.subs_dist"), "/dist /real\n");
    write(
        &etc.join("file_contexts.local"),
        "/local\tsystem_u:object_r:local_t:s0\n",
    );
    write(&etc.join("file_contexts.subs"), "/admin /real\n");
    let root = PolicyRoot::under(&scratch.0);
    let label = LabelFile::builder().policy_root(&root).build().unwrap();
    assert_eq!(label.paths(), [usr.join("file_contexts")]);
    let ty = |key: &str| {
        let ctx = label.lookup(key, libc::S_IFREG).unwrap();
        ctx.raw().split(':').nth(2).unwrap().to_owned()
    };
    assert_eq!(ty("/a"), "etc_t");
    assert_eq!(ty("/local"), "local_t");
    assert_eq!(ty("/dist/x"), "real_t");
    assert_eq!(ty("/admin/x"), "real_t");

    // A base in etc wins over the one in usr/lib.
    write(
        &etc.join("file_contexts"),
        "/.*\tsystem_u:object_r:admin_t:s0\n",
    );
    let label = LabelFile::builder().policy_root(&root).build().unwrap();
    assert_eq!(label.paths(), [etc.join("file_contexts")]);
}

/// An overlay whose `stat` fails with something other than `EACCES`
/// (here `ELOOP`, a symlink to itself) is skipped: `open_file` gives
/// `ENOENT`, and only `ENOENT` from the load skips an overlay, as
/// libselinux's `status && errno != ENOENT` does.
#[test]
fn an_overlay_that_loops_is_skipped() {
    let scratch = Scratch::new("overlay-eloop");
    let fc = scratch.0.join("file_contexts");
    write(&fc, "/.*\tsystem_u:object_r:etc_t:s0\n");
    let local = scratch.0.join("file_contexts.local");
    std::os::unix::fs::symlink(&local, &local).unwrap();
    let label = LabelFile::open(&fc).unwrap();
    assert_eq!(label.num_specs(), 1);
}

/// Only files this process can read take part (libselinux 3.12,
/// a4509834): a newer `.bin` it may not read does not hide the text
/// next to it, and an unreadable base in `etc` passes to `usr/lib`.
#[test]
fn unreadable_file_contexts_are_passed_over() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        eprintln!("SKIP unreadable_file_contexts_are_passed_over: root reads any file");
        return;
    }
    let scratch = Scratch::new("unreadable-file-contexts");
    let unreadable =
        |p: &Path| std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o000)).unwrap();
    let etc = scratch.0.join("etc/selinux/targeted/contexts/files");
    let usr = scratch.0.join("usr/lib/selinux/targeted/contexts/files");
    write(
        &etc.join("file_contexts"),
        "/.*\tsystem_u:object_r:etc_t:s0\n",
    );
    write(&etc.join("file_contexts.bin"), "newer, and unreadable");
    unreadable(&etc.join("file_contexts.bin"));
    let root = PolicyRoot::under(&scratch.0);
    let label = LabelFile::builder().policy_root(&root).build().unwrap();
    assert_eq!(label.paths(), [etc.join("file_contexts")]);
    assert_eq!(label.num_specs(), 1);

    // With the text unreadable too, the base in usr/lib is loaded.
    write(
        &usr.join("file_contexts"),
        "/.*\tsystem_u:object_r:usr_t:s0\n",
    );
    unreadable(&etc.join("file_contexts"));
    let label = LabelFile::builder().policy_root(&root).build().unwrap();
    assert_eq!(label.paths(), [usr.join("file_contexts")]);

    // With no readable base anywhere, the load fails with EACCES.
    let eacces = |load: rsguard::Result<LabelFile>| match load {
        Ok(_) => panic!("loaded unreadable files"),
        Err(e) => assert!(e.to_string().contains("os error 13"), "{e}"),
    };
    unreadable(&usr.join("file_contexts"));
    eacces(LabelFile::builder().policy_root(&root).build());
    // A given path is not searched, and its unreadable files give EACCES.
    eacces(LabelFile::open(etc.join("file_contexts")));
}

/// `REQUIRESEUSERS` comes from the root's config: `under` reads it, so a
/// user no `seusers` line maps fails there.
#[test]
fn require_seusers_comes_from_the_sysroot() {
    let scratch = Scratch::new("require");
    write(
        &scratch.0.join("etc/selinux/config"),
        "SELINUXTYPE=store\nREQUIRESEUSERS=1\n",
    );
    let dir = lookup_root(&scratch);
    write(&dir.join("seusers"), "alice:staff_u:s0\n");
    let root = PolicyRoot::under(&scratch.0);
    assert!(root.require_seusers());
    assert_eq!(root.getseuserbyname("alice").unwrap().seuser, "staff_u");
    assert!(root.getseuserbyname("bob").is_err());
    // `at` reads no config, so the setting is off.
    let at = PolicyRoot::at(&dir).unwrap();
    assert_eq!(at.getseuserbyname("bob").unwrap().seuser, "bob");
}

/// The context lists read the root's `default_contexts` and
/// `failsafe_context`, and check the result against the running policy,
/// so this runs where SELinux is enabled and the targeted policy knows
/// `unconfined_u`.
#[test]
fn context_lists_read_the_given_root() {
    use rsguard::SecurityContext;
    if !rsguard::Selinux::is_enabled() {
        eprintln!("SKIP context_lists_read_the_given_root: SELinux is disabled");
        return;
    }
    let scratch = Scratch::new("lists");
    let root = PolicyRoot::at(lookup_root(&scratch)).unwrap();
    let from = SecurityContext::current().expect("current context");
    let failsafe = "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023";
    let Ok(list) = root.ordered_contexts_for_se_user(&from, "unconfined_u") else {
        eprintln!("SKIP context_lists_read_the_given_root: the policy rejects {failsafe}");
        return;
    };
    // Nothing in the root's empty default_contexts: the failsafe context.
    let raws: Vec<_> = list.iter().map(|c| c.raw().to_owned()).collect();
    assert_eq!(raws, [failsafe]);
    assert_eq!(
        root.default_for_se_user(&from, "unconfined_u")
            .unwrap()
            .raw(),
        failsafe
    );
    let with_level = root
        .default_for_se_user_with_level(&from, "unconfined_u", "s0")
        .unwrap();
    assert_eq!(
        with_level.raw(),
        "unconfined_u:unconfined_r:unconfined_t:s0"
    );
    assert!(root
        .default_for_se_user_with_role(&from, "unconfined_u", "staff_r")
        .is_err());
}
