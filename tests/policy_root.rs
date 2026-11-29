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
