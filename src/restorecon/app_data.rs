// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! The Android paths `selinux_android_restorecon` does not label from
//! `file_contexts`: app data, which installd labels from
//! `seapp_contexts`, and the profile directories vold labels.
//!
//! Each rule follows `external/selinux/libselinux` of the release it is
//! named after: `is_app_data_path`, `pkgdir_selabel_lookup` and the
//! `FTS_D` case of `selinux_android_restorecon_common`.

/// What a walk does with a path [`Rules::classify`] picked out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppData {
    /// A package's data, or anything below it. AOSP takes its label
    /// from `seapp_contexts`; rsguard leaves it alone and does not
    /// descend into it.
    Package,
    /// A directory holding package directories (`/data/user/0`). It is
    /// labeled from `file_contexts` and not descended into.
    Container,
    /// `/data/misc/profiles/cur/<user>`: a directory that is walked but
    /// not labeled.
    ProfileDir,
}

/// The release whose app data rules a walk follows. Variants are
/// ordered by release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) enum Rules {
    /// Android 10 and 11: `/data/data`, `/data/user/<N>/<pkg>`,
    /// `/data/user_de/<N>/<pkg>` and their `/mnt/expand/<uuid>` forms,
    /// `<N>` being any run of digits.
    Android10,
    /// Android 12: also the profile directories.
    Android12,
    /// Android 13: also the SDK sandbox directories under `misc_ce` and
    /// `misc_de`. `/data/data` itself is walked.
    Android13,
    /// Android 14: `<N>` is read with `strtoul` and must be at most
    /// 1000.
    Android14,
    /// Android 15 and later: also `/data/storage_area/<N>/<pkg>`.
    ///
    /// `/data/data` is walked, as in a build without
    /// `RELEASE_SELINUX_DATA_DATA_IGNORE`. The API 36 emulator image is
    /// built with it and does not descend into `/data/data`; the labels
    /// are the same, since every path below it is a package path. Only
    /// a walk started at `/data/data` differs: AOSP writes no
    /// `security.sehash` on it.
    Android15,
}

impl Rules {
    /// The rules of a device with `ro.build.version.sdk` `api`; the
    /// latest when it is unknown. Releases before Android 10 (API 29)
    /// are taken as Android 10 without having been checked.
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub(crate) fn for_api(api: Option<u32>) -> Rules {
        match api {
            None => Rules::Android15,
            Some(..=30) => Rules::Android10,
            Some(31..=32) => Rules::Android12,
            Some(33) => Rules::Android13,
            Some(34) => Rules::Android14,
            Some(35..) => Rules::Android15,
        }
    }

    /// The rules of the running device on Android, the latest elsewhere.
    pub(crate) fn current() -> Rules {
        #[cfg(target_os = "android")]
        {
            Rules::for_api(super::system_property(c"ro.build.version.sdk").parse().ok())
        }
        #[cfg(not(target_os = "android"))]
        {
            Rules::Android15
        }
    }

    /// How the walk treats `path`, the path the policy is asked about.
    /// `ProfileDir` applies to directories only, `Container` only
    /// changes how directories are walked.
    pub(crate) fn classify(self, path: &[u8]) -> Option<AppData> {
        match self.app_data_path(path) {
            Some(true) => return Some(AppData::Package),
            Some(false) => return Some(AppData::Container),
            None => {}
        }
        // Before Android 13 the walk skips `/data/data` by name; later
        // `is_app_data_path` only matches below it.
        if self < Rules::Android13 && path == b"/data/data" {
            return Some(AppData::Container);
        }
        // fnmatch("/data/misc/profiles/cur/*", FNM_PATHNAME)
        if self >= Rules::Android12
            && path
                .strip_prefix(b"/data/misc/profiles/cur/")
                .is_some_and(|rest| !rest.contains(&b'/'))
        {
            return Some(AppData::ProfileDir);
        }
        None
    }

    /// `Some(true)` when `path` is a package path, `Some(false)` when it
    /// is an app data path without a package name (where
    /// `pkgdir_selabel_lookup` keeps the `file_contexts` label), `None`
    /// when it is not an app data path.
    fn app_data_path(self, path: &[u8]) -> Option<bool> {
        if let Some(rest) = path.strip_prefix(b"/data/data/") {
            return Some(!rest.is_empty());
        }
        let user_dirs: &[&[u8]] = if self >= Rules::Android15 {
            &[b"/data/user/", b"/data/user_de/", b"/data/storage_area/"]
        } else {
            &[b"/data/user/", b"/data/user_de/"]
        };
        for prefix in user_dirs {
            if let Some(rest) = path.strip_prefix(*prefix) {
                return Some(self.package_after(rest, b"/"));
            }
        }
        if let Some(volume) = expand_volume(path) {
            for dir in [&b"/user"[..], b"/user_de"] {
                if let Some(rest) = leading_dir(volume, dir) {
                    // AOSP steps over the `/` after `user`. For the
                    // directory itself it steps past the end of the
                    // string; that case is taken as having no package.
                    let found = rest
                        .strip_prefix(b"/")
                        .is_some_and(|rest| self.package_after(rest, b"/"));
                    return Some(found);
                }
            }
        }
        if self < Rules::Android13 {
            return None;
        }
        // `<misc>/*/sdksandbox` with FNM_LEADING_DIR, then the user id
        // is read from the start of `*`.
        let sandbox = |misc: &[u8]| {
            let (_, rest) = split_component(misc);
            leading_dir(rest, b"/sdksandbox")?;
            Some(self.package_after(misc, b"/sdksandbox/"))
        };
        for prefix in [&b"/data/misc_ce/"[..], b"/data/misc_de/"] {
            if let Some(misc) = path.strip_prefix(prefix) {
                if let Some(found) = sandbox(misc) {
                    return Some(found);
                }
            }
        }
        let volume = expand_volume(path)?;
        for dir in [&b"/misc_ce/"[..], b"/misc_de/"] {
            if let Some(misc) = volume.strip_prefix(dir) {
                if let Some(found) = sandbox(misc) {
                    return Some(found);
                }
            }
        }
        None
    }

    /// `rest` starts with a user id followed by `separator` and a
    /// non-empty package name.
    fn package_after(self, rest: &[u8], separator: &[u8]) -> bool {
        self.skip_user_id(rest)
            .and_then(|rest| rest.strip_prefix(separator))
            .is_some_and(|name| !name.is_empty())
    }

    /// `rest` after its leading user id, `None` when there is none.
    fn skip_user_id(self, rest: &[u8]) -> Option<&[u8]> {
        if self < Rules::Android14 {
            // `while (isdigit(*pathname)) pathname++;`: no digits is fine.
            let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
            return Some(&rest[n..]);
        }
        // `extract_userid`: `strtoul(.., 10)` must read a digit, not
        // overflow, and give at most 1000. A minus sign negates the value
        // as an unsigned number, so only `-0` stays in range. A value
        // that wraps back into range is not reproduced.
        let space = rest
            .iter()
            .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'))
            .count();
        let s = &rest[space..];
        let (negative, s) = match s.first() {
            Some(b'-') => (true, &s[1..]),
            Some(b'+') => (false, &s[1..]),
            _ => (false, s),
        };
        let n = s.iter().take_while(|b| b.is_ascii_digit()).count();
        if n == 0 {
            return None;
        }
        let value = s[..n].iter().try_fold(0u64, |v, &d| {
            v.checked_mul(10)?.checked_add(u64::from(d - b'0'))
        })?;
        (value <= 1000 && (!negative || value == 0)).then_some(&s[n..])
    }
}

/// What follows `/mnt/expand/<uuid>` in `path`. `<uuid>` is the fnmatch
/// pattern `????????-????-????-????-????????????` under
/// `FNM_PATHNAME`: 36 bytes other than `/`, with `-` at the dashes.
fn expand_volume(path: &[u8]) -> Option<&[u8]> {
    const DASHES: [usize; 4] = [8, 13, 18, 23];
    let rest = path.strip_prefix(b"/mnt/expand/")?;
    let (uuid, rest) = rest.split_at_checked(36)?;
    let valid = uuid.iter().enumerate().all(|(i, &b)| {
        if DASHES.contains(&i) {
            b == b'-'
        } else {
            b != b'/'
        }
    });
    valid.then_some(rest)
}

/// `rest` after `literal`, when `literal` ends at a component boundary
/// (`FNM_LEADING_DIR`). The result is empty or starts with `/`.
fn leading_dir<'p>(rest: &'p [u8], literal: &[u8]) -> Option<&'p [u8]> {
    let after = rest.strip_prefix(literal)?;
    (after.is_empty() || after[0] == b'/').then_some(after)
}

/// `rest` split before its first `/`.
fn split_component(rest: &[u8]) -> (&[u8], &[u8]) {
    let end = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    rest.split_at(end)
}

#[cfg(test)]
mod tests {
    use super::AppData::*;
    use super::*;

    const UUID: &str = "0123abcd-0000-1111-2222-333344445555";

    fn classify(rules: Rules, path: &str) -> Option<AppData> {
        rules.classify(path.as_bytes())
    }

    #[test]
    fn api_levels_pick_their_release() {
        assert_eq!(Rules::for_api(Some(28)), Rules::Android10);
        assert_eq!(Rules::for_api(Some(29)), Rules::Android10);
        assert_eq!(Rules::for_api(Some(30)), Rules::Android10);
        assert_eq!(Rules::for_api(Some(31)), Rules::Android12);
        assert_eq!(Rules::for_api(Some(32)), Rules::Android12);
        assert_eq!(Rules::for_api(Some(33)), Rules::Android13);
        assert_eq!(Rules::for_api(Some(34)), Rules::Android14);
        assert_eq!(Rules::for_api(Some(35)), Rules::Android15);
        assert_eq!(Rules::for_api(Some(36)), Rules::Android15);
        assert_eq!(Rules::for_api(None), Rules::Android15);
    }

    /// Paths every release treats alike.
    #[test]
    fn package_paths_of_every_release() {
        let expand_user = format!("/mnt/expand/{UUID}/user");
        let expand_user_de = format!("/mnt/expand/{UUID}/user_de");
        for rules in [
            Rules::Android10,
            Rules::Android12,
            Rules::Android13,
            Rules::Android14,
            Rules::Android15,
        ] {
            let cases: &[(&str, Option<AppData>)] = &[
                ("/data/data/com.a", Some(Package)),
                ("/data/data/com.a/files/x", Some(Package)),
                ("/data/datax", None),
                ("/data/datax/com.a", None),
                ("/data", None),
                ("/data/user", None),
                ("/data/user/0", Some(Container)),
                ("/data/user/0/com.a", Some(Package)),
                ("/data/user/0/com.a/cache", Some(Package)),
                ("/data/user/abc", Some(Container)),
                ("/data/user/abc/com.a", Some(Container)),
                ("/data/user_de/10", Some(Container)),
                ("/data/user_de/10/com.a", Some(Package)),
                ("/data/userx/0/com.a", None),
                (&expand_user, Some(Container)),
                (&format!("{expand_user}/0"), Some(Container)),
                (&format!("{expand_user}/0/com.a"), Some(Package)),
                (&format!("{expand_user_de}/0/com.a/x"), Some(Package)),
                (&format!("/mnt/expand/{UUID}/userx/0/com.a"), None),
                (&format!("/mnt/expand/{UUID}"), None),
                // Wrong length, a dash moved, and a `/` inside the uuid.
                (&format!("/mnt/expand/{}/user/0/com.a", &UUID[1..]), None),
                (
                    "/mnt/expand/0123abcd0-000-1111-2222-333344445555/user/0/com.a",
                    None,
                ),
                (
                    "/mnt/expand/0123/bcd-0000-1111-2222-333344445555/user/0/com.a",
                    None,
                ),
                ("/data/misc/profiles/cur", None),
                ("/data/system/packages.list", None),
            ];
            for (path, want) in cases {
                assert_eq!(classify(rules, path), *want, "{rules:?} {path}");
            }
        }
    }

    #[test]
    fn rules_that_differ_between_releases() {
        use Rules::*;
        let sdk_ce = "/data/misc_ce/0/sdksandbox/com.a";
        let expand_sdk = format!("/mnt/expand/{UUID}/misc_de/0/sdksandbox/com.a");
        // (path, Android10, Android12, Android13, Android14, Android15)
        let cases: &[(&str, [Option<AppData>; 5])] = &[
            (
                "/data/data",
                [Some(Container), Some(Container), None, None, None],
            ),
            (
                "/data/misc/profiles/cur/0",
                [
                    None,
                    Some(ProfileDir),
                    Some(ProfileDir),
                    Some(ProfileDir),
                    Some(ProfileDir),
                ],
            ),
            ("/data/misc/profiles/cur/0/com.a", [None; 5]),
            (
                "/data/user/1001/com.a",
                [
                    Some(Package),
                    Some(Package),
                    Some(Package),
                    Some(Container),
                    Some(Container),
                ],
            ),
            ("/data/user/1000/com.a", [Some(Package); 5]),
            (
                "/data/user/+0/com.a",
                [
                    Some(Container),
                    Some(Container),
                    Some(Container),
                    Some(Package),
                    Some(Package),
                ],
            ),
            (
                "/data/user/-0/com.a",
                [
                    Some(Container),
                    Some(Container),
                    Some(Container),
                    Some(Package),
                    Some(Package),
                ],
            ),
            ("/data/user/-1/com.a", [Some(Container); 5]),
            (
                "/data/user//com.a",
                [
                    Some(Package),
                    Some(Package),
                    Some(Package),
                    Some(Container),
                    Some(Container),
                ],
            ),
            (
                sdk_ce,
                [None, None, Some(Package), Some(Package), Some(Package)],
            ),
            (
                "/data/misc_de/0/sdksandbox/com.a/x",
                [None, None, Some(Package), Some(Package), Some(Package)],
            ),
            (
                "/data/misc_ce/0/sdksandbox",
                [
                    None,
                    None,
                    Some(Container),
                    Some(Container),
                    Some(Container),
                ],
            ),
            (
                "/data/misc_ce/x/sdksandbox/com.a",
                [
                    None,
                    None,
                    Some(Container),
                    Some(Container),
                    Some(Container),
                ],
            ),
            ("/data/misc_ce/0/sdksandboxx/com.a", [None; 5]),
            ("/data/misc_ce/0", [None; 5]),
            ("/data/misc_ce/0/other", [None; 5]),
            (
                &expand_sdk,
                [None, None, Some(Package), Some(Package), Some(Package)],
            ),
            (
                "/data/storage_area/0/com.a",
                [None, None, None, None, Some(Package)],
            ),
            (
                "/data/storage_area/0",
                [None, None, None, None, Some(Container)],
            ),
            ("/data/storage_area", [None; 5]),
        ];
        let releases = [Android10, Android12, Android13, Android14, Android15];
        for (path, wants) in cases {
            for (rules, want) in releases.iter().zip(wants) {
                assert_eq!(classify(*rules, path), *want, "{rules:?} {path}");
            }
        }
    }
}
