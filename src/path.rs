// Copyright 2024 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Filesystem paths for SELinux's configuration directory.
//!
//! [`SelinuxPaths`] holds the paths below a [`PolicyRoot`]:
//! [`PolicyRoot::paths`], or [`Selinux::paths()`](crate::Selinux::paths)
//! for the system's root. Every accessor is infallible and returns
//! `&Path`; none of them reads the file.
//!
//! Mirrors libselinux's `selinux_*_path` family in `selinux_config.c`.

use std::path::Path;

pub use crate::config::PolicyRoot;
use crate::config::*;
use crate::init::Selinux;

/// The paths of the configuration files below a [`PolicyRoot`].
///
/// ```no_run
/// use rsguard::PolicyRoot;
///
/// let fc = PolicyRoot::system().paths().file_context();
/// println!("file_contexts lives at {}", fc.display());
/// ```
#[derive(Debug, Clone, Copy)]
pub struct SelinuxPaths<'a> {
    config: &'a PolicyRoot,
}

impl<'a> SelinuxPaths<'a> {
    pub(crate) fn from_config(config: &'a PolicyRoot) -> Self {
        Self { config }
    }

    fn at(&self, idx: FilePathIndex) -> &'a Path {
        self.config.path(idx)
    }

    pub fn binary_policy(&self) -> &'a Path {
        self.at(FilePathIndex::Binpolicy)
    }
    pub fn contexts(&self) -> &'a Path {
        self.at(FilePathIndex::ContextsDir)
    }
    pub fn file_context(&self) -> &'a Path {
        self.at(FilePathIndex::FileContexts)
    }
    pub fn home_dir_context(&self) -> &'a Path {
        self.at(FilePathIndex::HomedirContexts)
    }
    pub fn default_context(&self) -> &'a Path {
        self.at(FilePathIndex::DefaultContexts)
    }
    pub fn user_contexts(&self) -> &'a Path {
        self.at(FilePathIndex::UserContexts)
    }
    pub fn fail_safe_context(&self) -> &'a Path {
        self.at(FilePathIndex::FailsafeContext)
    }
    pub fn default_type(&self) -> &'a Path {
        self.at(FilePathIndex::DefaultType)
    }
    pub fn media_context(&self) -> &'a Path {
        self.at(FilePathIndex::MediaContexts)
    }
    pub fn removable_context(&self) -> &'a Path {
        self.at(FilePathIndex::RemovableContext)
    }
    pub fn customizable_types(&self) -> &'a Path {
        self.at(FilePathIndex::CustomizableTypes)
    }
    pub fn users_conf(&self) -> &'a Path {
        self.at(FilePathIndex::Seusers)
    }
    pub fn translations(&self) -> &'a Path {
        self.at(FilePathIndex::Translations)
    }
    pub fn netfilter_context(&self) -> &'a Path {
        self.at(FilePathIndex::NetfilterContexts)
    }
    pub fn file_context_homedir(&self) -> &'a Path {
        self.at(FilePathIndex::FileContextsHomedir)
    }
    pub fn file_context_local(&self) -> &'a Path {
        self.at(FilePathIndex::FileContextsLocal)
    }
    pub fn securetty_types(&self) -> &'a Path {
        self.at(FilePathIndex::SecurettyTypes)
    }
    pub fn x_context(&self) -> &'a Path {
        self.at(FilePathIndex::XContexts)
    }
    pub fn colors(&self) -> &'a Path {
        self.at(FilePathIndex::Colors)
    }
    pub fn virtual_domain_context(&self) -> &'a Path {
        self.at(FilePathIndex::VirtualDomain)
    }
    pub fn virtual_image_context(&self) -> &'a Path {
        self.at(FilePathIndex::VirtualImage)
    }
    pub fn lxc_contexts(&self) -> &'a Path {
        self.at(FilePathIndex::LxcContexts)
    }
    pub fn openrc_contexts(&self) -> &'a Path {
        self.at(FilePathIndex::OpenrcContexts)
    }
    pub fn openssh_contexts(&self) -> &'a Path {
        self.at(FilePathIndex::OpensshContexts)
    }
    pub fn snapperd_contexts(&self) -> &'a Path {
        self.at(FilePathIndex::SnapperdContexts)
    }
    pub fn systemd_contexts(&self) -> &'a Path {
        self.at(FilePathIndex::SystemdContexts)
    }
    pub fn file_context_subs(&self) -> &'a Path {
        self.at(FilePathIndex::FileContextSubs)
    }
    pub fn sepgsql_context(&self) -> &'a Path {
        self.at(FilePathIndex::SepgsqlContexts)
    }
    pub fn file_context_subs_dist(&self) -> &'a Path {
        self.at(FilePathIndex::FileContextSubsDist)
    }
    pub fn booleans_subs(&self) -> &'a Path {
        self.at(FilePathIndex::BooleanSubs)
    }
}

impl Selinux {
    /// The paths of [`PolicyRoot::system`], the root
    /// `/etc/selinux/config` names. See [`SelinuxPaths`].
    pub fn paths(&self) -> SelinuxPaths<'static> {
        PolicyRoot::system().paths()
    }
}

// libselinux parity tests: compare against the `selinux` dev-dep, which
// is a `cfg(target_os = "linux")` dependency, so this module can only
// compile on Linux (not Android — there is no `selinux` crate there).
#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::*;

    /// Compare every rsguard path against the dev-dep `selinux` crate's
    /// equivalent. Skips cleanly when either side returns Err (e.g. no
    /// SELinux installed on the host).
    #[test]
    fn test_file_paths() {
        let Ok(selinux) = Selinux::as_self() else {
            return;
        };
        let paths = selinux.paths();

        macro_rules! cmp {
            ($ours:expr, $theirs:expr) => {
                match $theirs {
                    Ok(b) => assert_eq!($ours, b),
                    Err(e) => {
                        log::warn!("we have {} but selinux crate errs: {}", $ours.display(), e);
                    }
                }
            };
        }

        cmp!(paths.binary_policy(), selinux::policy::binary_policy_path());
        cmp!(paths.contexts(), selinux::path::contexts());
        cmp!(paths.file_context(), selinux::path::file_context());
        cmp!(paths.home_dir_context(), selinux::path::home_dir_context());
        cmp!(paths.default_context(), selinux::path::default_context());
        cmp!(paths.user_contexts(), selinux::path::user_contexts());
        cmp!(
            paths.fail_safe_context(),
            selinux::path::fail_safe_context()
        );
        cmp!(paths.default_type(), selinux::path::default_type_path());
        cmp!(paths.media_context(), selinux::path::media_context());
        cmp!(
            paths.removable_context(),
            selinux::path::removable_context()
        );
        cmp!(
            paths.customizable_types(),
            selinux::path::customizable_types()
        );
        cmp!(paths.users_conf(), selinux::path::users_conf());
        cmp!(paths.translations(), selinux::path::translations());
        cmp!(
            paths.netfilter_context(),
            selinux::path::netfilter_context()
        );
        cmp!(
            paths.file_context_homedir(),
            selinux::path::file_context_homedir()
        );
        cmp!(
            paths.file_context_local(),
            selinux::path::file_context_local()
        );
        cmp!(paths.securetty_types(), selinux::path::securetty_types());
        cmp!(paths.x_context(), selinux::path::x_context());
        cmp!(paths.colors(), selinux::path::colors());
        cmp!(
            paths.virtual_domain_context(),
            selinux::path::virtual_domain_context()
        );
        cmp!(
            paths.virtual_image_context(),
            selinux::path::virtual_image_context()
        );
        cmp!(paths.lxc_contexts(), selinux::path::lxc_contexts());
        cmp!(paths.openrc_contexts(), selinux::path::openrc_contexts());
        cmp!(paths.openssh_contexts(), selinux::path::openssh_contexts());
        cmp!(
            paths.snapperd_contexts(),
            selinux::path::snapperd_contexts()
        );
        cmp!(paths.systemd_contexts(), selinux::path::systemd_contexts());
        cmp!(
            paths.file_context_subs(),
            selinux::path::file_context_subs()
        );
        cmp!(paths.sepgsql_context(), selinux::path::sepgsql_context());
        cmp!(
            paths.file_context_subs_dist(),
            selinux::path::file_context_subs_dist()
        );
        cmp!(paths.booleans_subs(), selinux::path::booleans_subs());
    }
}
