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
/// In the accessor docs, `<dir>` stands for [`PolicyRoot::dir`]. Each
/// accessor names the libselinux function that returns the same path.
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

    /// `<dir>/policy/policy`, the binary policy without its
    /// `.<version>` suffix (`selinux_binary_policy_path`).
    pub fn binary_policy(&self) -> &'a Path {
        self.at(FilePathIndex::Binpolicy)
    }
    /// `<dir>/contexts`, the contexts directory
    /// (`selinux_contexts_path`).
    pub fn contexts(&self) -> &'a Path {
        self.at(FilePathIndex::ContextsDir)
    }
    /// `<dir>/contexts/files/file_contexts`
    /// (`selinux_file_context_path`).
    pub fn file_context(&self) -> &'a Path {
        self.at(FilePathIndex::FileContexts)
    }
    /// `<dir>/contexts/files/homedir_template`
    /// (`selinux_homedir_context_path`).
    pub fn home_dir_context(&self) -> &'a Path {
        self.at(FilePathIndex::HomedirContexts)
    }
    /// `<dir>/contexts/default_contexts`
    /// (`selinux_default_context_path`).
    pub fn default_context(&self) -> &'a Path {
        self.at(FilePathIndex::DefaultContexts)
    }
    /// `<dir>/contexts/users`, the directory of per-user default
    /// contexts (`selinux_user_contexts_path`).
    pub fn user_contexts(&self) -> &'a Path {
        self.at(FilePathIndex::UserContexts)
    }
    /// `<dir>/contexts/failsafe_context`
    /// (`selinux_failsafe_context_path`).
    pub fn fail_safe_context(&self) -> &'a Path {
        self.at(FilePathIndex::FailsafeContext)
    }
    /// `<dir>/contexts/default_type`
    /// (`selinux_default_type_path`).
    pub fn default_type(&self) -> &'a Path {
        self.at(FilePathIndex::DefaultType)
    }
    /// `<dir>/contexts/files/media`
    /// (`selinux_media_context_path`).
    pub fn media_context(&self) -> &'a Path {
        self.at(FilePathIndex::MediaContexts)
    }
    /// `<dir>/contexts/removable_context`
    /// (`selinux_removable_context_path`).
    pub fn removable_context(&self) -> &'a Path {
        self.at(FilePathIndex::RemovableContext)
    }
    /// `<dir>/contexts/customizable_types`
    /// (`selinux_customizable_types_path`).
    pub fn customizable_types(&self) -> &'a Path {
        self.at(FilePathIndex::CustomizableTypes)
    }
    /// `<dir>/seusers`, the Linux-user to SELinux-user map
    /// (`selinux_usersconf_path`).
    pub fn users_conf(&self) -> &'a Path {
        self.at(FilePathIndex::Seusers)
    }
    /// `<dir>/setrans.conf`, the MLS translation config
    /// (`selinux_translations_path`).
    pub fn translations(&self) -> &'a Path {
        self.at(FilePathIndex::Translations)
    }
    /// `<dir>/contexts/netfilter_contexts`
    /// (`selinux_netfilter_context_path`).
    pub fn netfilter_context(&self) -> &'a Path {
        self.at(FilePathIndex::NetfilterContexts)
    }
    /// `<dir>/contexts/files/file_contexts.homedirs`
    /// (`selinux_file_context_homedir_path`).
    pub fn file_context_homedir(&self) -> &'a Path {
        self.at(FilePathIndex::FileContextsHomedir)
    }
    /// `<dir>/contexts/files/file_contexts.local`
    /// (`selinux_file_context_local_path`).
    pub fn file_context_local(&self) -> &'a Path {
        self.at(FilePathIndex::FileContextsLocal)
    }
    /// `<dir>/contexts/securetty_types`
    /// (`selinux_securetty_types_path`).
    pub fn securetty_types(&self) -> &'a Path {
        self.at(FilePathIndex::SecurettyTypes)
    }
    /// `<dir>/contexts/x_contexts` (`selinux_x_context_path`).
    pub fn x_context(&self) -> &'a Path {
        self.at(FilePathIndex::XContexts)
    }
    /// `<dir>/secolor.conf` (`selinux_colors_path`).
    pub fn colors(&self) -> &'a Path {
        self.at(FilePathIndex::Colors)
    }
    /// `<dir>/contexts/virtual_domain_context`
    /// (`selinux_virtual_domain_context_path`).
    pub fn virtual_domain_context(&self) -> &'a Path {
        self.at(FilePathIndex::VirtualDomain)
    }
    /// `<dir>/contexts/virtual_image_context`
    /// (`selinux_virtual_image_context_path`).
    pub fn virtual_image_context(&self) -> &'a Path {
        self.at(FilePathIndex::VirtualImage)
    }
    /// `<dir>/contexts/lxc_contexts` (`selinux_lxc_contexts_path`).
    pub fn lxc_contexts(&self) -> &'a Path {
        self.at(FilePathIndex::LxcContexts)
    }
    /// `<dir>/contexts/openrc_contexts`
    /// (`selinux_openrc_contexts_path`).
    pub fn openrc_contexts(&self) -> &'a Path {
        self.at(FilePathIndex::OpenrcContexts)
    }
    /// `<dir>/contexts/openssh_contexts`
    /// (`selinux_openssh_contexts_path`).
    pub fn openssh_contexts(&self) -> &'a Path {
        self.at(FilePathIndex::OpensshContexts)
    }
    /// `<dir>/contexts/snapperd_contexts`
    /// (`selinux_snapperd_contexts_path`).
    pub fn snapperd_contexts(&self) -> &'a Path {
        self.at(FilePathIndex::SnapperdContexts)
    }
    /// `<dir>/contexts/systemd_contexts`
    /// (`selinux_systemd_contexts_path`).
    pub fn systemd_contexts(&self) -> &'a Path {
        self.at(FilePathIndex::SystemdContexts)
    }
    /// `<dir>/contexts/files/file_contexts.subs`
    /// (`selinux_file_context_subs_path`).
    pub fn file_context_subs(&self) -> &'a Path {
        self.at(FilePathIndex::FileContextSubs)
    }
    /// `<dir>/contexts/sepgsql_contexts`
    /// (`selinux_sepgsql_context_path`).
    pub fn sepgsql_context(&self) -> &'a Path {
        self.at(FilePathIndex::SepgsqlContexts)
    }
    /// `<dir>/contexts/files/file_contexts.subs_dist`
    /// (`selinux_file_context_subs_dist_path`).
    pub fn file_context_subs_dist(&self) -> &'a Path {
        self.at(FilePathIndex::FileContextSubsDist)
    }
    /// `<dir>/booleans.subs_dist` (`selinux_booleans_subs_path`).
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
