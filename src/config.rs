// Copyright 2024 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use strum_macros::FromRepr;

use crate::errors::*;

pub(crate) const NEL: usize = 30;
pub(crate) const SELINUXDIR: &str = "/etc/selinux";

/// The configuration directories searched after `/etc/selinux`, in
/// order: libselinux 3.12's default `SELINUXFALLBACKDIRS`, which a
/// distribution can change when it builds libselinux. Empty on Android,
/// whose libselinux (3.7 based) has no such search and whose devices
/// have no `/usr/lib/selinux`.
#[cfg(not(target_os = "android"))]
const FALLBACK_DIRS: &[&str] = &["/usr/lib/selinux"];
#[cfg(target_os = "android")]
const FALLBACK_DIRS: &[&str] = &[];

/// `true` when `e` carries `errno`. `EACCES` is matched by number:
/// `ErrorKind::PermissionDenied` also covers `EPERM`, which libselinux
/// does not pass over.
fn has_errno(e: &io::Error, errno: rustix::io::Errno) -> bool {
    e.raw_os_error() == Some(errno.raw_os_error())
}

/// Whether a failed open of one configuration root goes on to the next,
/// as libselinux 3.12 does for `ENOENT` and `EACCES`.
pub(crate) fn passes_to_next_root(e: &io::Error) -> bool {
    has_errno(e, rustix::io::Errno::NOENT) || has_errno(e, rustix::io::Errno::ACCESS)
}

/// What libselinux 3.12's `faccessat(path, R_OK, AT_EACCESS)` says of
/// `path`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadAccess {
    Readable,
    /// `EACCES`.
    Refused,
    /// Any other error: no such file, or a path that cannot name one.
    Absent,
}

/// [`ReadAccess`] of `path`.
///
/// rustix runs `AT_EACCESS` as `faccessat2` (Linux 5.8), and on an older
/// kernel gives `ENOSYS` unless the real and effective ids match; a
/// seccomp filter that does not know `faccessat2` can give `EPERM`. Then
/// a file that exists counts as readable, as 3.11 assumed every file to
/// be. Android uses no flag: bionic's `faccessat` rejects `AT_EACCESS`
/// with `EINVAL`, since Android runs no code whose effective ids differ
/// from its real ones.
pub(crate) fn read_access(path: &Path) -> ReadAccess {
    use rustix::fs::{Access, AtFlags, CWD};
    use rustix::io::Errno;
    #[cfg(not(target_os = "android"))]
    let flags = AtFlags::EACCESS;
    #[cfg(target_os = "android")]
    let flags = AtFlags::empty();
    match rustix::fs::accessat(CWD, path, Access::READ_OK, flags) {
        Ok(()) => ReadAccess::Readable,
        Err(Errno::ACCESS) => ReadAccess::Refused,
        Err(Errno::NOSYS | Errno::INVAL | Errno::PERM) if path.exists() => ReadAccess::Readable,
        Err(_) => ReadAccess::Absent,
    }
}

/// The error a search through the roots ends with when no root had the
/// file: `EACCES` when some root refused it, else `ENOENT`.
pub(crate) fn not_found_in_roots(refused: bool) -> io::Error {
    let errno = if refused {
        rustix::io::Errno::ACCESS
    } else {
        rustix::io::Errno::NOENT
    };
    io::Error::from_raw_os_error(errno.raw_os_error())
}

#[derive(FromRepr, Debug, Clone, Copy, PartialEq)]
#[repr(usize)]
pub(crate) enum FilePathIndex {
    Binpolicy = 0,
    ContextsDir = 1,
    FileContexts = 2,
    HomedirContexts = 3,
    DefaultContexts = 4,
    UserContexts = 5,
    FailsafeContext = 6,
    DefaultType = 7,
    MediaContexts = 8,
    RemovableContext = 9,
    CustomizableTypes = 10,
    Seusers = 11,
    Translations = 12,
    NetfilterContexts = 13,
    FileContextsHomedir = 14,
    FileContextsLocal = 15,
    SecurettyTypes = 16,
    XContexts = 17,
    Colors = 18,
    VirtualDomain = 19,
    VirtualImage = 20,
    FileContextSubs = 21,
    SepgsqlContexts = 22,
    FileContextSubsDist = 23,
    LxcContexts = 24,
    BooleanSubs = 25,
    OpensshContexts = 26,
    SystemdContexts = 27,
    SnapperdContexts = 28,
    OpenrcContexts = 29,
}

/// A policy root directory (`/etc/selinux/<type>`) and the paths of the
/// configuration files below it, as libselinux's `selinux_*_path`
/// functions give them.
///
/// [`system`](Self::system) is the one `/etc/selinux/config` names,
/// which every lookup that takes no root uses. [`at`](Self::at) and
/// [`under`](Self::under) build another one, for a chroot, an image or
/// a policy store, without changing what other lookups read; libselinux
/// changes its process-wide root instead (`selinux_set_policy_root`).
///
/// As in libselinux 3.12, [`system`](Self::system) and
/// [`under`](Self::under) also search `/usr/lib/selinux/<type>`, where
/// a distribution can install the policy and leave `/etc` empty (not on
/// Android). The paths stay those below [`dir`](Self::dir); the search
/// happens when a file is opened: [`open`](Self::open) and every lookup
/// that reads this root's files open a missing or unreadable (`EACCES`)
/// file from the next root instead. A root made by [`at`](Self::at) is
/// not searched, as libselinux does not search after
/// `selinux_set_policy_root`.
///
/// ```no_run
/// use rsguard::{LabelFile, PolicyRoot};
///
/// // The policy of an image mounted at /mnt/image.
/// let root = PolicyRoot::under("/mnt/image");
/// let label = LabelFile::builder().policy_root(&root).build()?;
/// # Ok::<(), rsguard::Error>(())
/// ```
#[derive(Debug, Clone)]
pub struct PolicyRoot {
    /// `SELINUXTYPE`, or `DEFAULT_POLICY_TYPE` ("targeted") when the
    /// config says nothing; for [`PolicyRoot::at`], the last component.
    policy_type: String,
    /// `SELINUX` from the config.
    enforce_mode: &'static str,
    /// The policy root directory.
    policy_root: PathBuf,
    /// `<dir>/<type>` for each of [`FALLBACK_DIRS`], searched in order
    /// after `policy_root`; empty for [`PolicyRoot::at`].
    fallback_roots: Vec<PathBuf>,
    /// Resolved policy-relative paths indexed by `FilePathIndex`.
    file_paths: Vec<PathBuf>,
    /// `REQUIRESEUSERS=` from `/etc/selinux/config`; see
    /// [`parse_require_seusers`].
    require_seusers: bool,
}

/// libselinux's reading of a `REQUIRESEUSERS=` value (already past the
/// leading whitespace), `None` when it leaves the setting alone.
///
/// A value starting with a digit is `atoi`'d. Otherwise a value that
/// starts with `true` gives 1 and one that starts with `false` gives 0,
/// ignoring case; any other word leaves the setting alone.
///
/// This is libselinux 3.11 (b9299353). Up to 3.10 the two `strncasecmp`
/// tests were inverted, so `true` gave 0 and every other word, `false`
/// included, gave 1. rsguard follows 3.11 on every target; the digits,
/// which the man page documents, read the same in every release.
fn parse_require_seusers(value: &str) -> Option<bool> {
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 {
        return Some(value[..digits].bytes().any(|b| b != b'0'));
    }
    let starts_with =
        |word: &str| value.len() >= word.len() && value[..word.len()].eq_ignore_ascii_case(word);
    if starts_with("true") {
        Some(true)
    } else if starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// The mode a `SELINUX=` value names, as `selinux_getenforcemode`
/// reads it: past leading C whitespace, the word is matched as a prefix
/// ignoring case, so an inline comment after it does not matter. `None`
/// for any other value; libselinux then goes on to the next line.
fn enforce_word(value: &[u8]) -> Option<&'static str> {
    let value = crate::text::trim_start(value);
    ["enforcing", "permissive", "disabled"]
        .into_iter()
        .find(|word| {
            value.len() >= word.len() && value[..word.len()].eq_ignore_ascii_case(word.as_bytes())
        })
}

/// The settings read from `/etc/selinux/config`; empty strings and
/// `false` where the file says nothing.
#[derive(Debug, Default, PartialEq)]
struct Settings {
    policy_type: String,
    enforce_mode: &'static str,
    require_seusers: bool,
}

impl Settings {
    /// Read the lines of a config file. Lines are split as bytes, so
    /// one that is not UTF-8 does not stop the reading.
    fn parse(data: &[u8]) -> Settings {
        let mut out = Settings::default();
        for line in data.split(|&b| b == b'\n') {
            // `SELINUX=` is read by `selinux_getenforcemode`, a reader
            // of its own: the tag must open the line, and the first
            // line whose value it knows wins. It reads lines with
            // `fgets` into a page, so a longer line becomes several and
            // a piece after the first can open with the tag; here a
            // line is read whole.
            if out.enforce_mode.is_empty() {
                if let Some(value) = line.strip_prefix(b"SELINUX=") {
                    out.enforce_mode = enforce_word(value).unwrap_or_default();
                }
            }
            let line = String::from_utf8_lossy(line);
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // Split on the first '='. `key` is intentionally NOT
            // trimmed: libselinux matches the literal tag including
            // the '=' (`strncasecmp(buf_p, "SELINUXTYPE=", …)`), so
            // a space before '=' (`SELINUXTYPE =x`) must NOT match.
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if key.eq_ignore_ascii_case("SELINUXTYPE") {
                // Skip leading whitespace after '=', keep the rest
                // (trailing whitespace already gone via line.trim()).
                // Mirrors the case-insensitive tag match upstream.
                out.policy_type = value.trim_start().to_string();
            } else if key == "REQUIRESEUSERS" {
                // Case-sensitive tag, as libselinux's `strncmp`.
                if let Some(v) = parse_require_seusers(value.trim_start()) {
                    out.require_seusers = v;
                }
            }
        }
        out
    }
}

impl PolicyRoot {
    pub(crate) fn path(&self, idx: FilePathIndex) -> &Path {
        self.file_paths[idx as usize].as_path()
    }

    /// `SELINUXTYPE` from the config, or `"targeted"` when it names
    /// none. For [`at`](Self::at), the directory's last component.
    /// libselinux's `selinux_getpolicytype`.
    pub fn policy_type(&self) -> &str {
        &self.policy_type
    }

    /// `SELINUX` mode word from the config (`"enforcing"`,
    /// `"permissive"`, `"disabled"`), or an empty string when it names
    /// none. Always empty for [`at`](Self::at).
    pub fn enforce_mode(&self) -> &str {
        self.enforce_mode
    }

    /// The policy root directory, typically `/etc/selinux/<type>`.
    pub fn dir(&self) -> &Path {
        self.policy_root.as_path()
    }

    /// `REQUIRESEUSERS` from the config: whether
    /// [`getseuserbyname`](crate::getseuserbyname) fails instead of
    /// mapping a user to itself when no seusers line applies. Off when
    /// the config or the key is absent, and for [`at`](Self::at).
    pub fn require_seusers(&self) -> bool {
        self.require_seusers
    }

    /// The paths of the files below this root.
    pub fn paths(&self) -> crate::path::SelinuxPaths<'_> {
        crate::path::SelinuxPaths::from_config(self)
    }

    /// Open `path` for reading, searching the fallback roots as
    /// libselinux 3.12's `selinux_policy_open(path, O_RDONLY)` does.
    ///
    /// `path` is opened as given first. If that fails with `ENOENT` or
    /// `EACCES` and `path` lies below [`dir`](Self::dir) (compared by
    /// component, so `/etc/selinux/targeted2/x` does not lie below
    /// `/etc/selinux/targeted`), the same path below each fallback root
    /// is tried in turn. Any other error ends the search. When no root
    /// has a readable file, the error is `EACCES` if some root refused
    /// it, else `ENOENT`, and names `path`.
    ///
    /// Only reading is offered: a fallback root holds the files a
    /// distribution installed, and a write meant for `/etc` must not go
    /// there.
    pub fn open(&self, path: impl AsRef<Path>) -> Result<File> {
        let path = path.as_ref();
        self.open_path(path)
            .map(|(_, file)| file)
            .map_err(|e| Error::from_io_path("open", path, e))
    }

    /// [`open`](Self::open), also giving the path that was opened.
    pub(crate) fn open_path(&self, path: &Path) -> io::Result<(PathBuf, File)> {
        let mut refused = false;
        for candidate in std::iter::once(path.to_path_buf()).chain(self.fallback_paths(path)) {
            match File::open(&candidate) {
                Ok(file) => return Ok((candidate, file)),
                Err(e) if passes_to_next_root(&e) => {
                    refused |= has_errno(&e, rustix::io::Errno::ACCESS);
                }
                Err(e) => return Err(e),
            }
        }
        Err(not_found_in_roots(refused))
    }

    /// The bytes of `path`, opened as [`open`](Self::open) opens it;
    /// `None` when no root has it (`ENOENT`).
    pub(crate) fn read_optional(&self, path: &Path) -> Result<Option<Vec<u8>>> {
        use std::io::Read as _;
        let (opened, mut file) = match self.open_path(path) {
            Ok(found) => found,
            Err(e) if has_errno(&e, rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(Error::from_io_path("open", path, e)),
        };
        let mut data = Vec::new();
        file.read_to_end(&mut data)
            .map_err(|e| Error::from_io_path("read", &opened, e))?;
        Ok(Some(data))
    }

    /// The copy of `path` the file_contexts loader reads, chosen as
    /// libselinux 3.12's `selinux_policy_resolve` chooses it: `path`,
    /// then `path` below each fallback root, the first where `path`, or
    /// `path` with one of `siblings` appended, is readable
    /// ([`read_access`]).
    ///
    /// When no root has a readable one, the first copy that was refused
    /// (`EACCES`) is returned, so opening it reports the denial instead
    /// of a missing file; with none refused, `path` itself.
    #[cfg(not(target_os = "android"))]
    pub(crate) fn resolve(&self, path: &Path, siblings: &[&str]) -> PathBuf {
        let mut refused: Option<PathBuf> = None;
        for candidate in std::iter::once(path.to_path_buf()).chain(self.fallback_paths(path)) {
            let forms = std::iter::once(candidate.clone()).chain(siblings.iter().map(|s| {
                let mut p = candidate.clone().into_os_string();
                p.push(s);
                PathBuf::from(p)
            }));
            for form in forms {
                match read_access(&form) {
                    ReadAccess::Readable => return candidate,
                    ReadAccess::Refused if refused.is_none() => refused = Some(candidate.clone()),
                    _ => {}
                }
            }
        }
        refused.unwrap_or_else(|| path.to_path_buf())
    }

    /// [`dir`](Self::dir), then each fallback root, in search order:
    /// libselinux's `selinux_policy_roots`.
    #[cfg(not(target_os = "android"))]
    pub(crate) fn roots(&self) -> impl Iterator<Item = &Path> {
        std::iter::once(self.policy_root.as_path())
            .chain(self.fallback_roots.iter().map(PathBuf::as_path))
    }

    /// `path` below each fallback root, in order, when it lies below
    /// [`dir`](Self::dir); nothing otherwise. libselinux's
    /// `selinux_policy_remap` compares strings and requires a `/` or the
    /// end after the prefix (5da4f733); `strip_prefix` compares by
    /// component, which gives the same boundary.
    pub(crate) fn fallback_paths<'a>(
        &'a self,
        path: &'a Path,
    ) -> impl Iterator<Item = PathBuf> + 'a {
        let rest = path.strip_prefix(&self.policy_root).ok();
        self.fallback_roots.iter().filter_map(move |root| {
            rest.map(|rest| match rest.as_os_str().is_empty() {
                true => root.clone(),
                false => root.join(rest),
            })
        })
    }

    // The lookups below read this root's files where the functions of
    // the same name read the system root's. Whatever they check against
    // the policy (context lists, MLS) is checked against the running
    // one, as libselinux does after `selinux_set_policy_root`.

    /// [`getseuserbyname`](crate::getseuserbyname) with this root's
    /// `seusers` and `REQUIRESEUSERS`.
    pub fn getseuserbyname(&self, linux_user: &str) -> Result<crate::SeUserEntry> {
        crate::seusers::getseuserbyname_in(self, linux_user)
    }

    /// [`getseuser`](crate::getseuser) with this root's `logins/` and
    /// `seusers`.
    pub fn getseuser(&self, linux_user: &str, service: Option<&str>) -> Result<crate::SeUserEntry> {
        crate::seusers::getseuser_in(self, linux_user, service)
    }

    /// [`default_type_for_role`](crate::default_type_for_role) from this
    /// root's `default_type`.
    pub fn default_type_for_role(&self, role: &str) -> Result<Option<String>> {
        crate::policy_files::default_type_for_role_in(self, role)
    }

    /// [`context_for_media`](crate::context_for_media) from this root's
    /// `contexts/files/media`.
    pub fn context_for_media(&self, media: &str) -> Result<Option<crate::SecurityContext>> {
        crate::policy_files::context_for_media_in(self, media)
    }

    /// [`SecurityContext::is_customizable`](crate::SecurityContext::is_customizable)
    /// against this root's `customizable_types`, read on each call
    /// unless this is [`system`](Self::system).
    pub fn is_customizable(&self, context: &crate::SecurityContext) -> Result<bool> {
        let list = crate::policy_files::customizable_types(self)?;
        let ty = context.type_()?;
        Ok(list.iter().any(|t| t == ty))
    }

    /// [`SecurityContext::check_securetty`](crate::SecurityContext::check_securetty)
    /// against this root's `securetty_types`, read on each call unless
    /// this is [`system`](Self::system).
    pub fn check_securetty(&self, context: &crate::SecurityContext) -> Result<bool> {
        let list = crate::policy_files::securetty_types(self)?;
        let ty = context.type_()?;
        Ok(list.iter().any(|t| t == ty))
    }

    /// [`booleans::boolean_sub`](crate::booleans::boolean_sub) with this
    /// root's `booleans.subs_dist`, as libsemanage reads a policy store's.
    pub fn boolean_sub(&self, name: &str) -> String {
        crate::booleans::boolean_sub_in(self, name)
    }

    /// [`SecurityContext::ordered_contexts_for_se_user`](crate::SecurityContext::ordered_contexts_for_se_user)
    /// from `from`, with this root's `contexts/users/`, `default_contexts`
    /// and `failsafe_context`.
    pub fn ordered_contexts_for_se_user(
        &self,
        from: &crate::SecurityContext,
        linux_user: &str,
    ) -> Result<Vec<crate::SecurityContext>> {
        from.ordered_contexts_in(self, linux_user, None)
    }

    /// [`SecurityContext::default_for_se_user`](crate::SecurityContext::default_for_se_user)
    /// with this root's files.
    pub fn default_for_se_user(
        &self,
        from: &crate::SecurityContext,
        linux_user: &str,
    ) -> Result<crate::SecurityContext> {
        first(
            self.ordered_contexts_for_se_user(from, linux_user)?,
            "default_for_se_user: no reachable context",
        )
    }

    /// [`SecurityContext::default_for_se_user_with_role`](crate::SecurityContext::default_for_se_user_with_role)
    /// with this root's files.
    pub fn default_for_se_user_with_role(
        &self,
        from: &crate::SecurityContext,
        linux_user: &str,
        role: &str,
    ) -> Result<crate::SecurityContext> {
        from.default_with_role_in(self, linux_user, role, None)
    }

    /// [`SecurityContext::default_for_se_user_with_role_level`](crate::SecurityContext::default_for_se_user_with_role_level)
    /// with this root's files.
    pub fn default_for_se_user_with_role_level(
        &self,
        from: &crate::SecurityContext,
        linux_user: &str,
        role: &str,
        level: &str,
    ) -> Result<crate::SecurityContext> {
        from.with_range(level)?
            .default_with_role_in(self, linux_user, role, Some(level))
    }

    /// [`SecurityContext::ordered_contexts_for_se_user_with_level`](crate::SecurityContext::ordered_contexts_for_se_user_with_level)
    /// with this root's files.
    pub fn ordered_contexts_for_se_user_with_level(
        &self,
        from: &crate::SecurityContext,
        linux_user: &str,
        level: &str,
    ) -> Result<Vec<crate::SecurityContext>> {
        from.with_range(level)?
            .ordered_contexts_in(self, linux_user, Some(level))
    }

    /// [`SecurityContext::default_for_se_user_with_level`](crate::SecurityContext::default_for_se_user_with_level)
    /// with this root's files.
    pub fn default_for_se_user_with_level(
        &self,
        from: &crate::SecurityContext,
        linux_user: &str,
        level: &str,
    ) -> Result<crate::SecurityContext> {
        first(
            self.ordered_contexts_for_se_user_with_level(from, linux_user, level)?,
            "default_for_se_user_with_level: no reachable context",
        )
    }

    /// libselinux's compile-time fallback when `SELINUXTYPE` is
    /// absent. Used so `path::*` getters return the same default
    /// paths libselinux does even on hosts without an
    /// `/etc/selinux/config` — the paths themselves don't require a
    /// running policy.
    const DEFAULT_POLICY_TYPE: &'static str = "targeted";

    /// The root `/etc/selinux/config` names, read once per process.
    /// A missing or unreadable config, or one without `SELINUXTYPE`,
    /// gives `/etc/selinux/targeted`, as in libselinux. SELinux need
    /// not be enabled. [`under`](Self::under) has the details.
    pub fn system() -> &'static PolicyRoot {
        static INSTANCE: OnceLock<PolicyRoot> = OnceLock::new();
        INSTANCE.get_or_init(|| Self::under("/"))
    }

    /// The root `<sysroot>/etc/selinux/config` names, under `sysroot`:
    /// `<sysroot>/etc/selinux/<type>`, with `<sysroot>/usr/lib/selinux/<type>`
    /// searched after it (not on Android). For a chroot or an image; the
    /// config is read as [`system`](Self::system) reads its own, and
    /// libselinux has no counterpart.
    ///
    /// The config is `<sysroot>/etc/selinux/config`, or, when that is
    /// missing or unreadable (`EACCES`), `<sysroot>/usr/lib/selinux/config`,
    /// as libselinux 3.12 opens it. Any other error, or no config at
    /// all, leaves the defaults.
    pub fn under(sysroot: impl AsRef<Path>) -> PolicyRoot {
        let sysroot = sysroot.as_ref();
        let dirs: Vec<PathBuf> = std::iter::once(SELINUXDIR)
            .chain(FALLBACK_DIRS.iter().copied())
            .map(|dir| sysroot.join(dir.trim_start_matches('/')))
            .collect();
        let settings = read_config(&dirs);
        let Settings {
            mut policy_type,
            enforce_mode,
            require_seusers,
        } = settings;
        if policy_type.is_empty() {
            policy_type = Self::DEFAULT_POLICY_TYPE.to_owned();
        }
        // Concatenated, as libselinux's `%s%s` does: `Path::join` would
        // let an absolute type replace the directory. A type with `..`
        // leaves the directory in both.
        let mut roots = dirs.into_iter().map(|dir| {
            let mut root = dir.into_os_string();
            root.push("/");
            root.push(&policy_type);
            PathBuf::from(root)
        });
        let policy_root = roots.next().expect("SELINUXDIR comes first");
        let fallback_roots = roots.collect();
        let mut root = Self::with_root(policy_root, policy_type, enforce_mode, require_seusers);
        root.fallback_roots = fallback_roots;
        root
    }

    /// The policy root `dir`, as libselinux's `selinux_set_policy_root`
    /// sets it: the type is the last component of `dir`, no config is
    /// read, so [`enforce_mode`](Self::enforce_mode) is empty and
    /// [`require_seusers`](Self::require_seusers) off, and no other root
    /// is searched. Fails when `dir`
    /// has no last component (`/`, or a path ending in `..`), where
    /// libselinux fails a path without `/`.
    pub fn at(dir: impl Into<PathBuf>) -> Result<PolicyRoot> {
        let dir = dir.into();
        let Some(policy_type) = dir.file_name() else {
            return Err(Error::from_io_path(
                "PolicyRoot::at",
                &dir,
                std::io::ErrorKind::InvalidInput.into(),
            ));
        };
        let policy_type = policy_type.to_string_lossy().into_owned();
        Ok(Self::with_root(dir, policy_type, "", false))
    }

    fn with_root(
        policy_root: PathBuf,
        policy_type: String,
        enforce_mode: &'static str,
        require_seusers: bool,
    ) -> PolicyRoot {
        // Each row: (index, path components relative to policy_root). The
        // table mirrors libselinux's `selinux_*_path()` family one-to-one
        // — adding a new path-kind here means adding one row, not another
        // match arm. Row order must match the `FilePathIndex` numeric
        // values because we index `file_paths` by `FilePathIndex as usize`.
        const TABLE: &[(FilePathIndex, &[&str])] = &[
            (FilePathIndex::Binpolicy, &["policy", "policy"]),
            (FilePathIndex::ContextsDir, &["contexts"]),
            (
                FilePathIndex::FileContexts,
                &["contexts", "files", "file_contexts"],
            ),
            (
                FilePathIndex::HomedirContexts,
                &["contexts", "files", "homedir_template"],
            ),
            (
                FilePathIndex::DefaultContexts,
                &["contexts", "default_contexts"],
            ),
            (FilePathIndex::UserContexts, &["contexts", "users"]),
            (
                FilePathIndex::FailsafeContext,
                &["contexts", "failsafe_context"],
            ),
            (FilePathIndex::DefaultType, &["contexts", "default_type"]),
            (
                FilePathIndex::MediaContexts,
                &["contexts", "files", "media"],
            ),
            (
                FilePathIndex::RemovableContext,
                &["contexts", "removable_context"],
            ),
            (
                FilePathIndex::CustomizableTypes,
                &["contexts", "customizable_types"],
            ),
            (FilePathIndex::Seusers, &["seusers"]),
            (FilePathIndex::Translations, &["setrans.conf"]),
            (
                FilePathIndex::NetfilterContexts,
                &["contexts", "netfilter_contexts"],
            ),
            (
                FilePathIndex::FileContextsHomedir,
                &["contexts", "files", "file_contexts.homedirs"],
            ),
            (
                FilePathIndex::FileContextsLocal,
                &["contexts", "files", "file_contexts.local"],
            ),
            (
                FilePathIndex::SecurettyTypes,
                &["contexts", "securetty_types"],
            ),
            (FilePathIndex::XContexts, &["contexts", "x_contexts"]),
            (FilePathIndex::Colors, &["secolor.conf"]),
            (
                FilePathIndex::VirtualDomain,
                &["contexts", "virtual_domain_context"],
            ),
            (
                FilePathIndex::VirtualImage,
                &["contexts", "virtual_image_context"],
            ),
            (
                FilePathIndex::FileContextSubs,
                &["contexts", "files", "file_contexts.subs"],
            ),
            (
                FilePathIndex::SepgsqlContexts,
                &["contexts", "sepgsql_contexts"],
            ),
            (
                FilePathIndex::FileContextSubsDist,
                &["contexts", "files", "file_contexts.subs_dist"],
            ),
            (FilePathIndex::LxcContexts, &["contexts", "lxc_contexts"]),
            (FilePathIndex::BooleanSubs, &["booleans.subs_dist"]),
            (
                FilePathIndex::OpensshContexts,
                &["contexts", "openssh_contexts"],
            ),
            (
                FilePathIndex::SystemdContexts,
                &["contexts", "systemd_contexts"],
            ),
            (
                FilePathIndex::SnapperdContexts,
                &["contexts", "snapperd_contexts"],
            ),
            (
                FilePathIndex::OpenrcContexts,
                &["contexts", "openrc_contexts"],
            ),
        ];

        const _: () = assert!(TABLE.len() == NEL);

        let mut file_paths = vec![PathBuf::new(); NEL];
        for &(idx, segments) in TABLE.iter() {
            let mut p = policy_root.clone();
            for seg in segments {
                p.push(seg);
            }
            file_paths[idx as usize] = p;
        }

        Self {
            policy_type,
            enforce_mode,
            policy_root,
            fallback_roots: Vec::new(),
            file_paths,
            require_seusers,
        }
    }
}

/// The settings of the first `<dir>/config` in `dirs` that opens, as
/// libselinux 3.12's `open_selinux_config` picks it: a missing or
/// unreadable (`EACCES`) config passes to the next directory. Any other
/// error leaves the defaults, as libselinux does when `fopen` fails, or
/// when `getline` fails and only ends its loop.
fn read_config(dirs: &[PathBuf]) -> Settings {
    for dir in dirs {
        let config = dir.join("config");
        match std::fs::read(&config) {
            Ok(data) => return Settings::parse(&data),
            Err(e) if passes_to_next_root(&e) => {
                log::debug!("cannot open {} ({e})", config.display());
            }
            Err(e) => {
                log::warn!("cannot read {} ({e}), using the defaults", config.display());
                return Settings::default();
            }
        }
    }
    log::debug!("no SELinux config, using the defaults");
    Settings::default()
}

/// The first context of a list, or `what` as the error.
fn first(list: Vec<crate::SecurityContext>, what: &'static str) -> Result<crate::SecurityContext> {
    list.into_iter()
        .next()
        .ok_or_else(|| Error::operation_failed(what))
}

#[cfg(test)]
mod require_seusers_tests {
    use super::parse_require_seusers;

    /// A line that is not UTF-8 is skipped as a line, not as the file.
    #[test]
    fn a_line_that_is_not_utf8_leaves_the_others() {
        let s = super::Settings::parse(
            b"# \xff\xfe comment\nSELINUX=permissive\nX=\xff\nSELINUXTYPE=mls\r\nREQUIRESEUSERS=1",
        );
        assert_eq!(s.policy_type, "mls");
        assert_eq!(s.enforce_mode, "permissive");
        assert!(s.require_seusers);
    }

    /// `SELINUX=` as `selinux_getenforcemode` reads it.
    #[test]
    fn enforce_mode_is_read_as_libselinux_does() {
        let mode = |data: &[u8]| super::Settings::parse(data).enforce_mode;
        assert_eq!(mode(b"SELINUX=Enforcing # on"), "enforcing");
        assert_eq!(mode(b"SELINUX=\t\x0bpermissive\r"), "permissive");
        // The first line it knows wins.
        assert_eq!(mode(b"SELINUX=permissive\nSELINUX=enforcing"), "permissive");
        // A value it does not know is passed over.
        assert_eq!(mode(b"SELINUX=bogus\nSELINUX=disabled"), "disabled");
        assert_eq!(mode(b"SELINUX=disabled\nSELINUX=bogus"), "disabled");
        // The tag must open the line and is case-sensitive.
        assert_eq!(mode(b" SELINUX=enforcing"), "");
        assert_eq!(mode(b"selinux=enforcing"), "");
        assert_eq!(mode(b"SELINUX =enforcing"), "");
        assert_eq!(
            mode(b"SELINUX=\xffenforcing\nSELINUX=permissive"),
            "permissive"
        );
    }

    /// The values as libselinux 3.11's `selinux_config.c` reads them.
    #[test]
    fn values_read_as_libselinux_3_11_does() {
        assert_eq!(parse_require_seusers("1"), Some(true));
        assert_eq!(parse_require_seusers("0"), Some(false));
        assert_eq!(parse_require_seusers("10 # on"), Some(true));
        assert_eq!(parse_require_seusers("true"), Some(true));
        assert_eq!(parse_require_seusers("TRUE"), Some(true));
        // `strncasecmp` with the word's length: a prefix is enough.
        assert_eq!(parse_require_seusers("truex"), Some(true));
        assert_eq!(parse_require_seusers("False"), Some(false));
        assert_eq!(parse_require_seusers("yes"), None);
        assert_eq!(parse_require_seusers("-1"), None);
        assert_eq!(parse_require_seusers(""), None);
    }
}

// libselinux parity tests: compare against the `selinux` dev-dep, which
// is a `cfg(target_os = "linux")` dependency, so this module can only
// compile on Linux (not Android — there is no `selinux` crate there).
#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::*;

    /// True when `/etc/selinux/config` carries a `SELINUXTYPE=` line,
    /// using the same tag match as `Settings::parse`.
    fn config_file_sets_policy_type() -> bool {
        let Ok(content) = std::fs::read_to_string("/etc/selinux/config") else {
            return false;
        };
        content.lines().any(|line| {
            line.trim()
                .split_once('=')
                .is_some_and(|(key, _)| key.eq_ignore_ascii_case("SELINUXTYPE"))
        })
    }

    #[test]
    fn test_config() {
        let config = PolicyRoot::system();

        // Without a `SELINUXTYPE=` line both sides fall back to a
        // compile-time default, and that default is distro-specific:
        // upstream libselinux uses "targeted", Debian/Ubuntu patch
        // `SELINUXDEFAULT` to "default". Nothing host-independent to
        // compare, so the test is vacuously satisfied.
        if !config_file_sets_policy_type() {
            return;
        }

        let Ok(their_policy_type) = selinux::policy::policy_type() else {
            return;
        };
        assert_eq!(
            config.policy_type(),
            their_policy_type
                .as_c_str()
                .to_str()
                .expect("to_str failed")
        );

        // No kernel SELinux — can't compare modes.
        let Ok(boot_mode) = selinux::boot_mode() else {
            return;
        };

        match config.enforce_mode() {
            "disabled" => assert_eq!(boot_mode, selinux::SELinuxMode::NotRunning),
            "permissive" => assert_eq!(boot_mode, selinux::SELinuxMode::Permissive),
            "enforcing" => assert_eq!(boot_mode, selinux::SELinuxMode::Enforcing),
            _ => panic!("invalid enforce_mode"),
        }

        assert_eq!(
            config.dir(),
            selinux::policy::root_path().expect("root_path failed")
        );
    }
}

#[cfg(test)]
mod root_tests {
    use super::*;

    /// `at` takes the type from the last component, as
    /// `selinux_set_policy_root` does, and reads no config.
    #[test]
    fn at_names_the_type_after_the_directory() {
        let root = PolicyRoot::at("/srv/store/mls").unwrap();
        assert_eq!(root.policy_type(), "mls");
        assert_eq!(root.dir(), Path::new("/srv/store/mls"));
        assert_eq!(root.enforce_mode(), "");
        assert!(!root.require_seusers());
        assert_eq!(
            root.path(FilePathIndex::FileContexts),
            Path::new("/srv/store/mls/contexts/files/file_contexts")
        );
        assert_eq!(
            root.path(FilePathIndex::Seusers),
            Path::new("/srv/store/mls/seusers")
        );
        // `Path` drops a trailing `/`; libselinux would take an empty type.
        assert_eq!(PolicyRoot::at("/srv/mls/").unwrap().policy_type(), "mls");
        assert!(PolicyRoot::at("/").is_err());
        assert!(PolicyRoot::at("/srv/..").is_err());
    }

    /// `under` reads the sysroot's config and roots every path there.
    #[test]
    fn under_reads_the_sysroot_config() {
        let sysroot = std::env::temp_dir().join(format!("rsguard-under-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sysroot);
        std::fs::create_dir_all(sysroot.join("etc/selinux")).unwrap();

        // No config: the default type, under the sysroot.
        let root = PolicyRoot::under(&sysroot);
        assert_eq!(root.policy_type(), "targeted");
        assert_eq!(root.dir(), sysroot.join("etc/selinux/targeted"));

        std::fs::write(
            sysroot.join("etc/selinux/config"),
            "SELINUX=permissive\nSELINUXTYPE=mls\nREQUIRESEUSERS=1\n",
        )
        .unwrap();
        let root = PolicyRoot::under(&sysroot);
        assert_eq!(root.policy_type(), "mls");
        assert_eq!(root.enforce_mode(), "permissive");
        assert!(root.require_seusers());
        assert_eq!(
            root.paths().file_context(),
            sysroot.join("etc/selinux/mls/contexts/files/file_contexts")
        );

        // An absolute type stays below etc/selinux, as libselinux's
        // `%s%s` keeps it.
        std::fs::write(sysroot.join("etc/selinux/config"), "SELINUXTYPE=/abs\n").unwrap();
        let root = PolicyRoot::under(&sysroot);
        assert!(
            root.dir().starts_with(sysroot.join("etc/selinux")),
            "{root:?}"
        );
        std::fs::remove_dir_all(&sysroot).unwrap();
    }
}

/// The configuration-root search of libselinux 3.12 (6522265a,
/// 1e023d75, cf632d54, 5da4f733), on a sysroot with both `etc/selinux`
/// and `usr/lib/selinux`.
#[cfg(test)]
#[cfg(not(target_os = "android"))]
mod fallback_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// A sysroot removed on drop.
    struct Sysroot(PathBuf);

    impl Sysroot {
        fn new(tag: &str) -> Sysroot {
            let dir =
                std::env::temp_dir().join(format!("rsguard-fallback-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("etc/selinux")).unwrap();
            std::fs::create_dir_all(dir.join("usr/lib/selinux")).unwrap();
            Sysroot(dir)
        }

        /// Write `rel`, below the sysroot, creating its parents.
        fn write(&self, rel: &str, data: &str) -> PathBuf {
            let path = self.0.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, data).unwrap();
            path
        }
    }

    impl Drop for Sysroot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn unreadable(path: &Path) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
    }

    /// Root reads a mode 000 file, so the `EACCES` cases cannot run as root.
    fn dac_applies(test: &str) -> bool {
        let applies = !rustix::process::geteuid().is_root();
        if !applies {
            eprintln!("SKIP {test}: root reads any file");
        }
        applies
    }

    fn read(
        root: &PolicyRoot,
        path: &Path,
    ) -> std::result::Result<String, Option<rustix::io::Errno>> {
        use std::io::Read as _;
        let mut s = String::new();
        match root.open(path) {
            Ok(mut file) => {
                file.read_to_string(&mut s).unwrap();
                Ok(s)
            }
            Err(e) => Err(e.errno()),
        }
    }

    #[test]
    fn the_config_falls_back_to_usr_lib() {
        let sys = Sysroot::new("config");
        sys.write("usr/lib/selinux/config", "SELINUXTYPE=mls\n");
        let root = PolicyRoot::under(&sys.0);
        assert_eq!(root.policy_type(), "mls");
        // The paths stay below /etc.
        assert_eq!(root.dir(), sys.0.join("etc/selinux/mls"));

        let etc = sys.write("etc/selinux/config", "SELINUXTYPE=targeted\n");
        assert_eq!(PolicyRoot::under(&sys.0).policy_type(), "targeted");

        if dac_applies("the_config_falls_back_to_usr_lib") {
            unreadable(&etc);
            assert_eq!(PolicyRoot::under(&sys.0).policy_type(), "mls");
        }
    }

    #[test]
    fn a_file_missing_or_unreadable_in_etc_is_read_from_usr_lib() {
        let sys = Sysroot::new("open");
        let root = PolicyRoot::under(&sys.0);
        let seusers = root.path(FilePathIndex::Seusers).to_owned();
        assert_eq!(read(&root, &seusers), Err(Some(rustix::io::Errno::NOENT)));

        sys.write("usr/lib/selinux/targeted/seusers", "vendor");
        assert_eq!(read(&root, &seusers).unwrap(), "vendor");
        // The lookups that read this root's files search the same way.
        sys.write(
            "usr/lib/selinux/targeted/contexts/default_type",
            "user_r:user_t\n",
        );
        assert_eq!(
            root.default_type_for_role("user_r").unwrap().as_deref(),
            Some("user_t")
        );

        sys.write("etc/selinux/targeted/seusers", "admin");
        assert_eq!(read(&root, &seusers).unwrap(), "admin");

        if dac_applies("a_file_missing_or_unreadable_in_etc_is_read_from_usr_lib") {
            unreadable(&sys.0.join("etc/selinux/targeted/seusers"));
            assert_eq!(read(&root, &seusers).unwrap(), "vendor");
            unreadable(&sys.0.join("usr/lib/selinux/targeted/seusers"));
            assert_eq!(read(&root, &seusers), Err(Some(rustix::io::Errno::ACCESS)));
        }
    }

    /// Only a path below the policy root, by component, is searched for
    /// in the other roots; `at` searches nowhere else.
    #[test]
    fn only_paths_below_the_policy_root_are_searched() {
        let sys = Sysroot::new("remap");
        let root = PolicyRoot::under(&sys.0);
        sys.write("usr/lib/selinux/targeted2/seusers", "other type");
        sys.write("usr/lib/selinux/elsewhere", "outside");
        let sibling = sys.0.join("etc/selinux/targeted2/seusers");
        assert_eq!(read(&root, &sibling), Err(Some(rustix::io::Errno::NOENT)));
        let outside = sys.0.join("etc/selinux/elsewhere");
        assert_eq!(read(&root, &outside), Err(Some(rustix::io::Errno::NOENT)));

        sys.write("usr/lib/selinux/targeted/seusers", "vendor");
        let at = PolicyRoot::at(sys.0.join("etc/selinux/targeted")).unwrap();
        let seusers = at.path(FilePathIndex::Seusers).to_owned();
        assert_eq!(read(&at, &seusers), Err(Some(rustix::io::Errno::NOENT)));
    }

    /// An error other than `ENOENT` and `EACCES` ends the search.
    #[test]
    fn other_errors_end_the_search() {
        let sys = Sysroot::new("enotdir");
        let root = PolicyRoot::under(&sys.0);
        sys.write("etc/selinux/targeted/contexts", "a file, not a directory");
        sys.write(
            "usr/lib/selinux/targeted/contexts/default_type",
            "user_r:user_t\n",
        );
        let path = root.path(FilePathIndex::DefaultType).to_owned();
        assert_eq!(read(&root, &path), Err(Some(rustix::io::Errno::NOTDIR)));
    }
}
