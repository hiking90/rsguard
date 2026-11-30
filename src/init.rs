// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! SELinux mount discovery and crate-wide [`Selinux`] singleton.
//!
//! [`Selinux::as_self()`] locates the `selinuxfs` mount (`/sys/fs/selinux`,
//! `/selinux`, or whatever `/proc/mounts` advertises) once per process,
//! caches the result, and exposes the AVC handle plus selinuxfs-backed
//! primitives (`compute_av_flags_raw`, `compute_create_raw`). Hosts
//! without SELinux see a clean `Err` from `as_self` — no panic.

use std::{
    fs,
    io::{self, BufRead},
    path::{Path, PathBuf},
    sync::OnceLock,
};

use crate::{avc::Avc, errors::*, AccessVector, SecurityClass, SecurityContext};

pub(crate) const SELINUXMNT: &str = "/sys/fs/selinux";
pub(crate) const OLDSELINUXMNT: &str = "/selinux";
pub(crate) const SELINUXFS: &str = "selinuxfs";

pub(crate) const SELINUX_TRANS_DIR: &str = "/var/run/setrans";
pub(crate) const SETRANS_UNIX_SOCKET: &str = "/var/run/setrans/.setrans-unix";

// `rustix::fs::StatFs::f_type` is `i64` on Linux but `u64` on Android, so
// the constant lives as `u64` and the comparison site widens once.
const SELINUX_MAGIC: u64 = 0xf97cff8c; // Magic number for SELinux filesystem

/// `sysconf(_SC_PAGESIZE)`, or 4096 when it fails or gives a value that
/// does not fit, as libselinux 3.12 does (3cc050a1).
/// `rustix::param::page_size` reads the auxv and panics when it cannot.
pub(crate) fn page_size() -> usize {
    // SAFETY: `sysconf` has no preconditions.
    let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if n <= 0 || n > libc::c_long::from(i32::MAX) {
        4096
    } else {
        n as usize
    }
}

/// libselinux's `selinuxfs_exists`: whether `/proc/filesystems` lists
/// selinuxfs, or `true` when it cannot be opened.
pub(crate) fn selinuxfs_exists() -> bool {
    // Similar to C code, assume it exists if we fail to open the file (fail-safe)
    let file = match fs::File::open("/proc/filesystems") {
        Ok(file) => file,
        Err(_) => return true, // Fail as if it exists
    };

    let reader = io::BufReader::new(file);
    for line in reader.lines().map_while(|r| r.ok()) {
        // Check if SELINUXFS("selinuxfs") is present in each line
        // Ensure exact matching in whitespace-separated fields
        if line.split_whitespace().any(|field| field == SELINUXFS) {
            return true;
        }
    }
    false
}

pub struct Selinux {
    page_size: usize,
    path: PathBuf,
    has_trans: bool,
    avc: Avc,
}

impl Selinux {
    fn init_mount() -> Result<PathBuf> {
        // First try standard mount points
        if let Ok(path) = Self::verify_mount(Path::new(SELINUXMNT)) {
            return Ok(path);
        }

        if let Ok(path) = Self::verify_mount(Path::new(OLDSELINUXMNT)) {
            return Ok(path);
        }

        // Drop back to detecting it the long way
        if !selinuxfs_exists() {
            return Err(Error::PathIsInvalid("SELinux filesystem not found".into()));
        }

        // At this point, the usual spot doesn't have an selinuxfs so
        // we look around for it in /proc/mounts
        let file = fs::File::open("/proc/mounts")
            .map_err(|err| Error::from_io_path("open", "/proc/mounts", err))?;
        let reader = io::BufReader::new(file);

        for line in reader.lines() {
            let line = line.map_err(|err| Error::from_io_path("read_line", "/proc/mounts", err))?;
            let parts: Vec<&str> = line.split_whitespace().collect();

            // Check if this line has the format: device mountpoint filesystem ...
            if parts.len() >= 3 && parts[2] == SELINUXFS {
                let mount_path = Path::new(parts[1]);
                if let Ok(path) = Self::verify_mount(mount_path) {
                    return Ok(path);
                }
            }
        }

        Err(Error::PathIsInvalid("No valid SELinux mount found".into()))
    }

    fn verify_mount(path: &Path) -> Result<PathBuf> {
        // Retry statfs on EINTR, similar to C implementation
        let stat = loop {
            match rustix::fs::statfs(path) {
                Ok(stat) => break stat,
                Err(rustix::io::Errno::INTR) => continue,
                Err(err) => {
                    log::error!("Failed to statfs {}: {}", path.display(), err);
                    return Err(Error::from_errno("statfs", err));
                }
            }
        };

        #[cfg(any(target_os = "linux", target_os = "android"))]
        if stat.f_type as u64 == SELINUX_MAGIC {
            let state =
                rustix::fs::statvfs(path).map_err(|err| Error::from_errno("statvfs", err))?;
            if !state.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY) {
                return Ok(path.to_path_buf());
            }
        }
        Err(Error::PathIsInvalid(path.to_path_buf()))
    }

    pub fn as_self() -> Result<&'static Self> {
        static INSTANCE: OnceLock<Result<Selinux>> = OnceLock::new();
        let result = INSTANCE
            .get_or_init(|| {
                let page_size = page_size();
                match Self::init_mount() {
                    Ok(path) => {
                        let has_trans = Path::new(SELINUX_TRANS_DIR).join(".setrans-unix").exists();

                        // Use `from_mount` (not `Avc::new`) so the AVC
                        // construction here does not recursively call
                        // back into `Selinux::as_self` — that path
                        // goes through `Status::new → Selinux::as_self`
                        // and deadlocks the `OnceLock` from the same
                        // thread.
                        let avc = Avc::from_mount(&path, page_size).map_err(|err| {
                            log::error!("Failed to initialize AVC: {}", err);
                            err
                        })?;

                        Ok(Selinux {
                            page_size,
                            path,
                            has_trans,
                            avc,
                        })
                    }
                    Err(err) => {
                        log::error!("Failed to initialize SELinux mount: {}", err);
                        Err(err)
                    }
                }
            })
            .as_ref();

        // No netlink listener is started here: a library-spawned thread
        // would make every later `setcon` subject to the kernel's
        // bounded-transition rule. See `NetlinkListener`.
        result.map_err(Clone::clone)
    }

    pub(crate) fn page_size(&self) -> usize {
        self.page_size
    }

    pub(crate) fn mount_path(&self) -> &std::path::Path {
        &self.path
    }

    pub(crate) fn has_trans() -> bool {
        match Self::as_self() {
            Ok(selinux) => selinux.has_trans,
            Err(_) => false, // If we can't get the instance, assume no translation
        }
    }

    /// Returns `true` when the running kernel exposes SELinux (a
    /// valid `selinuxfs` mount is reachable). Cheap — the result of
    /// the one-time init is cached.
    ///
    /// Equivalent to `Selinux::as_self().is_ok()`.
    pub fn is_enabled() -> bool {
        Self::as_self().is_ok()
    }

    /// `true` when a selinuxfs mount is found, whether or not
    /// [`as_self`](Self::as_self) could build its handle on it (the AVC
    /// also needs the status page). Probes the mount again on every call.
    pub(crate) fn selinuxfs_found() -> bool {
        Self::init_mount().is_ok()
    }

    /// Returns `true` when SELinux is enabled **and** the configured
    /// policy advertises MLS (Multi-Level Security) sensitivity
    /// levels. Hosts with SELinux disabled, or with an MLS-less
    /// targeted policy, return `false`.
    ///
    /// Mirrors libselinux's `is_selinux_mls_enabled`: reads
    /// `<mount>/mls` and checks for `"1"`. Any I/O error or
    /// unexpected payload is folded to `false` like upstream.
    pub fn is_mls_enabled() -> bool {
        match Self::as_self() {
            Ok(selinux) => read_selinuxfs_bool(&selinux.path, "mls").unwrap_or(false),
            Err(_) => false,
        }
    }

    /// `SELINUXTYPE` from `/etc/selinux/config`, or `"targeted"` when
    /// the config file is absent. [`PolicyRoot::system`]'s, read once.
    ///
    /// [`PolicyRoot::system`]: crate::PolicyRoot::system
    pub fn policy_type(&self) -> &'static str {
        crate::PolicyRoot::system().policy_type()
    }

    /// `SELINUX` mode word from `/etc/selinux/config`
    /// (`"enforcing"`, `"permissive"`, `"disabled"`). Empty string
    /// when the config file is absent. Distinct from
    /// [`is_enforcing`](Self::is_enforcing) which reads the kernel's
    /// live flag — this returns the *boot-time intent* recorded on disk.
    pub fn enforce_mode(&self) -> &'static str {
        crate::PolicyRoot::system().enforce_mode()
    }

    /// `/etc/selinux/<setype>` — on-disk root of the loaded policy;
    /// [`PolicyRoot::system`]'s [`dir`](crate::PolicyRoot::dir). Use
    /// [`paths`](Self::paths) for the policy-relative file paths
    /// derived from this root.
    ///
    /// [`PolicyRoot::system`]: crate::PolicyRoot::system
    pub fn policy_root(&self) -> &'static std::path::Path {
        crate::PolicyRoot::system().dir()
    }

    /// Read `<mount>/enforce`. `Ok(true)` if the kernel reports
    /// enforcing, `Ok(false)` if permissive, `Err` on I/O failure or
    /// malformed payload. Previously this folded all error cases to
    /// `false`, conflating "permissive" with "couldn't read".
    ///
    /// This is the kernel's mode. The AVC may decide otherwise under an
    /// [`AvcMode`](crate::AvcMode); see [`Avc::is_enforcing`](crate::Avc::is_enforcing).
    pub fn is_enforcing(&self) -> Result<bool> {
        let enforce_path = self.path.join("enforce");
        let content = std::fs::read_to_string(&enforce_path)
            .map_err(|e| Error::from_io_path("read(enforce)", &enforce_path, e))?;
        match content.trim() {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(Error::invalid_data("is_enforcing: unexpected payload")),
        }
    }

    /// Switch the kernel to enforcing (`true`) or permissive (`false`)
    /// by writing `<mount>/enforce`. Equivalent to libselinux's
    /// `security_setenforce`; the kernel checks `security:setenforce`.
    ///
    /// Like libselinux, this does not touch the AVC: the next
    /// [`Avc::has_perm`] reads the status page and picks the change up.
    pub fn set_enforcing(&self, enforcing: bool) -> Result<()> {
        write_selinuxfs(&self.path, "enforce", if enforcing { b"1" } else { b"0" })
    }

    /// Load `policy`, a binary policy image, by writing it to
    /// `<mount>/load` in one `write`. Equivalent to libselinux's
    /// `security_load_policy`; the kernel checks `security:load_policy`
    /// and either takes the whole image or fails.
    ///
    /// This loads the bytes as given; [`load_policy_file`](Self::load_policy_file)
    /// finds the installed policy file. The kernel carries the current
    /// boolean values over to the new policy. As with
    /// [`set_enforcing`](Self::set_enforcing), the AVC sees the new
    /// policy on its next status page check.
    pub fn load_policy(&self, policy: &[u8]) -> Result<()> {
        write_selinuxfs(&self.path, "load", policy)
    }

    /// Load the installed policy of `root` and return the file loaded.
    /// Equivalent to libselinux 3.11's `selinux_mkload_policy`.
    ///
    /// The file is `<root>/policy/policy.<N>` for the highest `N` from
    /// the kernel's `policyvers` down to 15; the search goes on only
    /// past files that do not exist. The kernel carries the current
    /// boolean values over, so nothing like the unused `preservebools`
    /// argument of libselinux is needed.
    ///
    /// Unlike libselinux with libsepol at hand, a policy newer than the
    /// kernel takes is not converted to an older version: when only
    /// such files are installed, the error names the newest one. Set
    /// `policy-version` in `semanage.conf` to the kernel's version to
    /// have one written that loads.
    ///
    /// [`PolicyRoot::system`](crate::PolicyRoot::system) reads the
    /// config once per process; pass
    /// [`PolicyRoot::under`](crate::PolicyRoot::under)`("/")` to read it
    /// afresh, as after a switch_root. Not on Android.
    #[cfg(not(target_os = "android"))]
    pub fn load_policy_file(&self, root: &crate::PolicyRoot) -> Result<std::path::PathBuf> {
        crate::load_policy::mkload_at(&self.path, root)
    }

    /// Loaded policy's binary version number from `<mount>/policyvers`.
    /// Equivalent to libselinux's `security_policyvers` and the
    /// selinux crate's `policy::version_number`.
    ///
    /// `ENOENT` here means selinuxfs is mounted but the file does not
    /// exist — extremely rare; libselinux falls back to a build-time
    /// `DEFAULT_POLICY_VERSION` in that case. rsguard surfaces the IO
    /// error so callers can decide whether to fall back.
    pub fn policy_version(&self) -> Result<u32> {
        let p = self.path.join("policyvers");
        let s = std::fs::read_to_string(&p).map_err(|e| Error::from_io_path("read", &p, e))?;
        s.trim()
            .parse::<u32>()
            .map_err(|_| Error::invalid_data("policy_version: malformed integer"))
    }

    /// `<mount>/checkreqprot` — `true` iff the kernel evaluates
    /// requests against the *requested* protection (legacy
    /// `checkreqprot=1`) rather than what the loader actually mapped.
    /// Modern policies set this to 0; Linux 6.4+ deprecated the
    /// flipped form. Equivalent to libselinux's
    /// `security_get_checkreqprot` and the selinux crate's
    /// `protection_checking_mode`.
    pub fn check_request_protection(&self) -> Result<bool> {
        read_selinuxfs_bool(&self.path, "checkreqprot")
    }

    /// `(reject_unknown, deny_unknown)` from
    /// `<mount>/{reject_unknown,deny_unknown}`. Equivalent to
    /// libselinux's `security_reject_unknown` + `security_deny_unknown`
    /// and the selinux crate's `undefined_handling`.
    pub fn undefined_handling(&self) -> Result<(bool, bool)> {
        let reject = read_selinuxfs_bool(&self.path, "reject_unknown")?;
        let deny = read_selinuxfs_bool(&self.path, "deny_unknown")?;
        Ok((reject, deny))
    }

    /// `<policy_root>/policy/policy.<version>` — the on-disk image
    /// the kernel loaded at boot. Reads
    /// [`Self::policy_version`] to derive the suffix. libselinux's
    /// `selinux_binary_policy_path` and the selinux crate's
    /// `policy::binary_policy_path` give the path without the suffix,
    /// [`SelinuxPaths::binary_policy`](crate::SelinuxPaths::binary_policy).
    pub fn binary_policy_path(&self) -> Result<std::path::PathBuf> {
        let ver = self.policy_version()?;
        Ok(self
            .policy_root()
            .join("policy")
            .join(format!("policy.{}", ver)))
    }

    /// `<mount>/policy` — selinuxfs alias for the running policy
    /// image. Always exists when [`Self::as_self`] succeeded; no IO
    /// happens on this call. Equivalent to libselinux's
    /// `selinux_current_policy_path` and the selinux crate's
    /// `policy::current_policy_path`.
    pub fn current_policy_path(&self) -> std::path::PathBuf {
        self.path.join("policy")
    }

    /// Context bound to a kernel initial SID by name. Names are a
    /// small ASCII whitelist matching libselinux's policy of rejecting
    /// any `/` in the requested name — rsguard tightens this to
    /// `[A-Za-z0-9_]+`.
    ///
    /// Equivalent to libselinux's `security_get_initial_context_raw`
    /// and the selinux crate's `kernel_initial_security_id`.
    pub fn initial_sid_context(&self, name: &str) -> Result<SecurityContext> {
        if name.is_empty() || !name.bytes().all(is_initial_sid_byte) {
            return Err(Error::invalid_data("initial_sid_context: invalid name"));
        }
        let p = self.path.join("initial_contexts").join(name);
        let bytes = std::fs::read(&p).map_err(|e| Error::from_io_path("read", &p, e))?;
        // Kernel writes a NUL-terminated context.
        let end = bytes.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        let raw = std::str::from_utf8(&bytes[..end])
            .map_err(|e| Error::not_utf8("initial_sid_context", e))?
            .to_owned();
        Ok(SecurityContext::from_raw(raw))
    }

    pub(crate) fn context_to_sid(
        &self,
        context: &SecurityContext,
    ) -> Result<crate::avc::SecurityId> {
        self.avc.context_to_sid(context)
    }

    /// The process-wide AVC. Every crate-internal access check
    /// ([`SecurityContext::check_access`]) goes through it, so callbacks
    /// registered here with [`Avc::add_callback`] observe the same
    /// decisions and kernel events. There is exactly one per process,
    /// as in libselinux.
    pub fn avc(&self) -> &Avc {
        &self.avc
    }

    pub(crate) fn status_updated(&self) -> bool {
        self.avc.status.updated()
    }

    /// Ask the kernel whether subject `scon` may do `requested` on
    /// object `tcon` of `tclass`, through `<selinuxfs>/access`.
    /// Equivalent to libselinux's `security_compute_av_flags_raw`, and
    /// to the selinux crate's `SecurityContext::query_access_decision`.
    ///
    /// The query goes to the kernel every time: it neither reads nor
    /// fills the AVC, and nothing is audited. A denial is a decision
    /// whose [`allowed`](crate::AvDecision::allowed) lacks the
    /// requested bits, not an error. `tclass` and `requested` are in
    /// the class mapping set with
    /// [`set_class_mapping`](crate::set_class_mapping), if any.
    pub fn compute_av_flags_raw(
        &self,
        scon: &str,
        tcon: &str,
        tclass: SecurityClass,
        requested: AccessVector,
    ) -> Result<crate::avc::AvDecision> {
        let kclass = crate::stringrep::unmap_class(tclass);
        let unmapped_perm = crate::stringrep::unmap_perm(tclass, requested);

        let request = format!("{scon} {tcon} {} {unmapped_perm:x}", kclass.value());

        let buf =
            self.selinuxfs_write_read("access", request.as_bytes(), /* read_back = */ true)?;
        let buf_string = String::from_utf8_lossy(&buf);

        let parts: Vec<&str> = buf_string.split_whitespace().collect();
        if parts.len() < 5 {
            return Err(Error::operation_failed("parse_avd"));
        }
        let allowed = u32::from_str_radix(parts[0], 16)
            .map_err(|_| Error::operation_failed("parse_allowed"))?;
        let decided = u32::from_str_radix(parts[1], 16)
            .map_err(|_| Error::operation_failed("parse_decided"))?;
        let auditallow = u32::from_str_radix(parts[2], 16)
            .map_err(|_| Error::operation_failed("parse_auditallow"))?;
        let auditdeny = u32::from_str_radix(parts[3], 16)
            .map_err(|_| Error::operation_failed("parse_auditdeny"))?;
        let seqno = parts[4]
            .parse::<u32>()
            .map_err(|_| Error::operation_failed("parse_seqno"))?;
        let flags = if parts.len() > 5 {
            u32::from_str_radix(parts[5], 16).map_err(|_| Error::operation_failed("parse_flags"))?
        } else {
            0
        };

        let mut avd = crate::avc::AvDecision {
            allowed,
            decided,
            auditallow,
            auditdeny,
            seqno,
            flags,
        };

        if kclass.value() != 0 {
            crate::stringrep::map_decision(tclass, &mut avd);
        }

        Ok(avd)
    }

    /// Validate a *raw* context string against the loaded policy.
    ///
    /// Wraps the `<selinuxfs>/context` write — the kernel parses the
    /// string with the same machinery that `setxattr("security.selinux", ...)`
    /// uses, so an `Ok(())` here guarantees a later `setfilecon` won't
    /// be rejected for syntax reasons. Mirrors libselinux's
    /// `security_check_context_raw`.
    ///
    /// On policy rejection the kernel returns `EINVAL` to the `write`;
    /// rsguard surfaces that as [`Error::InvalidData`]. Other I/O errors
    /// pass through as [`Error::Io`].
    pub fn check_context_raw(&self, ctx: &str) -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let context_path = self.path.join("context");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(&context_path)
            .map_err(|err| Error::from_io_path("open", &context_path, err))?;

        // Kernel expects a NUL-terminated string. libselinux writes
        // `strlen(con) + 1` bytes; we mirror that exactly.
        let mut buf = Vec::with_capacity(ctx.len() + 1);
        buf.extend_from_slice(ctx.as_bytes());
        buf.push(0);

        match file.write_all(&buf) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                Err(Error::invalid_data("check_context: rejected by policy"))
            }
            Err(e) => Err(Error::from_io_path("write", &context_path, e)),
        }
    }

    /// Canonicalize a *raw* context string against the loaded policy.
    ///
    /// Writes the context to `<selinuxfs>/context` and reads back the
    /// canonical form (e.g. category-set reordering for MCS). Mirrors
    /// libselinux's `security_canonicalize_context_raw`.
    ///
    /// Older kernels that don't implement the readback respond with
    /// `EINVAL` on the read; in that case the input string is returned
    /// unchanged — same fallback libselinux applies.
    pub fn canonicalize_context_raw(&self, ctx: &str) -> Result<String> {
        use std::io::{Read, Write};
        use std::os::unix::fs::OpenOptionsExt;

        let context_path = self.path.join("context");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(&context_path)
            .map_err(|err| Error::from_io_path("open", &context_path, err))?;

        // libselinux bounds the buffer to one page. Match exactly so a
        // pathologically long context returns the same error shape.
        if ctx.len() + 1 > self.page_size {
            return Err(Error::invalid_data(
                "canonicalize_context: context too long",
            ));
        }

        let mut wbuf = Vec::with_capacity(ctx.len() + 1);
        wbuf.extend_from_slice(ctx.as_bytes());
        wbuf.push(0);

        if let Err(e) = file.write_all(&wbuf) {
            return match e.raw_os_error() {
                Some(libc::EINVAL) => Err(Error::invalid_data(
                    "canonicalize_context: rejected by policy",
                )),
                _ => Err(Error::from_io_path("write", &context_path, e)),
            };
        }

        let mut rbuf = vec![0u8; self.page_size - 1];
        let n = match file.read(&mut rbuf) {
            Ok(n) => n,
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                // Pre-extended-interface kernel — original context is
                // already canonical as far as this kernel is concerned.
                return Ok(ctx.to_owned());
            }
            Err(e) => return Err(Error::from_io_path("read", &context_path, e)),
        };

        // Kernel writes a NUL-terminated string. Trim trailing NULs the
        // same way `compute_create_raw` does.
        let end = rbuf[..n].iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        let s = std::str::from_utf8(&rbuf[..end])
            .map_err(|e| Error::not_utf8("selinuxfs_write_read", e))?
            .to_owned();
        Ok(s)
    }

    /// Open `<mount>/<leaf>` and run the transactional write-then-read
    /// the kernel exposes on `create` / `member` / `relabel` / `user`.
    /// Returns the raw bytes the kernel wrote back (NUL terminator
    /// and all — callers post-process per file's framing).
    ///
    /// When `read_back` is `false` the file is opened write-only,
    /// matching `validatetrans` semantics: success of the write IS
    /// the answer, and no readback is attempted.
    ///
    /// `payload` is sent verbatim; callers append a trailing NUL when
    /// the kernel leaf requires it (only `context` does, per
    /// libselinux's `strlen+1` convention).
    fn selinuxfs_write_read(&self, leaf: &str, payload: &[u8], read_back: bool) -> Result<Vec<u8>> {
        use std::io::{Read, Write};
        use std::os::unix::fs::OpenOptionsExt;

        let path = self.path.join(leaf);
        let mut file = std::fs::OpenOptions::new()
            .read(read_back)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(&path)
            .map_err(|err| Error::from_io_path("open", &path, err))?;

        file.write_all(payload)
            .map_err(|err| Error::from_io_path("write", &path, err))?;

        if !read_back {
            return Ok(Vec::new());
        }

        let mut buf = vec![0u8; self.page_size];
        let n = file
            .read(&mut buf[..])
            .map_err(|err| Error::from_io_path("read", &path, err))?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Ask the kernel what context a newly-created object of `tclass`
    /// inherits when subject `scon` operates on parent/target `tcon`.
    /// Wraps the `<selinuxfs>/create` transactional read/write — the
    /// same mechanism libselinux's `security_compute_create` uses.
    ///
    /// Returns the raw resulting context string. Callers that need the
    /// trans (display) form should pipe the result through
    /// [`crate::trans::raw_to_trans_context`].
    pub fn compute_create_raw(
        &self,
        scon: &str,
        tcon: &str,
        tclass: SecurityClass,
    ) -> Result<String> {
        self.compute_create_name_raw(scon, tcon, tclass, None)
    }

    /// [`Self::compute_create_raw`] for an object called `name`, so the
    /// policy's name-based `type_transition` rules apply. Equivalent to
    /// libselinux's `security_compute_create_name_raw`; `None` is
    /// `security_compute_create_raw`.
    ///
    /// The name is sent percent-encoded, as libselinux's
    /// `object_name_encode` does it. A request longer than a page fails
    /// with [`Error::Overflow`].
    pub fn compute_create_name_raw(
        &self,
        scon: &str,
        tcon: &str,
        tclass: SecurityClass,
        name: Option<&std::ffi::OsStr>,
    ) -> Result<String> {
        use std::os::unix::ffi::OsStrExt;

        let kclass = crate::stringrep::unmap_class(tclass);
        let mut payload = format!("{} {} {}", scon, tcon, kclass.value()).into_bytes();
        if let Some(name) = name {
            encode_object_name(name.as_bytes(), &mut payload);
        }
        // libselinux formats into one page and keeps room for its NUL.
        if payload.len() >= self.page_size {
            return Err(Error::overflow());
        }
        let buf = self.selinuxfs_write_read("create", &payload, /* read_back = */ true)?;
        parse_single_context(&buf)
    }

    /// Polyinstantiation member context: ask the kernel what context
    /// `tcon` should land in when reached from `scon` of `tclass`.
    /// Equivalent to libselinux's `security_compute_member_raw` via
    /// `<selinuxfs>/member`.
    pub fn compute_member_raw(
        &self,
        scon: &str,
        tcon: &str,
        tclass: SecurityClass,
    ) -> Result<String> {
        let payload = format!("{} {} {}", scon, tcon, tclass.unmap());
        let buf =
            self.selinuxfs_write_read("member", payload.as_bytes(), /* read_back = */ true)?;
        parse_single_context(&buf)
    }

    /// Relabel decision: ask the kernel what context `tcon` becomes
    /// when relabeled by `scon` of `tclass`. Equivalent to
    /// libselinux's `security_compute_relabel_raw` via
    /// `<selinuxfs>/relabel`.
    pub fn compute_relabel_raw(
        &self,
        scon: &str,
        tcon: &str,
        tclass: SecurityClass,
    ) -> Result<String> {
        let payload = format!("{} {} {}", scon, tcon, tclass.unmap());
        let buf =
            self.selinuxfs_write_read("relabel", payload.as_bytes(), /* read_back = */ true)?;
        parse_single_context(&buf)
    }

    /// Validate that the policy permits transitioning `target` of
    /// `tclass` from the `old` context to the `new` context.
    /// Equivalent to libselinux's `security_validatetrans_raw` via
    /// `<selinuxfs>/validatetrans`.
    ///
    /// Returns `Ok(())` when the transition is allowed; surfaces
    /// `Err(Error::Io)` carrying `EACCES` when the policy denies it.
    pub fn validate_transition_raw(
        &self,
        old: &str,
        new: &str,
        target: &str,
        tclass: SecurityClass,
    ) -> Result<()> {
        // Kernel payload format: "scon tcon tclass newcon" — see
        // libselinux/src/validatetrans.c (`"%s %s %hu %s"`).
        // Semantic mapping for our caller: old=scon, target=tcon,
        // new=newcon. Mis-ordering here yielded EINVAL on every
        // call before this fix.
        let payload = format!("{} {} {} {}", old, target, tclass.unmap(), new);
        self.selinuxfs_write_read(
            "validatetrans",
            payload.as_bytes(),
            /* read_back = */ false,
        )?;
        Ok(())
    }

    /// Reachable contexts for `seuser` from `fromcon`. Equivalent to
    /// libselinux's `security_compute_user_raw` via `<selinuxfs>/user`.
    ///
    /// The kernel framing is `"<count>\0<ctx1>\0<ctx2>\0...\0"`. The
    /// returned vector is in kernel order (libselinux's
    /// `get_ordered_context_list` re-sorts; this raw helper does not).
    pub fn compute_user_raw(&self, fromcon: &str, seuser: &str) -> Result<Vec<String>> {
        let payload = format!("{} {}", fromcon, seuser);
        let buf =
            self.selinuxfs_write_read("user", payload.as_bytes(), /* read_back = */ true)?;
        parse_user_list(&buf)
    }
}

/// Single-digit selinuxfs flag files (`checkreqprot`,
/// `reject_unknown`, `deny_unknown`). `0` / `1` map to `false` /
/// `true`; anything else is a kernel/buggy condition reported as
/// `InvalidData`.
fn read_selinuxfs_bool(mount: &std::path::Path, leaf: &str) -> Result<bool> {
    let p = mount.join(leaf);
    let s = std::fs::read_to_string(&p).map_err(|e| Error::from_io_path("read", &p, e))?;
    match s.trim() {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(Error::invalid_data("read_selinuxfs_bool: unexpected value")),
    }
}

/// Write `data` to `<mount>/<leaf>` in one `write`, as libselinux's
/// selinuxfs writers do; a selinuxfs file takes the whole buffer or
/// fails, so a short write is reported as an error.
pub(crate) fn write_selinuxfs(mount: &std::path::Path, leaf: &str, data: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let p = mount.join(leaf);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(&p)
        .map_err(|e| Error::from_io_path("open", &p, e))?;
    let written = file
        .write(data)
        .map_err(|e| Error::from_io_path("write", &p, e))?;
    if written != data.len() {
        return Err(Error::from_io_path(
            "write",
            &p,
            std::io::Error::from(std::io::ErrorKind::WriteZero),
        ));
    }
    Ok(())
}

/// Whitelist guard for `initial_sid_context` — alphanumeric or
/// underscore. Tighter than libselinux's "no slash" rule, but the
/// initial-SID name set in the kernel is fixed and known.
fn is_initial_sid_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Append ` <name>` to a `<selinuxfs>/create` request, encoded as
/// libselinux's `object_name_encode` does: ASCII letters and digits and
/// `-._~` as they are (C-locale `isalnum`), a space as `+`, any other
/// byte as `%XX` with upper-case hex.
fn encode_object_name(name: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push(b' ');
    for &b in name {
        match b {
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'-' | b'.' | b'_' | b'~' => out.push(b),
            b' ' => out.push(b'+'),
            _ => {
                out.extend_from_slice(&[b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 0xf)]])
            }
        }
    }
}

/// Parse a NUL-terminated single-context response from selinuxfs.
/// Trims trailing NULs and turns the bytes into a UTF-8 string.
fn parse_single_context(buf: &[u8]) -> Result<String> {
    let end = buf.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    Ok(std::str::from_utf8(&buf[..end])
        .map_err(|e| Error::not_utf8("parse_single_context", e))?
        .to_owned())
}

/// Parse the `<count>\0<ctx1>\0<ctx2>\0...` framing used by the
/// `<selinuxfs>/user` interface. Returns one entry per context.
fn parse_user_list(buf: &[u8]) -> Result<Vec<String>> {
    // First NUL-terminated chunk = decimal count.
    let mut it = buf.split(|b| *b == 0);
    let head = it.next().unwrap_or(&[]);
    let count_str =
        std::str::from_utf8(head).map_err(|e| Error::not_utf8("parse_user_list: count", e))?;
    let count: usize = count_str
        .parse()
        .map_err(|_| Error::invalid_data("compute_user_raw: bad count header"))?;

    // `count` comes from the kernel; each entry takes at least two
    // bytes of `buf`, so a larger count is a truncated list anyway.
    let mut out = Vec::with_capacity(count.min(buf.len()));
    for chunk in it {
        if out.len() == count {
            break;
        }
        if chunk.is_empty() {
            continue;
        }
        out.push(
            std::str::from_utf8(chunk)
                .map_err(|e| Error::not_utf8("parse_user_list: ctx", e))?
                .to_owned(),
        );
    }
    if out.len() < count {
        return Err(Error::invalid_data(
            "compute_user_raw: truncated context list",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_names_are_encoded_like_libselinux() {
        let enc = |name: &[u8]| {
            let mut out = Vec::new();
            encode_object_name(name, &mut out);
            String::from_utf8(out).unwrap()
        };
        assert_eq!(enc(b".ssh"), " .ssh");
        assert_eq!(enc(b"a-Z_9~"), " a-Z_9~");
        assert_eq!(enc(b"my file"), " my+file");
        assert_eq!(enc(b"a/b+c%"), " a%2Fb%2Bc%25");
        assert_eq!(enc(b"\xff\x00"), " %FF%00");
        assert_eq!(enc(b""), " ");
    }

    #[test]
    fn test_selinux() {
        // Skip cleanly on hosts without an SELinux mount — the test
        // is for behaviour parity once it succeeds, not for proving
        // SELinux exists.
        let selinux = match Selinux::as_self() {
            Ok(s) => s,
            Err(_) => return,
        };
        println!("{:?}", selinux.page_size());
        println!("{:?}", selinux.mount_path());
    }

    /// `parse_single_context` strips the kernel's trailing NULs and
    /// produces the wrapping `String` cleanly. Used by member /
    /// relabel readback.
    #[test]
    fn parse_single_context_strips_trailing_nuls() {
        let raw = b"system_u:object_r:tmp_t:s0\0\0\0";
        assert_eq!(
            parse_single_context(raw).unwrap(),
            "system_u:object_r:tmp_t:s0"
        );
        // Empty buffer is the well-defined "no context yet" form.
        assert_eq!(parse_single_context(&[]).unwrap(), "");
        // Bytes with no trailing NUL still parse.
        assert_eq!(
            parse_single_context(b"user_u:user_r:user_t").unwrap(),
            "user_u:user_r:user_t"
        );
    }

    /// `parse_user_list` decodes the `<count>\0<ctx1>\0<ctx2>...`
    /// framing the kernel uses on `<selinuxfs>/user`.
    #[test]
    fn parse_user_list_decodes_count_prefixed_framing() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"3\0");
        buf.extend_from_slice(b"system_u:system_r:init_t:s0\0");
        buf.extend_from_slice(b"system_u:system_r:cron_t:s0\0");
        buf.extend_from_slice(b"system_u:system_r:bin_t:s0\0");
        let out = parse_user_list(&buf).unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(out[0], "system_u:system_r:init_t:s0");
        assert_eq!(out[2], "system_u:system_r:bin_t:s0");
    }

    /// Truncated payload (count says 3, buffer has 1) is an error.
    #[test]
    fn parse_user_list_rejects_truncated() {
        let buf = b"3\0first\0";
        assert!(parse_user_list(buf).is_err());
    }

    /// Zero-count is an empty Vec, no error.
    #[test]
    fn parse_user_list_zero_count_is_empty() {
        assert_eq!(parse_user_list(b"0\0").unwrap(), Vec::<String>::new());
    }

    /// `is_initial_sid_byte` matches `[A-Za-z0-9_]` only.
    #[test]
    fn initial_sid_byte_whitelist() {
        assert!(is_initial_sid_byte(b'a'));
        assert!(is_initial_sid_byte(b'Z'));
        assert!(is_initial_sid_byte(b'7'));
        assert!(is_initial_sid_byte(b'_'));
        for bad in b"/.- :".iter() {
            assert!(
                !is_initial_sid_byte(*bad),
                "byte {:?} must be rejected",
                *bad as char
            );
        }
    }

    /// `read_selinuxfs_bool` understands `0` / `1` (optionally with
    /// trailing whitespace) and rejects everything else.
    #[test]
    fn read_selinuxfs_bool_recognizes_0_and_1() {
        use std::io::Write;
        let dir = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let pid = std::process::id();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);

        for (contents, want) in &[("0\n", Some(false)), ("1\n", Some(true)), ("garbage", None)] {
            let p = dir.join(format!(
                "rsguard-fsbool-{}-{}-{}",
                pid,
                nonce,
                want.is_some()
            ));
            let leaf = p.file_name().unwrap().to_owned();
            let parent = p.parent().unwrap();
            let mut f = std::fs::File::create(&p).expect("create fixture");
            f.write_all(contents.as_bytes()).expect("write fixture");
            let got = read_selinuxfs_bool(parent, leaf.to_str().unwrap());
            let _ = std::fs::remove_file(&p);
            match (got, want) {
                (Ok(b), Some(w)) => assert_eq!(b, *w, "input {:?}", contents),
                (Err(_), None) => {}
                (a, b) => panic!("disagreement on {:?}: got {:?}, want {:?}", contents, a, b),
            }
        }
    }
}
