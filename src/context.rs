// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

use std::sync::{Arc, OnceLock};

use rustix::process::Pid;

use crate::{errors::*, init::Selinux, procattr::ProcAttr, SecurityClass};

/// A SELinux security context, in single-representation form.
///
/// The kernel only ever stores raw contexts; the trans (translated)
/// form is a userland convenience that exists only when `mcstransd`
/// (`setrans`) is reachable. rsguard keeps the raw form as the single
/// source of truth and derives the trans form on demand the first
/// time [`trans`](Self::trans) is called.
///
/// Two `SecurityContext`s built from identical raw bytes compare
/// equal regardless of whether their trans form has been materialized.
#[derive(Clone)]
pub struct SecurityContext {
    raw: Arc<str>,
    /// Lazily computed trans form. `None` (uninitialized) means
    /// `trans()` has not been called yet; calling it populates this
    /// with the setrans result (or a clone of `raw` if setrans is
    /// unavailable).
    trans: OnceLock<Arc<str>>,
}

/// Ordering of two raw contexts that ignores the user field.
///
/// Exactly mirrors libselinux's `selinux_file_context_cmp`: locate the
/// first `:` on each side and lexically compare the remainder
/// (`:role:type:level…`, leading `:` included on both, so it cancels).
/// A context with no `:` at all sorts before one that has one.
///
/// The earlier positional field-by-field split diverged whenever a `:`
/// separator interleaved with differing field contents — e.g.
/// `u:r:t:s0` vs `u:r:t-s0` ordered opposite to upstream — because the
/// remainder comparison treats `:` (0x3a) and `-` (0x2d) as ordinary
/// bytes at the position where they differ.
fn cmp_ignoring_user(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let rest_a = a.find(':').map(|i| &a[i..]);
    let rest_b = b.find(':').map(|i| &b[i..]);
    match (rest_a, rest_b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(x), Some(y)) => x.as_bytes().cmp(y.as_bytes()),
    }
}

/// The components of a raw context, split as libselinux's
/// `context_new` splits them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ContextParts<'a> {
    pub(crate) user: &'a str,
    pub(crate) role: &'a str,
    /// `None` when the string ends right after the second `:`
    /// (`u:r:`), where `context_new` leaves the type `NULL`.
    pub(crate) type_: Option<&'a str>,
    /// Everything after the third `:`, which may contain `:` itself.
    /// `None` when there is no third `:` or nothing follows it.
    pub(crate) range: Option<&'a str>,
}

impl ContextParts<'_> {
    /// The string libselinux's `context_str` builds: the components
    /// joined by `:`, leaving out the missing ones.
    pub(crate) fn join(&self) -> String {
        let mut out = format!("{}:{}", self.user, self.role);
        for part in [self.type_, self.range].into_iter().flatten() {
            out.push(':');
            out.push_str(part);
        }
        out
    }
}

/// Split `raw` with libselinux's `context_new` rules: two to five `:`,
/// no `\t`, `\n` or `\r`, and no space before the third `:`. The first
/// three components end at a `:`; the rest is the range. Empty
/// components (`u::t`) are accepted, as `context_new` accepts them.
pub(crate) fn split_context(raw: &str) -> Result<ContextParts<'_>> {
    let mut colons = 0;
    for b in raw.bytes() {
        match b {
            b':' => colons += 1,
            b'\t' | b'\n' | b'\r' => return Err(Error::UnexpectedSecurityContextFormat),
            b' ' if colons < 3 => return Err(Error::UnexpectedSecurityContextFormat),
            _ => {}
        }
    }
    if !(2..=5).contains(&colons) {
        return Err(Error::UnexpectedSecurityContextFormat);
    }
    let (user, rest) = raw
        .split_once(':')
        .ok_or(Error::UnexpectedSecurityContextFormat)?;
    let (role, rest) = rest
        .split_once(':')
        .ok_or(Error::UnexpectedSecurityContextFormat)?;
    let (type_, range) = match rest.split_once(':') {
        Some((ty, range)) => (Some(ty), Some(range).filter(|r| !r.is_empty())),
        None => (Some(rest).filter(|t| !t.is_empty()), None),
    };
    Ok(ContextParts {
        user,
        role,
        type_,
        range,
    })
}

/// Rebuild a raw context with one component replaced, as libselinux's
/// `context_*_set` followed by `context_str`.
///
/// `idx` is the zero-based component index (`0=user, 1=role, 2=type,
/// 3=range`). A missing range is added.
///
/// Rejects:
/// - `raw` that [`split_context`] rejects, or that has no type
///   component, unless the type is the one being set
/// - `new_value` empty
/// - `new_value` containing `\t`, `\n` or `\r`, or, for user, role and
///   type, `:` or a space — libselinux's `set_comp` rejects the same.
///   The range may contain `:` (e.g. `s0-s0:c0.c1023`).
fn replace_segment(raw: &str, idx: usize, new_value: &str) -> Result<String> {
    if idx > 3 || new_value.is_empty() {
        return Err(Error::UnexpectedSecurityContextFormat);
    }
    // Raised here rather than later by the kernel.
    if new_value
        .bytes()
        .any(|b| b == b'\t' || b == b'\n' || b == b'\r')
    {
        return Err(Error::UnexpectedSecurityContextFormat);
    }
    if idx < 3 && (new_value.contains(':') || new_value.contains(' ')) {
        return Err(Error::UnexpectedSecurityContextFormat);
    }
    let mut parts = split_context(raw)?;
    match idx {
        0 => parts.user = new_value,
        1 => parts.role = new_value,
        2 => parts.type_ = Some(new_value),
        _ => parts.range = Some(new_value),
    }
    // libselinux's `context_str` would drop the missing type and shift
    // the range into its place.
    if parts.type_.is_none() {
        return Err(Error::UnexpectedSecurityContextFormat);
    }
    Ok(parts.join())
}

impl PartialEq for SecurityContext {
    fn eq(&self, other: &Self) -> bool {
        // Equality is defined on the kernel-side bytes — the trans
        // form is a display detail and may be materialized on one
        // side but not the other.
        self.raw == other.raw
    }
}

impl Eq for SecurityContext {}

impl std::hash::Hash for SecurityContext {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl std::fmt::Display for SecurityContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.raw)
    }
}

impl std::fmt::Debug for SecurityContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut dbg = f.debug_struct("SecurityContext");
        dbg.field("raw", &&*self.raw);
        if let Some(trans) = self.trans.get() {
            dbg.field("trans", &&**trans);
        }
        dbg.finish()
    }
}

impl std::str::FromStr for SecurityContext {
    type Err = Error;

    /// Parse a trans-form context string. Equivalent to
    /// [`SecurityContext::parse`].
    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl SecurityContext {
    /// Get the current security context.
    ///
    /// Equivalent to libselinux's `getcon`. Routes through
    /// [`ProcAttr::Current.get`](crate::ProcAttr::get) so the read
    /// shares the same thread-local cache that
    /// [`ProcAttr::set`](crate::ProcAttr::set) populates.
    pub fn current() -> Result<Self> {
        ProcAttr::Current.get().and_then(|opt| {
            opt.ok_or_else(|| Error::operation_failed("SecurityContext::current: empty"))
        })
    }

    /// Get the security context of the specified process ID.
    ///
    /// Equivalent to libselinux's `getpidcon`.
    pub fn of_pid(pid: Pid) -> Result<Self> {
        crate::procattr::getpidcon(pid).and_then(|opt| {
            opt.ok_or_else(|| Error::operation_failed("SecurityContext::of_pid: empty"))
        })
    }

    /// Borrow the raw (kernel-side) context string. Always available
    /// and never allocates.
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Borrow the trans (translated / display) form. On first call
    /// this consults `setrans` to derive the form; subsequent calls
    /// are O(1). When `setrans` is unavailable the trans form falls
    /// back to a clone of the raw form, matching libselinux behavior.
    pub fn trans(&self) -> &str {
        self.trans
            .get_or_init(|| {
                crate::trans::raw_to_trans_context(&self.raw)
                    .map(|s| Arc::<str>::from(s.as_str()))
                    .unwrap_or_else(|_| self.raw.clone())
            })
            .as_ref()
    }

    /// Equivalent to [`raw`](Self::raw). Provided so `&ctx.as_str()`
    /// reads naturally where a generic string view is expected, and
    /// matches the form [`Display`](std::fmt::Display) emits.
    pub fn as_str(&self) -> &str {
        self.raw()
    }

    /// Build a `SecurityContext` from a raw (kernel-side) string.
    /// The trans form is left unmaterialized; it will be computed
    /// the first time [`trans`](Self::trans) is called.
    ///
    /// Takes anything that becomes an `Arc<str>`: building one copies
    /// the bytes into a fresh allocation either way, so a caller holding
    /// a `&str` passes it as is rather than making a `String` first.
    pub(crate) fn from_raw(raw: impl Into<Arc<str>>) -> Self {
        Self {
            raw: raw.into(),
            trans: OnceLock::new(),
        }
    }

    /// Build a `SecurityContext` from a raw form with a pre-computed
    /// trans form. Use when both representations are already known
    /// (e.g. policy-side lookup that emits the pair) to avoid the
    /// later setrans round-trip.
    pub(crate) fn from_raw_with_trans(
        raw: impl Into<Arc<str>>,
        trans: impl Into<Arc<str>>,
    ) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(trans.into());
        Self {
            raw: raw.into(),
            trans: cell,
        }
    }

    /// Return a cheaply-cloneable reference to the inner raw `Arc<str>`.
    /// Used by the AVC sidtab to key by shared ownership without
    /// copying the bytes.
    pub(crate) fn raw_arc(&self) -> Arc<str> {
        self.raw.clone()
    }

    /// Validate a trans-form context string against the loaded policy
    /// and wrap it in a `SecurityContext`. Use this for context strings
    /// that came from user input, CLI flags, configuration files, or
    /// any other untrusted source — a successful return guarantees the
    /// kernel will later accept the same string in `setfilecon` /
    /// `setexeccon` / etc.
    ///
    /// Equivalent to libselinux's `security_check_context` followed by
    /// `selinux_trans_to_raw_context` to populate the raw form.
    pub fn parse(trans_form: &str) -> Result<Self> {
        let raw = crate::trans::trans_to_raw_context(trans_form)?;
        Selinux::as_self()?.check_context_raw(&raw)?;
        Ok(Self::from_raw_with_trans(raw, trans_form))
    }

    /// Raw-form counterpart of [`parse`](Self::parse). Use when the
    /// caller already holds the kernel-side form (e.g. read straight
    /// off a `security.selinux` xattr). The trans form is left
    /// unmaterialized — calling [`trans`](Self::trans) later will
    /// consult `setrans`, falling back to the raw form on hosts
    /// without `mcstransd`.
    pub fn parse_raw(raw_form: &str) -> Result<Self> {
        Selinux::as_self()?.check_context_raw(raw_form)?;
        Ok(Self::from_raw(raw_form))
    }

    /// Re-validate this context against the *current* loaded policy.
    /// Equivalent to libselinux's `security_check_context_raw` on the
    /// raw form. A context that validated at construction time can
    /// later be rejected if the policy reloads with stricter rules —
    /// long-lived processes that hold cached contexts can use this to
    /// confirm a stored value is still acceptable.
    pub fn validate(&self) -> Result<()> {
        crate::check::check_context_raw(&self.raw)
    }

    /// Canonicalize this context against the loaded policy and return
    /// the result as a fresh `SecurityContext`. Equivalent to
    /// libselinux's `security_canonicalize_context_raw` followed by
    /// `selinux_raw_to_trans_context`. Use the result when comparing
    /// contexts for equality, since two equivalent contexts (e.g.
    /// `s0:c1,c2` vs `s0:c2,c1`) can have non-identical raw forms.
    pub fn canonicalize(&self) -> Result<Self> {
        let canon_raw = crate::check::canonicalize_context_raw(&self.raw)?;
        Ok(Self::from_raw(canon_raw))
    }

    /// The *user* component (the text before the first `:`). Equivalent
    /// to libselinux's `context_new` followed by `context_user_get`, and
    /// the selinux crate's `OpaqueSecurityContext::user`.
    ///
    /// The raw form is split as `context_new` splits it: two to five
    /// `:`, no `\t`, `\n` or `\r`, and no space before the third `:`.
    /// Returns [`Error::UnexpectedSecurityContextFormat`] for any other
    /// string. A `SecurityContext` read from an xattr or a
    /// `file_contexts` line has not been checked against these rules.
    pub fn user(&self) -> Result<&str> {
        split_context(&self.raw).map(|p| p.user)
    }

    /// The *role* component. Equivalent to libselinux's
    /// `context_role_get`; fails as [`user`](Self::user) does.
    pub fn role(&self) -> Result<&str> {
        split_context(&self.raw).map(|p| p.role)
    }

    /// The *type* component. Equivalent to libselinux's
    /// `context_type_get` and the selinux crate's
    /// `OpaqueSecurityContext::the_type`.
    ///
    /// Fails as [`user`](Self::user) does, and also for a raw form that
    /// ends right after the second `:` (`u:r:`), which has no type.
    pub fn type_(&self) -> Result<&str> {
        split_context(&self.raw)?
            .type_
            .ok_or(Error::UnexpectedSecurityContextFormat)
    }

    /// The *range* component: everything after the third `:`, so an MLS
    /// range keeps its own `:` (`s0-s0:c0.c1023`). `None` for a context
    /// without one (`u:r:t`, or `u:r:t:` with nothing after the `:`).
    /// Equivalent to libselinux's `context_range_get`; fails as
    /// [`user`](Self::user) does.
    ///
    /// This is the raw range. For the form mcstrans displays, pass it
    /// to [`raw_to_trans_context`](crate::raw_to_trans_context).
    pub fn range(&self) -> Result<Option<&str>> {
        split_context(&self.raw).map(|p| p.range)
    }

    /// Return a copy of this context with the *type* component replaced
    /// by `new_type`. The user, role, and any range are preserved.
    /// Mirrors libselinux's `context_type_set`.
    ///
    /// Used by `setexecfilecon`-style flows to synthesize a fallback
    /// transition context when the policy declares no automatic
    /// transition for the target binary.
    ///
    /// Returns [`Error::UnexpectedSecurityContextFormat`] when the raw
    /// form fails as in [`user`](Self::user), or when `new_type` is
    /// empty or contains `:` or a space. No policy validation is
    /// performed on the result — pair with [`validate`](Self::validate)
    /// if the result will cross a kernel boundary.
    pub fn with_type(&self, new_type: &str) -> Result<Self> {
        replace_segment(&self.raw, 2, new_type).map(Self::from_raw)
    }

    /// Return a copy of this context with the *user* component
    /// replaced. Mirrors libselinux's `context_user_set` and the
    /// selinux crate's `set_user_str`.
    ///
    /// Returns [`Error::UnexpectedSecurityContextFormat`] when the raw
    /// form fails as in [`type_`](Self::type_), or when `new_user` is
    /// empty or contains `:` or a space. No policy validation is
    /// performed — pair with [`validate`](Self::validate) if the result
    /// will cross a kernel boundary.
    pub fn with_user(&self, new_user: &str) -> Result<Self> {
        replace_segment(&self.raw, 0, new_user).map(Self::from_raw)
    }

    /// Return a copy of this context with the *role* component
    /// replaced. Mirrors libselinux's `context_role_set` and the
    /// selinux crate's `set_role_str`.
    ///
    /// Same error conditions as [`with_user`](Self::with_user).
    pub fn with_role(&self, new_role: &str) -> Result<Self> {
        replace_segment(&self.raw, 1, new_role).map(Self::from_raw)
    }

    /// Return a copy of this context with the *range* component (the
    /// MLS level — fourth `:`-separated field) replaced. Mirrors
    /// libselinux's `context_range_set` and the selinux crate's
    /// `set_range_str`.
    ///
    /// On a 3-tuple input (no existing MLS level), the new range is
    /// appended — matching libselinux's behavior on
    /// non-MLS-but-policy-allows hosts. To strip the range, pass an
    /// empty string and the call is rejected; the convention is to
    /// build a fresh context without the trailing `:level` instead.
    ///
    /// Same other error conditions as [`with_user`](Self::with_user),
    /// except that the range may contain `:` and spaces.
    pub fn with_range(&self, new_range: &str) -> Result<Self> {
        replace_segment(&self.raw, 3, new_range).map(Self::from_raw)
    }

    /// `true` if this context's type appears in the policy's
    /// `customizable_types` file. Equivalent to libselinux's
    /// `is_context_customizable` and the selinux crate's
    /// `SecurityContext::is_customizable`.
    ///
    /// On a host that ships no `customizable_types` file the answer is
    /// always `Ok(false)` — the policy declares nothing customizable.
    /// Real IO failures propagate.
    pub fn is_customizable(&self) -> Result<bool> {
        crate::policy_files::is_customizable_type(self.type_()?)
    }

    /// `true` if this context's type appears in the policy's
    /// `securetty_types` file. Equivalent to libselinux's
    /// `selinux_check_securetty_context` and the selinux crate's
    /// `SecurityContext::check_securetty_context`.
    ///
    /// rsguard returns `Result<bool>` rather than the selinux crate's
    /// infallible `bool` so IO failures from a partially-readable
    /// `securetty_types` file surface to the caller. Missing file is
    /// still `Ok(false)` (no enumerated TTY types ⇒ none secure).
    pub fn check_securetty(&self) -> Result<bool> {
        crate::policy_files::is_securetty_type(self.type_()?)
    }

    /// Compare two contexts ignoring the *user* field — useful for
    /// "is this still the same role/type/level just under a different
    /// SELinux user?" sorting and grouping. Equivalent to libselinux's
    /// `selinux_file_context_cmp` and the selinux crate's
    /// `compare_user_insensitive`: the comparison is a byte-wise compare
    /// of everything from the first `:` onward, so MLS separators inside
    /// the range are treated as ordinary bytes (matching upstream).
    pub fn compare_user_insensitive(&self, other: &Self) -> std::cmp::Ordering {
        cmp_ignoring_user(&self.raw, &other.raw)
    }

    /// `true` when this context is in raw (kernel-side) form and a
    /// translation through `mcstransd` would produce a different
    /// display string. The selinux crate exposes the same heuristic
    /// to let callers decide whether to translate before showing a
    /// context to the user.
    ///
    /// When `mcstransd` is unreachable (the common case on non-MLS
    /// hosts) every context is "already its own display form" and
    /// the method returns `false`. The check is cheap on repeat
    /// calls — [`Self::trans`] caches the translated form.
    pub fn is_raw_format(&self) -> bool {
        if !crate::init::Selinux::has_trans() {
            return false;
        }
        let trans_form = self.trans();
        trans_form != &*self.raw
    }

    /// First reachable default context for `linux_user` reached from
    /// `self`. Equivalent to libselinux's `get_default_context` and
    /// the selinux crate's `SecurityContext::default_for_se_user`.
    ///
    /// The reachable list is built by reading
    /// `<contexts>/users/<linux_user>` then `<contexts>/default_contexts`,
    /// matching lines whose leading `<role>:<type>` equals `self`'s
    /// role / type, and validating each candidate against the loaded
    /// policy with `Selinux::check_context_raw`. The first surviving
    /// candidate is returned.
    pub fn default_for_se_user(&self, linux_user: &str) -> Result<Self> {
        self.ordered_contexts_for_se_user(linux_user)?
            .into_iter()
            .next()
            .ok_or_else(|| Error::operation_failed("default_for_se_user: no reachable context"))
    }

    /// All reachable contexts for `linux_user` from `self`, in
    /// libselinux's ordering. The first element matches
    /// [`Self::default_for_se_user`]. Equivalent to libselinux's
    /// `get_ordered_context_list` and the selinux crate's
    /// `SecurityContextList::of_se_user`.
    ///
    /// As in libselinux, when nothing is reachable — or `self` is not a
    /// `user:role:type[:range]` context — the list is the single
    /// failsafe context: `<linux_user>:` followed by the first line of
    /// the policy's `failsafe_context` file, checked against the policy.
    /// An error reading either context file is logged and the next one
    /// is tried, also as in libselinux. `Err` only when the failsafe
    /// context fails too.
    pub fn ordered_contexts_for_se_user(&self, linux_user: &str) -> Result<Vec<Self>> {
        self.ordered_contexts_in(crate::PolicyRoot::system(), linux_user, None)
    }

    /// [`Self::ordered_contexts_for_se_user`] from the files of `root`,
    /// with `level` (a lookup that names one) also applied to the
    /// failsafe context, as libselinux 3.12 does (fb81f2f5). The
    /// candidates are checked against the running policy either way.
    pub(crate) fn ordered_contexts_in(
        &self,
        root: &crate::PolicyRoot,
        linux_user: &str,
        level: Option<&str>,
    ) -> Result<Vec<Self>> {
        let selinux = Selinux::as_self()?;
        let paths = root.paths();
        let mut reachable: Vec<String> = Vec::new();

        // A starting context that `context_new` rejects, or one without
        // a type, goes to the failsafe context, as in libselinux.
        let from = split_context(&self.raw)
            .ok()
            .and_then(|p| Some((p.role, p.type_?, p.range)));
        if let Some((fromrole, fromtype, fromlevel)) = from {
            // The per-user file <contexts>/users/<linux_user>, then the
            // global <contexts>/default_contexts. A name that is not a
            // plain file name skips the per-user file: `Path::join`
            // would let an absolute name replace the directory.
            let per_user = crate::seusers::is_file_name(linux_user)
                .then(|| paths.user_contexts().join(linux_user));
            let files = per_user
                .as_deref()
                .into_iter()
                .chain([paths.default_context()]);
            for file in files {
                // Found through the configuration roots; a file no root
                // has is skipped.
                match root.read_optional(file) {
                    Ok(Some(data)) => crate::policy_files::process_ordered_context_file(
                        &data,
                        fromrole,
                        fromtype,
                        fromlevel,
                        linux_user,
                        selinux,
                        &mut reachable,
                    ),
                    Ok(None) => {}
                    Err(e) => log::error!(
                        "ordered_contexts_for_se_user: error in processing {}: {e}",
                        file.display()
                    ),
                }
            }
        }

        if reachable.is_empty() {
            let failsafe = crate::policy_files::failsafe_context(root, linux_user, level, selinux)?;
            return Ok(vec![Self::from_raw(failsafe)]);
        }
        Ok(reachable.into_iter().map(Self::from_raw).collect())
    }

    /// Reachable contexts restricted to a specific role. Returns the
    /// first one libselinux's ordering would prefer. Equivalent to
    /// libselinux's `get_default_context_with_role`.
    pub fn default_for_se_user_with_role(&self, linux_user: &str, role: &str) -> Result<Self> {
        self.default_with_role_in(crate::PolicyRoot::system(), linux_user, role, None)
    }

    pub(crate) fn default_with_role_in(
        &self,
        root: &crate::PolicyRoot,
        linux_user: &str,
        role: &str,
        level: Option<&str>,
    ) -> Result<Self> {
        for ctx in self.ordered_contexts_in(root, linux_user, level)? {
            if ctx.role().is_ok_and(|r| r == role) {
                return Ok(ctx);
            }
        }
        Err(Error::operation_failed(
            "default_for_se_user_with_role: no matching role",
        ))
    }

    /// Restrict the search to `role` and override the MLS level with
    /// `level` before resolving. Equivalent to libselinux's
    /// `get_default_context_with_rolelevel`.
    ///
    /// When no context is reachable, the failsafe context gets `level`
    /// too before it is checked, as in libselinux 3.12 (fb81f2f5); 3.11
    /// returned the failsafe file's range unchanged.
    pub fn default_for_se_user_with_role_level(
        &self,
        linux_user: &str,
        role: &str,
        level: &str,
    ) -> Result<Self> {
        self.with_range(level)?.default_with_role_in(
            crate::PolicyRoot::system(),
            linux_user,
            role,
            Some(level),
        )
    }

    /// [`Self::ordered_contexts_for_se_user`] with the MLS level of
    /// `self` replaced by `level` first. Equivalent to libselinux's
    /// `get_ordered_context_list_with_level` and the selinux crate's
    /// `SecurityContextList::of_se_user` with a level.
    ///
    /// When no context is reachable, the failsafe context gets `level`
    /// too, as in libselinux 3.12 (fb81f2f5). Fails without trying the
    /// failsafe context when `self` is not a context
    /// [`with_range`](Self::with_range) accepts, as libselinux fails
    /// when `context_new` rejects the starting context.
    pub fn ordered_contexts_for_se_user_with_level(
        &self,
        linux_user: &str,
        level: &str,
    ) -> Result<Vec<Self>> {
        self.with_range(level)?.ordered_contexts_in(
            crate::PolicyRoot::system(),
            linux_user,
            Some(level),
        )
    }

    /// The first context of
    /// [`ordered_contexts_for_se_user_with_level`](Self::ordered_contexts_for_se_user_with_level).
    /// Equivalent to libselinux's `get_default_context_with_level` and
    /// the selinux crate's `SecurityContext::default_for_se_user` with a
    /// level.
    pub fn default_for_se_user_with_level(&self, linux_user: &str, level: &str) -> Result<Self> {
        self.ordered_contexts_for_se_user_with_level(linux_user, level)?
            .into_iter()
            .next()
            .ok_or_else(|| {
                Error::operation_failed("default_for_se_user_with_level: no reachable context")
            })
    }

    /// Polyinstantiation member context for `tcon` of `tclass`,
    /// reached from `self`. Equivalent to the selinux crate's
    /// `SecurityContext::of_polyinstantiation_member_decision`.
    pub fn compute_member(&self, tcon: &Self, tclass: SecurityClass) -> Result<Self> {
        let raw = Selinux::as_self()?.compute_member_raw(&self.raw, &tcon.raw, tclass)?;
        Ok(Self::from_raw(raw))
    }

    /// The kernel's access decision for `self` doing `requested` on
    /// `tcon` of `tclass`, without the AVC and without auditing.
    /// Equivalent to libselinux's `security_compute_av_flags` and the
    /// selinux crate's `SecurityContext::query_access_decision`. See
    /// [`Selinux::compute_av_flags_raw`].
    pub fn compute_av(
        &self,
        tcon: &Self,
        tclass: SecurityClass,
        requested: crate::AccessVector,
    ) -> Result<crate::AvDecision> {
        Selinux::as_self()?.compute_av_flags_raw(&self.raw, &tcon.raw, tclass, requested)
    }

    /// Labeling decision: the context a new object of `tclass` gets
    /// when `self` creates it in `tcon` (typically the parent
    /// directory). Equivalent to libselinux's `security_compute_create`.
    pub fn compute_create(&self, tcon: &Self, tclass: SecurityClass) -> Result<Self> {
        let raw = Selinux::as_self()?.compute_create_raw(&self.raw, &tcon.raw, tclass)?;
        Ok(Self::from_raw(raw))
    }

    /// [`Self::compute_create`] for an object called `name`, so the
    /// policy's name-based `type_transition` rules apply. Equivalent to
    /// libselinux's `security_compute_create_name` and the selinux
    /// crate's `SecurityContext::of_labeling_decision`.
    pub fn compute_create_with_name(
        &self,
        tcon: &Self,
        tclass: SecurityClass,
        name: impl AsRef<std::ffi::OsStr>,
    ) -> Result<Self> {
        let raw = Selinux::as_self()?.compute_create_name_raw(
            &self.raw,
            &tcon.raw,
            tclass,
            Some(name.as_ref()),
        )?;
        Ok(Self::from_raw(raw))
    }

    /// Relabel decision: ask the kernel what context `tcon` becomes
    /// when relabeled by `self` of `tclass`. Equivalent to the
    /// selinux crate's `SecurityContext::of_relabeling_decision`.
    pub fn compute_relabel(&self, tcon: &Self, tclass: SecurityClass) -> Result<Self> {
        let raw = Selinux::as_self()?.compute_relabel_raw(&self.raw, &tcon.raw, tclass)?;
        Ok(Self::from_raw(raw))
    }

    /// Validate that the loaded policy permits transitioning `target`
    /// of `tclass` from `self` to `new`. Equivalent to the selinux
    /// crate's `SecurityContext::validate_transition`.
    ///
    /// Returns `Ok(())` when allowed; on policy denial the underlying
    /// `EACCES` propagates as [`Error::Io`].
    pub fn validate_transition(
        &self,
        new: &Self,
        target: &Self,
        tclass: SecurityClass,
    ) -> Result<()> {
        Selinux::as_self()?.validate_transition_raw(&self.raw, &new.raw, &target.raw, tclass)
    }

    /// Compare a file's on-disk SELinux xattr against the policy
    /// default for its path, returning a [`crate::label::VerifyResult`]
    /// that distinguishes match / mismatch / no-policy-spec / no-xattr.
    ///
    /// Equivalent to the selinux crate's
    /// `SecurityContext::verify_file_context` — a composition of
    /// `LabelFile::lookup` + `lgetxattr` that's common enough to
    /// pre-bake. Operates on the symlink itself (`lstat` +
    /// `lgetxattr`), not its target.
    pub fn verify_file_context(
        path: &std::path::Path,
        label: &crate::LabelFile,
    ) -> Result<crate::label::VerifyResult> {
        use crate::errors::IoSource;
        use crate::label::VerifyResult;

        let st = rustix::fs::lstat(path).map_err(|e| Error::from_errno("lstat", e))?;
        let expected = match label.lookup(path, st.st_mode) {
            Ok(rec) => rec.into_context(),
            Err(Error::Io {
                source: IoSource::Io(ref ioerr),
                ..
            }) if ioerr.kind() == std::io::ErrorKind::NotFound => {
                return Ok(VerifyResult::NoPolicyMatch);
            }
            Err(e) => return Err(e),
        };

        let on_disk = match crate::xattr::SelinuxXattr::get_label(&crate::xattr::Symlink(path)) {
            Ok(c) => c,
            Err(Error::Io {
                source: IoSource::Errno(rustix::io::Errno::NODATA),
                ..
            }) => return Ok(VerifyResult::NoXattr),
            Err(e) => return Err(e),
        };

        if on_disk == expected {
            Ok(VerifyResult::Match)
        } else {
            Ok(VerifyResult::Mismatch { on_disk, expected })
        }
    }

    /// Check whether this context (as source) is permitted `permission` on
    /// `target` of class `target_class`. Equivalent to libselinux's
    /// `selinux_check_access` family — caches decisions in the AVC and
    /// transparently re-queries the kernel on misses.
    ///
    /// Returns:
    /// - `Ok(true)` when access is granted (policy says yes, or
    ///   enforcement is off so the AVC let the call through).
    /// - `Ok(false)` when policy denies the request **and** enforcement
    ///   is on. The AVC logs the denial unless policy marks it
    ///   `dontaudit` (see [`crate::AvcEvent`]).
    /// - `Ok(true)` as well when no selinuxfs is mounted, and when
    ///   `target_class` or `permission` is not in the loaded policy
    ///   while the policy allows unknown classes (`deny_unknown` = 0,
    ///   `handle_unknown allow`). The unknown name is logged at `error`.
    /// - `Err(_)` for an unknown class or permission under
    ///   `deny_unknown` = 1 (the name-lookup error), when selinuxfs is
    ///   mounted but [`Selinux::as_self`] fails (the AVC could not be
    ///   set up), and for failures such as a kernel I/O error from the
    ///   underlying `compute_av` query.
    ///
    /// These are libselinux's `selinux_check_access` results; it reads
    /// `deny_unknown` from selinuxfs, rsguard from the status page,
    /// which the kernel keeps equal.
    ///
    /// Note: in libselinux's API `selinux_check_access` reports denial
    /// via errno; rsguard collapses that path to `Ok(false)` for
    /// ergonomics — Rust callers can `if ctx.check_access(...)? { … }`
    /// without matching on a typed error.
    ///
    /// This is the call with a `NULL` `auditdata`; see
    /// [`check_access_with_audit`](Self::check_access_with_audit).
    pub fn check_access(
        &self,
        target: &Self,
        target_class: &str,
        permission: &str,
    ) -> Result<bool> {
        self.check_access_audit(target, target_class, permission, None)
    }

    /// [`check_access`](Self::check_access) with the caller's audit data,
    /// libselinux's `selinux_check_access(…, auditdata)`. `audit` is
    /// rendered only when the decision is audited; the text goes into
    /// the AVC log line after `for`, where libselinux puts what its
    /// `SELINUX_CB_AUDIT` callback writes, and into
    /// [`crate::AvcAccess::audit_data`].
    ///
    /// ```no_run
    /// use rsguard::SecurityContext;
    ///
    /// let me = SecurityContext::current()?;
    /// let peer = SecurityContext::parse("system_u:system_r:sshd_t:s0")?;
    /// let audit = format_args!("pid={} comm=\"sshd\"", 1234);
    /// let allowed = me.check_access_with_audit(&peer, "process", "sigchld", &audit)?;
    /// # Ok::<(), rsguard::Error>(())
    /// ```
    pub fn check_access_with_audit(
        &self,
        target: &Self,
        target_class: &str,
        permission: &str,
        audit: &dyn std::fmt::Display,
    ) -> Result<bool> {
        self.check_access_audit(target, target_class, permission, Some(audit))
    }

    fn check_access_audit(
        &self,
        target: &Self,
        target_class: &str,
        permission: &str,
        audit: Option<&dyn std::fmt::Display>,
    ) -> Result<bool> {
        let selinux = match Selinux::as_self() {
            Ok(s) => s,
            // With selinuxfs mounted, SELinux is on and the handle (the
            // AVC) failed: an error, as in libselinux 3.12 (1845375b;
            // 3.11 hit an assert). Without it there is no policy to
            // enforce, and libselinux returns success.
            Err(e) if Selinux::selinuxfs_found() => return Err(e),
            Err(_) => return Ok(true),
        };

        let scon = selinux.context_to_sid(self)?;
        let tcon = selinux.context_to_sid(target)?;

        // Drain any pending kernel notifications so subsequent AVC
        // operations see fresh enforce/seqno values.
        selinux.avc().sync_kernel_state();

        // Any lookup failure counts as "unknown", as in libselinux.
        let sclass = match SecurityClass::from_name(target_class) {
            Ok(sclass) => sclass,
            Err(e) => return unknown_name(selinux, format_args!("class {target_class}"), e),
        };
        let av = match sclass.perm_from_name(permission) {
            Ok(av) => av,
            Err(e) => {
                return unknown_name(
                    selinux,
                    format_args!("permission {permission} for class {target_class}"),
                    e,
                )
            }
        };

        let decision = match audit {
            Some(audit) => selinux
                .avc()
                .has_perm_with_audit(&scon, &tcon, sclass, av, audit),
            None => selinux.avc().has_perm(&scon, &tcon, sclass, av),
        };
        match decision {
            Ok(_) => Ok(true),
            Err(Error::PermissionDenied { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// `selinux_check_access`'s answer for a class or permission name the
/// loaded policy lacks: allowed unless the policy sets `deny_unknown`,
/// in which case the lookup error is returned.
fn unknown_name(selinux: &Selinux, what: std::fmt::Arguments<'_>, e: Error) -> Result<bool> {
    log::error!("check_access: unknown {what}: {e}");
    if selinux.avc().status.deny_unknown() {
        Err(e)
    } else {
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round-tripping the current process's context through
    /// `parse_raw` must succeed and produce a value that compares
    /// equal to the original — the kernel's own answer to "what
    /// am I?" is by definition a valid context.
    #[test]
    fn parse_raw_round_trips_current() {
        // `current()` succeeds on no-LSM hosts (procfs stub), so the
        // first check is whether selinuxfs is actually mounted —
        // otherwise `parse_raw` will fail on the kernel round-trip.
        if !crate::selinux_enabled_or_skip() {
            return;
        }
        let me = match SecurityContext::current() {
            Ok(c) => c,
            Err(_) => return,
        };
        let reparsed = SecurityContext::parse_raw(me.raw()).expect("re-parse current ctx");
        assert_eq!(reparsed.raw(), me.raw());
    }

    /// `validate()` on a kernel-issued context must succeed.
    #[test]
    fn validate_current_succeeds() {
        if !crate::selinux_enabled_or_skip() {
            return;
        }
        let me = match SecurityContext::current() {
            Ok(c) => c,
            Err(_) => return,
        };
        me.validate().expect("current ctx must validate");
    }

    /// `canonicalize()` returns a SecurityContext whose raw form is
    /// stable under repeated canonicalization (matches the free-fn
    /// idempotence test, but via the typed wrapper).
    #[test]
    fn canonicalize_method_is_idempotent() {
        if !crate::selinux_enabled_or_skip() {
            return;
        }
        let me = match SecurityContext::current() {
            Ok(c) => c,
            Err(_) => return,
        };
        let once = me.canonicalize().expect("first canonicalize");
        let twice = once.canonicalize().expect("second canonicalize");
        assert_eq!(once.raw(), twice.raw());
    }

    /// Display emits the raw form (a callers's `println!("{ctx}")`
    /// should produce something a human can paste into `setfilecon`).
    #[test]
    fn display_emits_raw_form() {
        let c = SecurityContext::from_raw("system_u:object_r:tmp_t:s0");
        assert_eq!(format!("{}", c), "system_u:object_r:tmp_t:s0");
    }

    /// `with_type` swaps the third colon-separated field and leaves
    /// the rest of the context untouched, with or without an MLS level.
    #[test]
    fn with_type_swaps_type_field_only() {
        let ctx = SecurityContext::from_raw("system_u:system_r:init_t:s0");
        let out = ctx.with_type("bin_t").unwrap();
        assert_eq!(out.raw(), "system_u:system_r:bin_t:s0");

        let ctx = SecurityContext::from_raw("user_u:user_r:user_t");
        let out = ctx.with_type("rpm_script_t").unwrap();
        assert_eq!(out.raw(), "user_u:user_r:rpm_script_t");
    }

    /// `with_type` rejects raw forms missing the third (`type`) field.
    #[test]
    fn with_type_rejects_malformed_context() {
        assert!(SecurityContext::from_raw("notenough")
            .with_type("x")
            .is_err());
        assert!(SecurityContext::from_raw("only:two")
            .with_type("x")
            .is_err());
    }

    /// `with_user` / `with_role` swap the first / second segment and
    /// leave the rest untouched.
    #[test]
    fn with_user_and_role_swap_correct_segments() {
        let ctx = SecurityContext::from_raw("system_u:system_r:init_t:s0");
        assert_eq!(
            ctx.with_user("staff_u").unwrap().raw(),
            "staff_u:system_r:init_t:s0"
        );
        assert_eq!(
            ctx.with_role("staff_r").unwrap().raw(),
            "system_u:staff_r:init_t:s0"
        );

        // 3-tuple (no MLS) — user/role still swappable.
        let ctx = SecurityContext::from_raw("u:r:t");
        assert_eq!(ctx.with_user("u2").unwrap().raw(), "u2:r:t");
        assert_eq!(ctx.with_role("r2").unwrap().raw(), "u:r2:t");
    }

    /// `with_range` replaces the 4th segment when present.
    #[test]
    fn with_range_replaces_when_present() {
        let ctx = SecurityContext::from_raw("system_u:system_r:init_t:s0");
        assert_eq!(
            ctx.with_range("s0-s0:c0.c1023").unwrap().raw(),
            "system_u:system_r:init_t:s0-s0:c0.c1023"
        );
    }

    /// `with_range` *adds* a range to a 3-tuple context (libselinux
    /// allows this; rsguard mirrors the behavior).
    #[test]
    fn with_range_extends_three_tuple_context() {
        let ctx = SecurityContext::from_raw("user_u:user_r:user_t");
        assert_eq!(
            ctx.with_range("s0").unwrap().raw(),
            "user_u:user_r:user_t:s0"
        );
    }

    use std::cmp::Ordering;

    /// `compare_user_insensitive` ignores the user field.
    #[test]
    fn cmp_user_insensitive_drops_user_field() {
        let a = SecurityContext::from_raw("system_u:system_r:init_t:s0");
        let b = SecurityContext::from_raw("staff_u:system_r:init_t:s0");
        assert_eq!(a.compare_user_insensitive(&b), Ordering::Equal);
    }

    /// Role differences still drive the ordering.
    #[test]
    fn cmp_user_insensitive_role_drives_ordering() {
        let a = SecurityContext::from_raw("system_u:a_r:t:s0");
        let b = SecurityContext::from_raw("system_u:b_r:t:s0");
        assert_eq!(a.compare_user_insensitive(&b), Ordering::Less);
    }

    /// Type ordering kicks in when role matches.
    #[test]
    fn cmp_user_insensitive_falls_through_to_type() {
        let a = SecurityContext::from_raw("system_u:system_r:a_t:s0");
        let b = SecurityContext::from_raw("system_u:system_r:b_t:s0");
        assert_eq!(a.compare_user_insensitive(&b), Ordering::Less);
    }

    /// MLS separators inside the range are compared as ordinary bytes,
    /// matching libselinux's `selinux_file_context_cmp` (strcmp of the
    /// remainder). `:` (0x3a) > `-` (0x2d), so `…:t:s0` sorts after
    /// `…:t-s0` — the opposite of the old positional split.
    #[test]
    fn cmp_user_insensitive_matches_strcmp_on_range_separator() {
        let a = SecurityContext::from_raw("u:r:t:s0");
        let b = SecurityContext::from_raw("u:r:t-s0");
        assert_eq!(a.compare_user_insensitive(&b), Ordering::Greater);
        assert_eq!(b.compare_user_insensitive(&a), Ordering::Less);
    }

    /// 3-tuple (no range) sorts before 4-tuple with same other fields.
    #[test]
    fn cmp_user_insensitive_no_range_sorts_first() {
        let short = SecurityContext::from_raw("u:r:t");
        let long = SecurityContext::from_raw("u:r:t:s0");
        assert_eq!(short.compare_user_insensitive(&long), Ordering::Less);
        assert_eq!(long.compare_user_insensitive(&short), Ordering::Greater);
    }

    /// `is_raw_format` degrades to `false` when the trans daemon is
    /// not reachable — every test host without mcstransd hits this
    /// path. The signal is "would translating change anything?", and
    /// when no translation is active, the answer is "no".
    #[test]
    fn is_raw_format_returns_false_without_trans_daemon() {
        // Selinux::has_trans() is `false` on hosts where
        // `Selinux::as_self()` succeeds without an mcstransd socket
        // *and* on hosts without SELinux at all (Err path returns
        // false). Both branches yield the same answer here.
        let ctx = SecurityContext::from_raw("system_u:object_r:tmp_t:s0");
        if !crate::init::Selinux::has_trans() {
            assert!(!ctx.is_raw_format());
        }
    }

    /// Empty replacement rejected on all four mutators; embedded `:`
    /// rejected on user/role/type (scalar fields) but not on range
    /// (the tail field, which legitimately carries `:` for
    /// `sensitivity:categories` MLS forms).
    #[test]
    fn mutators_reject_invalid_input() {
        let ctx = SecurityContext::from_raw("u:r:t:s0");
        for op in &[
            SecurityContext::with_user,
            SecurityContext::with_role,
            SecurityContext::with_type,
            SecurityContext::with_range,
        ] {
            assert!(op(&ctx, "").is_err(), "empty must reject");
        }
        for op in &[
            SecurityContext::with_user,
            SecurityContext::with_role,
            SecurityContext::with_type,
        ] {
            assert!(op(&ctx, "has:colon").is_err(), "scalar field rejects ':'");
        }
        // The range field accepts `:` (MLS levels embed it).
        assert!(ctx.with_range("s0:c0").is_ok());

        let short = SecurityContext::from_raw("only:two");
        assert!(short.with_user("x").is_err());
        assert!(short.with_role("x").is_err());
        assert!(short.with_range("s0").is_err());
    }

    /// `(user, role, type, range)` as the getters return them, `None`
    /// for a getter that fails.
    type Parts<'a> = (
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<Option<&'a str>>,
    );

    fn getters(ctx: &SecurityContext) -> Parts<'_> {
        (
            ctx.user().ok(),
            ctx.role().ok(),
            ctx.type_().ok(),
            ctx.range().ok(),
        )
    }

    /// The getters split as libselinux's `context_new` does
    /// (`context.c`): two to five `:`, the rest after the third `:` is
    /// the range, and an empty component is kept.
    #[test]
    fn getters_follow_context_new() {
        let cases: &[(&str, Parts<'_>)] = &[
            ("u:r:t", (Some("u"), Some("r"), Some("t"), Some(None))),
            (
                "u:r:t:s0",
                (Some("u"), Some("r"), Some("t"), Some(Some("s0"))),
            ),
            (
                "u:r:t:s0-s0:c0.c1023",
                (
                    Some("u"),
                    Some("r"),
                    Some("t"),
                    Some(Some("s0-s0:c0.c1023")),
                ),
            ),
            // Five `:`, the most `context_new` takes.
            (
                "u:r:t:s0:c0-s1:c1",
                (Some("u"), Some("r"), Some("t"), Some(Some("s0:c0-s1:c1"))),
            ),
            ("u:r:t:", (Some("u"), Some("r"), Some("t"), Some(None))),
            // `context_new` leaves the type NULL.
            ("u:r:", (Some("u"), Some("r"), None, Some(None))),
            ("u::t", (Some("u"), Some(""), Some("t"), Some(None))),
            (
                "u:r::s0",
                (Some("u"), Some("r"), Some(""), Some(Some("s0"))),
            ),
            // A space is allowed in the range only.
            (
                "u:r:t:s0 x",
                (Some("u"), Some("r"), Some("t"), Some(Some("s0 x"))),
            ),
        ];
        for (raw, want) in cases {
            let ctx = SecurityContext::from_raw(*raw);
            assert_eq!(getters(&ctx), *want, "{raw}");
        }
        for raw in [
            "",
            "u",
            "u:r",
            "u:r:t:s0:c0:c1:c2",
            "u r:r:t",
            "u:r:t x:s0",
            "u:r:t:s0\t",
            "u:r:t\n",
            "u:r:t:s0\r",
        ] {
            let ctx = SecurityContext::from_raw(raw);
            assert_eq!(getters(&ctx), (None, None, None, None), "{raw:?}");
        }
    }

    /// The `with_*` methods take the same starting contexts the getters
    /// do, and fill in a missing range or type.
    #[test]
    fn mutators_follow_context_new() {
        let ctx = SecurityContext::from_raw("u:r:t:");
        assert_eq!(ctx.with_range("s0").unwrap().raw(), "u:r:t:s0");
        assert_eq!(ctx.with_user("x").unwrap().raw(), "x:r:t");

        let no_type = SecurityContext::from_raw("u:r:");
        assert_eq!(no_type.with_type("t").unwrap().raw(), "u:r:t");
        // libselinux's `context_str` would give `x:r` and `u:r:s0`.
        assert!(no_type.with_user("x").is_err());
        assert!(no_type.with_range("s0").is_err());

        for raw in ["u:r:t:s0:c0:c1:c2", "u r:r:t", "u:r:t\n"] {
            let ctx = SecurityContext::from_raw(raw);
            assert!(ctx.with_type("x").is_err(), "{raw:?}");
            assert!(ctx.with_range("s0").is_err(), "{raw:?}");
        }
    }

    fn write_fixture(tag: &str, contents: &str) -> std::path::PathBuf {
        use std::io::Write;
        let dir = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let path = dir.join(format!(
            "rsguard-ctx-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        ));
        let mut f = std::fs::File::create(&path).expect("create fixture");
        f.write_all(contents.as_bytes()).expect("write fixture");
        path
    }

    /// `verify_file_context` returns `NoPolicyMatch` when the loaded
    /// `LabelFile` has no spec covering the target path. Doesn't need
    /// SELinux — exercises the lookup-miss path of the composition.
    #[test]
    fn verify_returns_no_policy_match_when_lookup_misses() {
        use crate::label::VerifyResult;
        use crate::LabelFile;

        // A tmpfile under /tmp that no spec will cover.
        let tmp = write_fixture("verify-nopolicy-target", "x");

        // file_contexts with a single spec that explicitly does NOT
        // match `tmp`.
        let fc = write_fixture(
            "verify-nopolicy-fc",
            "/some/totally/unrelated/path  system_u:object_r:tmp_t:s0\n",
        );
        let label = LabelFile::open(&fc).expect("open synthetic fc");

        let result =
            SecurityContext::verify_file_context(&tmp, &label).expect("verify_file_context");
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&fc);
        assert_eq!(result, VerifyResult::NoPolicyMatch);
    }

    /// `verify_file_context` returns `NoXattr` when the policy covers
    /// the file but the file has no `security.selinux` xattr. Tmpfs
    /// filesystems without xattr support may instead return Err — we
    /// treat that as "test environment can't exercise this path" and
    /// silently skip rather than fail.
    #[test]
    fn verify_returns_no_xattr_when_file_unlabeled() {
        use crate::label::VerifyResult;
        use crate::LabelFile;

        let tmp = write_fixture("verify-noxattr-target", "x");
        // On Fedora-style enforcing hosts the kernel transitions
        // newly-created files to a default context (e.g. `user_tmp_t`)
        // — try to strip the xattr so the "no xattr" branch is
        // exercised. Removal may fail (policy forbids unconfined
        // users from clearing security.selinux on relabel-protected
        // types); if a probe afterwards still finds the xattr we
        // can't exercise this path in this environment, so skip.
        let _ = rustix::fs::lremovexattr(&tmp, "security.selinux");
        let mut probe = [0u8; 256];
        if rustix::fs::lgetxattr(&tmp, "security.selinux", &mut probe).is_ok() {
            let _ = std::fs::remove_file(&tmp);
            return;
        }

        let spec_line = format!(
            "{}  system_u:object_r:tmp_t:s0\n",
            tmp.to_str().expect("utf8 tmp path"),
        );
        let fc = write_fixture("verify-noxattr-fc", &spec_line);
        let label = match LabelFile::open(&fc) {
            Ok(l) => l,
            Err(_) => {
                let _ = std::fs::remove_file(&tmp);
                let _ = std::fs::remove_file(&fc);
                return;
            }
        };

        let result = SecurityContext::verify_file_context(&tmp, &label);
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&fc);
        match result {
            Ok(VerifyResult::NoXattr) => {}
            Ok(other) => panic!("expected NoXattr, got {:?}", other),
            // ENOTSUP from a filesystem that can't store security.*
            // — the underlying assertion isn't reachable in this env.
            Err(_) => {}
        }
    }

    /// On a SELinux host, set a known label on a tmpfile, point the
    /// `LabelFile` at it, and expect `Match`. Skips cleanly on hosts
    /// without an active SELinux LSM or whose tmpfs rejects
    /// `security.selinux` xattrs.
    #[test]
    fn verify_returns_match_when_xattr_equals_policy() {
        use crate::label::VerifyResult;
        use crate::xattr::{SelinuxXattr, Symlink};
        use crate::LabelFile;

        if !crate::selinux_enabled_or_skip() {
            return;
        }

        let tmp = write_fixture("verify-match-target", "x");
        let ctx_str = "system_u:object_r:tmp_t:s0";
        let ctx = match SecurityContext::parse_raw(ctx_str) {
            Ok(c) => c,
            Err(_) => {
                let _ = std::fs::remove_file(&tmp);
                return;
            }
        };
        if Symlink(&tmp).set_label(&ctx).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return;
        }

        let spec_line = format!("{}  {}\n", tmp.to_str().expect("utf8 tmp path"), ctx_str);
        let fc = write_fixture("verify-match-fc", &spec_line);
        let label = match LabelFile::open(&fc) {
            Ok(l) => l,
            Err(_) => {
                let _ = std::fs::remove_file(&tmp);
                let _ = std::fs::remove_file(&fc);
                return;
            }
        };

        let result =
            SecurityContext::verify_file_context(&tmp, &label).expect("verify_file_context");
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&fc);
        assert_eq!(result, VerifyResult::Match);
    }

    /// SELinux-host counterpart of the above — xattr says one thing,
    /// the policy spec says another. Expect `Mismatch` carrying both
    /// sides so a caller can render a useful diff.
    #[test]
    fn verify_returns_mismatch_when_xattr_differs() {
        use crate::label::VerifyResult;
        use crate::xattr::{SelinuxXattr, Symlink};
        use crate::LabelFile;

        if !crate::selinux_enabled_or_skip() {
            return;
        }

        let tmp = write_fixture("verify-mismatch-target", "x");
        let on_disk_str = "system_u:object_r:tmp_t:s0";
        let expected_str = "system_u:object_r:etc_t:s0";

        let on_disk = match SecurityContext::parse_raw(on_disk_str) {
            Ok(c) => c,
            Err(_) => {
                let _ = std::fs::remove_file(&tmp);
                return;
            }
        };
        if Symlink(&tmp).set_label(&on_disk).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return;
        }

        let spec_line = format!(
            "{}  {}\n",
            tmp.to_str().expect("utf8 tmp path"),
            expected_str
        );
        let fc = write_fixture("verify-mismatch-fc", &spec_line);
        let label = match LabelFile::open(&fc) {
            Ok(l) => l,
            Err(_) => {
                let _ = std::fs::remove_file(&tmp);
                let _ = std::fs::remove_file(&fc);
                return;
            }
        };

        let result =
            SecurityContext::verify_file_context(&tmp, &label).expect("verify_file_context");
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&fc);
        match result {
            VerifyResult::Mismatch { on_disk, expected } => {
                assert_eq!(on_disk.raw(), on_disk_str);
                assert_eq!(expected.raw(), expected_str);
            }
            other => panic!("expected Mismatch, got {:?}", other),
        }
    }

    /// Equality is defined on the raw form alone, regardless of which
    /// side has materialized its trans cache.
    #[test]
    fn equality_ignores_trans_cache() {
        let a = SecurityContext::from_raw("system_u:object_r:tmp_t:s0");
        let b = SecurityContext::from_raw("system_u:object_r:tmp_t:s0");
        // Force one side to materialize the trans form.
        let _ = a.trans();
        assert_eq!(a, b);
    }

    /// Compares with the `selinux` crate, a Linux-only dev-dep.
    #[test]
    #[cfg(target_os = "linux")]
    fn test_current() {
        // On hosts without selinuxfs both sides may *still* return Ok
        // (kernel exposes a procfs stub like "unconfined\n") but with
        // divergent newline handling — that disagreement is not what
        // this test is for. Skip until SELinux is actually mounted.
        if !crate::selinux_enabled_or_skip() {
            return;
        }
        match (
            SecurityContext::current(),
            selinux::SecurityContext::current(true),
        ) {
            (Ok(ours), Ok(theirs)) => assert_eq!(ours.raw().as_bytes(), theirs.as_bytes()),
            (Err(_), Err(_)) => {}
            (ours, theirs) => panic!(
                "current() disagreement: rsguard={:?} selinux={:?}",
                ours.map(|c| c.raw().to_owned()),
                theirs.ok().and_then(|c| c
                    .to_c_string()
                    .ok()
                    .flatten()
                    .map(|s| s.to_string_lossy().into_owned()))
            ),
        }
    }
}
