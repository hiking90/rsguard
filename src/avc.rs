// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Access Vector Cache — the user-space side of SELinux's permission
//! lookup pipeline.
//!
//! Caches `(scon, tcon, class, perm)` -> kernel decision tuples so the
//! second and following identical queries skip the selinuxfs syscall.
//! Mirrors libselinux's `avc.c`. The [`Avc`] singleton is owned by the
//! crate-level [`crate::Selinux`] handle and reached with
//! [`Selinux::avc`]; callers normally go through
//! [`crate::SecurityContext::check_access`] rather than poking
//! [`Avc::has_perm`] directly.
//!
//! Kernel events (policy reload, enforcing flip) reach callbacks as
//! [`AvcEvent`]s, from the status-page poll in [`Avc::has_perm`] or
//! from a [`crate::NetlinkListener`].

use std::cell::RefCell;
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::{
    atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering},
    Arc, Mutex, MutexGuard, PoisonError,
};

use lru::LruCache;

use crate::init::Selinux;
use crate::status::Snapshot;
use crate::sync_gate::SyncGate;
use crate::{
    errors::{Error, Result},
    status::Status,
    AccessVector, SecurityClass, SecurityContext,
};

// Constants
const AVC_CACHE_SLOTS: usize = 512;

const SELINUX_AVD_FLAGS_PERMISSIVE: u32 = 0x0001;

/// Opaque handle the kernel-side AVC keys by. Each unique context
/// string maps to one [`SecurityId`]; the AVC's internal LRU caches
/// hit on this rather than the raw context bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SecurityId {
    pub(crate) id: u32,
    pub(crate) context: Arc<str>,
}

impl SecurityId {
    /// Process-local numeric handle for this context. Stable within a
    /// single process lifetime; not portable across processes.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The raw SELinux context string this SID was minted from.
    pub fn context(&self) -> &str {
        &self.context
    }
}

impl std::fmt::Display for SecurityId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.id, self.context)
    }
}

/// A single access-vector cache entry's contents, as returned by the
/// kernel for a `(scon, tcon, class, perm)` query.
///
/// Field access is encapsulated — callers reach for the
/// [`allowed`](Self::allowed) / [`audit_deny`](Self::audit_deny) /
/// [`is_permissive`](Self::is_permissive) accessors instead of
/// pattern-matching on raw bitmasks.
#[derive(Debug, Clone)]
pub struct AvDecision {
    pub(crate) allowed: AccessVector,
    pub(crate) decided: AccessVector,
    pub(crate) auditallow: AccessVector,
    pub(crate) auditdeny: AccessVector,
    pub(crate) seqno: u32,
    pub(crate) flags: u32,
}

impl AvDecision {
    /// Initialize an `AvDecision` with the default-deny values
    /// `avd_init` uses in libselinux. Currently exercised only by
    /// unit tests; production decisions arrive from
    /// `compute_av_flags_raw`.
    #[cfg(test)]
    pub(crate) fn new(latest_notif: u32) -> Self {
        Self {
            allowed: 0,
            decided: 0,
            auditallow: 0,
            auditdeny: AccessVector::MAX,
            seqno: latest_notif,
            flags: 0,
        }
    }

    /// Bitmask of permissions the policy grants for this access.
    pub fn allowed(&self) -> AccessVector {
        self.allowed
    }

    /// Bitmask of permissions the kernel evaluated. Bits outside this
    /// mask are "unknown" — querying them returns no useful answer.
    pub fn decided(&self) -> AccessVector {
        self.decided
    }

    /// Bitmask of permissions that, when granted, raise an audit event.
    pub fn audit_allow(&self) -> AccessVector {
        self.auditallow
    }

    /// Bitmask of permissions that, when denied, raise an audit event.
    pub fn audit_deny(&self) -> AccessVector {
        self.auditdeny
    }

    /// The cache-coherence sequence number this decision was emitted
    /// with. Used internally to skip stale entries after a policy
    /// reload.
    pub fn seqno(&self) -> u32 {
        self.seqno
    }

    /// `true` when this decision was rendered against a process in a
    /// permissive domain — denials are logged but not enforced.
    pub fn is_permissive(&self) -> bool {
        self.flags & SELINUX_AVD_FLAGS_PERMISSIVE != 0
    }

    /// Returns `(allowed_for_caller, denied_bits, permissive)`:
    /// - `allowed_for_caller` — whether the request proceeds. Always
    ///   true under permissive mode, even when policy says no.
    /// - `denied_bits` — bits the kernel policy did NOT grant. Used
    ///   by `Avc::has_perm` to dispatch `AvcEvent::Deny` events even
    ///   when the caller is allowed to proceed (permissive case).
    /// - `permissive` — true when the request was let through despite
    ///   a real policy denial (process is in a permissive domain or
    ///   the AVC is not enforcing; see [`Avc::is_enforcing`]).
    fn process_allowed(
        &mut self,
        requested: AccessVector,
        enforcing: bool,
    ) -> (bool, AccessVector, bool) {
        let denied = requested & !(self.allowed);
        if requested == 0 || denied != 0 {
            let permissive = !enforcing || self.flags & SELINUX_AVD_FLAGS_PERMISSIVE != 0;
            if permissive {
                self.allowed |= requested;
                (true, denied, denied != 0)
            } else {
                (false, denied, false)
            }
        } else {
            (true, 0, false)
        }
    }

    /// [`process_allowed`](Self::process_allowed) with a copy of the
    /// decision taken before it may OR a permissive grant into `self`.
    /// libselinux copies `avd` to the caller first (avc.c: memcpy, then
    /// `ae->avd.allowed |= requested`), so the caller sees the policy's
    /// decision while the cached node absorbs the grant.
    fn decide(&mut self, requested: AccessVector, enforcing: bool) -> Outcome {
        let decision = self.clone();
        let (allowed, denied, permissive) = self.process_allowed(requested, enforcing);
        Outcome {
            decision,
            allowed,
            denied,
            permissive,
        }
    }
}

/// One request decided against an [`AvDecision`]: the decision as the
/// kernel computed it or the cache held it, and the fields of
/// [`AvDecision::process_allowed`].
#[derive(Debug, Clone)]
pub(crate) struct Outcome {
    decision: AvDecision,
    pub(crate) allowed: bool,
    denied: AccessVector,
    permissive: bool,
}

/// Cache key: the two SID numbers and the class. A SID number names one
/// context for the life of its table (the sidtab never evicts), so the
/// key needs neither the context strings nor their `Arc`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct AvcKey {
    ssid: u32,
    tsid: u32,
    tclass: SecurityClass,
}

impl AvcKey {
    pub(crate) fn new(ssid: &SecurityId, tsid: &SecurityId, tclass: SecurityClass) -> Self {
        Self {
            ssid: ssid.id,
            tsid: tsid.id,
            tclass,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AvcEntry {
    pub(crate) avd: AvDecision,
    /// [`Avc::compute_create`]'s answer for this key, once asked; the
    /// `create_sid` of libselinux's `avc_entry`.
    pub(crate) create_sid: Option<SecurityId>,
}

impl AvcEntry {
    pub(crate) fn new(avd: AvDecision) -> Self {
        Self {
            avd,
            create_sid: None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct AvcCache {
    pub(crate) entries: LruCache<AvcKey, AvcEntry>,
    pub(crate) latest_notif: u32,
}

impl Default for AvcCache {
    fn default() -> Self {
        Self {
            entries: LruCache::new(
                NonZeroUsize::new(AVC_CACHE_SLOTS).expect("AVC_CACHE_SLOTS must be non-zero"),
            ),
            latest_notif: 0,
        }
    }
}

/// Identifies one audited access decision. Carried by both the
/// [`AvcEvent::Grant`] and [`AvcEvent::Deny`] events.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AvcAccess {
    /// The SID of the source (subject) context.
    pub ssid: SecurityId,
    /// The SID of the target (object) context.
    pub tsid: SecurityId,
    /// The target's object class.
    pub tclass: SecurityClass,
    /// The permission bits the caller asked for.
    pub requested: AccessVector,
    /// The bits this event reports, never 0: for a grant, the requested
    /// bits in the policy's `auditallow`; for a denial, the denied bits
    /// in its `auditdeny` (that is, not covered by a `dontaudit` rule).
    pub audited: AccessVector,
    /// The caller's audit data, rendered: libselinux's `auditdata` after
    /// its `SELINUX_CB_AUDIT` callback. `None` when the check was made
    /// without any ([`Avc::has_perm`], [`crate::SecurityContext::check_access`]).
    pub audit_data: Option<String>,
}

/// The result of [`Avc::has_perm_noaudit`]: the decision for one
/// request, granted or not, before it is audited. Pass it to
/// [`Avc::audit`] to log it and dispatch the event, as libselinux's
/// `avc_audit` takes the `av_decision` that `avc_has_perm_noaudit`
/// filled in.
///
/// It borrows the two SIDs of the request, so [`Avc::audit`] reports
/// exactly the request that was decided.
#[derive(Debug, Clone)]
pub struct AvcCheck<'a> {
    ssid: &'a SecurityId,
    tsid: &'a SecurityId,
    tclass: SecurityClass,
    requested: AccessVector,
    outcome: Outcome,
}

impl<'a> AvcCheck<'a> {
    /// The SID of the source (subject) context of the request.
    pub fn ssid(&self) -> &'a SecurityId {
        self.ssid
    }

    /// The SID of the target (object) context of the request.
    pub fn tsid(&self) -> &'a SecurityId {
        self.tsid
    }

    /// The target's object class.
    pub fn tclass(&self) -> SecurityClass {
        self.tclass
    }

    /// The permission bits the request asked for.
    pub fn requested(&self) -> AccessVector {
        self.requested
    }

    /// The decision as the kernel computed it, or as the cache held it.
    /// A permissive grant of this request is not folded in; one an
    /// earlier request cached is.
    pub fn decision(&self) -> &AvDecision {
        &self.outcome.decision
    }

    /// Whether the request may proceed: every requested bit is granted,
    /// or the denial is permissive (the AVC is not enforcing, see
    /// [`Avc::is_enforcing`], or the source domain is permissive). An
    /// empty request is denied when enforcing, as in libselinux.
    pub fn allowed(&self) -> bool {
        self.outcome.allowed
    }

    /// The requested bits the policy does not grant, permissive or not.
    pub fn denied(&self) -> AccessVector {
        self.outcome.denied
    }

    /// `true` when bits were denied but the request is allowed because
    /// the denial is permissive.
    pub fn is_permissive(&self) -> bool {
        self.outcome.permissive
    }
}

/// Events the AVC dispatches to registered callbacks. Mirrors the
/// scenarios libselinux exposes via `avc_add_callback`, narrowed to
/// what rsguard actually emits today.
///
/// - `SetEnforcing` / `PolicyLoad` come from the kernel. They fire at
///   the next status-page poll ([`Avc::has_perm`],
///   [`crate::Status::updated`]), or as soon as the kernel announces
///   them when a [`crate::NetlinkListener`] is being driven.
/// - `Reset` is fired from `Avc::reset` so user code can flush its
///   own caches in lockstep.
/// - `Grant` / `Deny` fire from `Avc::has_perm` and [`Avc::audit`]
///   only for decisions the
///   policy marks for auditing, under libselinux's `avc_audit` rule: a
///   denial unless every denied bit is `dontaudit`, a grant only for
///   `auditallow` bits (so most grants fire nothing), and nothing for
///   an empty request. A permissive denial fires `Deny` once, on the
///   call that caches the decision; the cached entry then grants. A
///   failed kernel query returns `Err` and fires nothing, where
///   libselinux would log a denial.
///
/// `Display` renders the line libselinux logs for the same event, such
/// as `avc:  denied  { read } for  scontext=… tcontext=… tclass=file
/// permissive=0`. `has_perm` and `audit` log `Grant`/`Deny` this way through the
/// `log` crate (`info` and `warn`).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum AvcEvent {
    /// Kernel changed the global enforcing flag. Payload is the new value.
    /// Sent under every [`AvcMode`], once per change; under a fixed mode
    /// the AVC's decisions do not change with it.
    SetEnforcing(bool),
    /// A new policy was loaded. Payload is the new sequence number.
    PolicyLoad(u32),
    /// Internal cache was flushed.
    Reset,
    /// All requested permissions were granted by policy, and some are
    /// `auditallow`.
    Grant(AvcAccess),
    /// At least one requested permission was denied by policy and is
    /// not `dontaudit`. `denied` holds every denied bit, `access.audited`
    /// the reported subset. `permissive=true` means enforcement was off,
    /// so the request was still allowed to proceed.
    #[non_exhaustive]
    Deny {
        /// The request and the bits this event reports.
        access: AvcAccess,
        /// Every requested bit the policy does not grant.
        denied: AccessVector,
        /// `true` when the denial was permissive and the request was
        /// allowed.
        permissive: bool,
    },
}

impl AvcEvent {
    fn log_level(&self) -> log::Level {
        match self {
            AvcEvent::Deny { .. } => log::Level::Warn,
            _ => log::Level::Info,
        }
    }
}

impl std::fmt::Display for AvcEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AvcEvent::SetEnforcing(on) => write!(
                f,
                "avc:  op=setenforce lsm=selinux enforcing={} res=1",
                u8::from(*on)
            ),
            AvcEvent::PolicyLoad(seqno) => {
                write!(f, "avc:  op=load_policy lsm=selinux seqno={seqno} res=1")
            }
            AvcEvent::Reset => f.write_str("avc:  reset"),
            AvcEvent::Grant(access) => fmt_audit(f, "granted", access, None),
            AvcEvent::Deny {
                access, permissive, ..
            } => fmt_audit(f, "denied", access, Some(*permissive)),
        }
    }
}

/// libselinux `avc_audit`'s message. The audit data goes between
/// ` for ` and ` scontext=`, where libselinux's `SELINUX_CB_AUDIT`
/// callback writes it, so a check without any leaves two spaces. The
/// line is not cut at libselinux's 1024-byte buffer. An unknown class
/// prints as its number where libselinux prints `(null)`.
fn fmt_audit(
    f: &mut std::fmt::Formatter<'_>,
    verdict: &str,
    access: &AvcAccess,
    permissive: Option<bool>,
) -> std::fmt::Result {
    write!(f, "avc:  {verdict} ")?;
    crate::stringrep::fmt_access_vector(f, access.tclass, access.audited)?;
    write!(
        f,
        " for {} scontext={} tcontext={} tclass=",
        access.audit_data.as_deref().unwrap_or(""),
        access.ssid.context(),
        access.tsid.context()
    )?;
    match crate::stringrep::security_class_to_string(access.tclass) {
        Some(name) => f.write_str(&name)?,
        None => write!(f, "{}", access.tclass.value())?,
    }
    if let Some(permissive) = permissive {
        write!(f, " permissive={}", u8::from(permissive))?;
    }
    Ok(())
}

/// The event libselinux `avc_audit` would log for `check`, if any. Its
/// decision is the one computed, before a permissive grant was folded
/// into the cache entry.
///
/// `avc_audit` has a third case, `!requested || result` with nothing
/// denied, that sets `audited = requested`. [`Avc::audit`] only takes
/// an [`AvcCheck`] that a successful query made, so that case means
/// `requested == 0` and audits nothing; the grant branch already yields
/// 0 for it.
///
/// `audit` is rendered only for a decision that is audited, as
/// libselinux calls its audit callback only then.
fn audit_event(check: &AvcCheck<'_>, audit: Option<&dyn std::fmt::Display>) -> Option<AvcEvent> {
    let o = &check.outcome;
    let audited = if o.denied != 0 {
        o.denied & o.decision.auditdeny
    } else {
        check.requested & o.decision.auditallow
    };
    if audited == 0 {
        return None;
    }
    let access = AvcAccess {
        ssid: check.ssid.clone(),
        tsid: check.tsid.clone(),
        tclass: check.tclass,
        requested: check.requested,
        audited,
        audit_data: audit.map(|a| a.to_string()),
    };
    Some(if o.denied != 0 {
        AvcEvent::Deny {
            access,
            denied: o.denied,
            permissive: o.permissive,
        }
    } else {
        AvcEvent::Grant(access)
    })
}

/// Type-erased AVC callback. Internal storage form; callers register
/// via [`Avc::add_callback`] which accepts any `impl Fn(&AvcEvent)`.
type AvcCallback = std::sync::Arc<dyn Fn(&AvcEvent) + Send + Sync + 'static>;

/// Opaque handle returned by `Avc::add_callback`. Pass it back to
/// `Avc::remove_callback` to detach the registered listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallbackHandle(u64);

/// Append-only intern table for `(context -> SecurityId)`. libselinux's
/// sidtab never evicts — the SID is a stable handle on the context
/// string for the process lifetime. We do the same: switching to an
/// `LruCache` would re-mint a fresh SID for an evicted-then-re-interned
/// context, breaking `SecurityId` identity and forcing `AvcKey` cache
/// misses on entries the caller still holds.
#[derive(Debug, Default)]
pub(crate) struct Sidtab {
    pub(crate) htable: HashMap<Arc<str>, SecurityId>,
}

impl Sidtab {
    /// The SID of `context`, numbered by insertion order when new.
    /// Past `u32::MAX` contexts every new one gets `u32::MAX`.
    pub(crate) fn get_or_insert(&mut self, context: Arc<str>) -> &SecurityId {
        let id = u32::try_from(self.htable.len()).unwrap_or(u32::MAX);
        self.htable
            .entry(context.clone())
            .or_insert_with(|| SecurityId { id, context })
    }
}

/// One set of the cache counters, on its own cache line.
#[derive(Debug, Default)]
#[repr(align(128))]
struct StatStripe {
    entry_lookups: AtomicU32,
    entry_hits: AtomicU32,
    entry_misses: AtomicU32,
}

const STAT_STRIPES: usize = 16;

/// The cache counters, split into stripes so that threads counting
/// lookups do not all write one cache line. Each thread counts in the
/// stripe of its number; a snapshot sums the stripes.
#[derive(Debug, Default)]
pub(crate) struct AvcCacheStats {
    stripes: [StatStripe; STAT_STRIPES],
}

static NEXT_THREAD_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static THREAD_STRIPE: usize =
        NEXT_THREAD_STRIPE.fetch_add(1, Ordering::Relaxed) % STAT_STRIPES;
}

impl AvcCacheStats {
    fn mine(&self) -> &StatStripe {
        &self.stripes[THREAD_STRIPE.try_with(|s| *s).unwrap_or(0)]
    }

    fn count(&self, field: impl Fn(&StatStripe) -> &AtomicU32) {
        field(self.mine()).fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> AvcStats {
        let sum = |field: fn(&StatStripe) -> &AtomicU32| {
            self.stripes.iter().fold(0u32, |n, s| {
                n.wrapping_add(field(s).load(Ordering::Relaxed))
            })
        };
        AvcStats {
            entry_lookups: sum(|s| &s.entry_lookups),
            entry_hits: sum(|s| &s.entry_hits),
            entry_misses: sum(|s| &s.entry_misses),
        }
    }

    fn reset(&self) {
        for s in &self.stripes {
            for c in [&s.entry_lookups, &s.entry_hits, &s.entry_misses] {
                c.store(0, Ordering::Relaxed);
            }
        }
    }
}

/// Bound on each thread's copies; a full map is emptied and refilled
/// from the shared tables.
const LOCAL_DECISIONS: usize = AVC_CACHE_SLOTS;
const LOCAL_SIDS: usize = 1024;

/// One thread's copies of decisions and SIDs from one [`AvcTable`].
///
/// A copied decision stays valid until the table's generation moves
/// (reset, clear, policy load). A copied SID stays valid for the life of
/// the table, whose sidtab never evicts. The SIDs hold this thread's own
/// `Arc<str>` of the context, so cloning one writes no shared refcount.
///
/// Both maps hash with foldhash, as the shared cache's `lru` map does:
/// every cache hit hashes both contexts and the key, and SipHash took
/// about 40% of a hit in `benches/avc_hit_path.rs`. foldhash is seeded
/// per process but not built to resist chosen collisions; these maps are
/// emptied at [`LOCAL_DECISIONS`] and [`LOCAL_SIDS`] entries, which
/// bounds what colliding keys can cost. The shared [`Sidtab`], which has
/// no bound, keeps SipHash.
#[derive(Default)]
struct LocalAvc {
    owner: u64,
    generation: u64,
    decisions: HashMap<AvcKey, AvDecision, foldhash::fast::RandomState>,
    sids: HashMap<Arc<str>, SecurityId, foldhash::fast::RandomState>,
}

impl LocalAvc {
    /// Forget copies taken from another table, or from this one before
    /// its generation moved.
    fn sync(&mut self, owner: u64, generation: u64) {
        if self.owner != owner {
            self.owner = owner;
            self.sids.clear();
            self.decisions.clear();
        } else if self.generation != generation {
            self.decisions.clear();
        }
        self.generation = generation;
    }

    fn keep_decision(&mut self, key: AvcKey, avd: &AvDecision) {
        if self.decisions.len() >= LOCAL_DECISIONS && !self.decisions.contains_key(&key) {
            self.decisions.clear();
        }
        self.decisions.insert(key, avd.clone());
    }
}

thread_local! {
    static LOCAL_AVC: RefCell<LocalAvc> = RefCell::new(LocalAvc::default());
}

static NEXT_TABLE: AtomicU64 = AtomicU64::new(1);

/// Immutable snapshot of an [`Avc`]'s cache counters at a point in time.
/// Returned by [`Avc::stats`].
///
/// The counters start at 0 and go back to 0 on [`Avc::reset`], when the
/// AVC sees a policy load, and when it switches from permissive to
/// enforcing; [`Avc::clear`] keeps them. They are `u32` and wrap. A
/// later snapshot can therefore hold smaller values than an earlier
/// one. The fields are read one after another while other threads
/// count, so they need not add up exactly.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct AvcStats {
    /// Lookups in the decision cache. Each is counted as a hit or a
    /// miss, unless the cache's lock was poisoned.
    pub entry_lookups: u32,
    /// Lookups that found a cached decision covering every requested
    /// bit.
    pub entry_hits: u32,
    /// Lookups that found no entry, or an entry that had not decided
    /// every requested bit.
    pub entry_misses: u32,
}

impl AvcStats {
    /// `entry_hits / entry_lookups`, at most 1.0 (a snapshot taken
    /// while other threads count can hold more hits than lookups).
    /// Returns 0.0 when no lookups have happened yet.
    pub fn entry_hit_rate(&self) -> f64 {
        if self.entry_lookups == 0 {
            0.0
        } else {
            (self.entry_hits as f64 / self.entry_lookups as f64).min(1.0)
        }
    }
}

/// The AVC's user-space state: the decision cache, its counters and the
/// SID table. Kept apart from [`Avc`], which adds the kernel status
/// page, so `__bench` can build one on a host without SELinux.
///
/// The shared cache and sidtab are behind mutexes. A lookup that hits
/// is answered from the calling thread's copies (`LocalAvc`) when it
/// can be, reading only `generation`, so threads checking access at the
/// same time do not wait on the mutexes or write shared cache lines.
#[derive(Debug)]
pub(crate) struct AvcTable {
    /// Tells this table's copies in `LOCAL_AVC` from another table's.
    id: u64,
    /// Moved whenever cached decisions are dropped; thread copies taken
    /// at an older value are discarded.
    generation: AtomicU64,
    pub(crate) cache: Mutex<AvcCache>,
    pub(crate) cache_stats: AvcCacheStats,
    sidtab: Mutex<Sidtab>,
    /// The kernel's enforcing mode as last seen, and the [`AvcMode`]
    /// that may override it. Changed only with `cache` locked; see
    /// [`AvcTable::change_enforcing`].
    kernel_enforcing: AtomicBool,
    mode: AtomicU8,
}

impl Default for AvcTable {
    fn default() -> Self {
        Self {
            id: NEXT_TABLE.fetch_add(1, Ordering::Relaxed),
            generation: AtomicU64::new(0),
            cache: Mutex::default(),
            cache_stats: AvcCacheStats::default(),
            sidtab: Mutex::default(),
            kernel_enforcing: AtomicBool::new(true),
            mode: AtomicU8::new(AvcMode::Kernel as u8),
        }
    }
}

/// Whether the [`Avc`] decides as an enforcing or a permissive system;
/// libselinux's `AVC_OPT_SETENFORCE`. See [`Avc::set_mode`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum AvcMode {
    /// Follow the kernel's enforcing mode, as the status page reports
    /// it. The default.
    #[default]
    Kernel = 0,
    /// Deny what the policy denies, whatever the kernel's mode.
    Enforcing = 1,
    /// Let every request through and report denials as permissive,
    /// whatever the kernel's mode.
    Permissive = 2,
}

impl AvcMode {
    fn from_u8(v: u8) -> AvcMode {
        match v {
            1 => AvcMode::Enforcing,
            2 => AvcMode::Permissive,
            _ => AvcMode::Kernel,
        }
    }

    /// Whether the AVC enforces in this mode when the kernel's mode is
    /// `kernel_enforcing`.
    fn enforcing(self, kernel_enforcing: bool) -> bool {
        match self {
            AvcMode::Kernel => kernel_enforcing,
            AvcMode::Enforcing => true,
            AvcMode::Permissive => false,
        }
    }
}

/// The access vector cache: kernel access decisions cached per
/// source SID, target SID and class, with the SID table, the kernel
/// status page and the registered [`AvcEvent`] callbacks; libselinux's
/// `avc.c` state. There is one per process, reached with
/// [`Selinux::avc`].
pub struct Avc {
    pub(crate) table: AvcTable,
    pub(crate) status: Status,
    /// What of the status page this AVC has applied; see
    /// [`sync_kernel_state`](Self::sync_kernel_state).
    kernel: KernelSync,
    /// Registered (handle_id, callback) pairs. Indexed scan on
    /// dispatch — the expected count is tiny (≤ handful per process),
    /// so a Vec beats a HashMap on both code size and cache locality.
    callbacks: Mutex<Vec<(u64, AvcCallback)>>,
    /// Monotonic generator for `CallbackHandle` ids.
    next_callback_id: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for Avc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Avc")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

/// The status page state an [`Avc`] has applied.
struct KernelSync {
    gate: SyncGate,
    /// Page sequence of the last applied snapshot.
    applied_seqno: AtomicU32,
    /// Policy load counter of the last applied snapshot. Written only
    /// inside `gate`.
    applied_policyload: AtomicU32,
}

impl KernelSync {
    /// Start from `snap`, whose enforcing value the AVC was primed with.
    fn new(snap: Snapshot) -> Self {
        Self {
            gate: SyncGate::default(),
            applied_seqno: AtomicU32::new(snap.seqno),
            applied_policyload: AtomicU32::new(snap.policyload),
        }
    }
}

/// Apply status page changes to the [`Selinux::avc`] singleton; see
/// [`Avc::sync_kernel_state`]. Does nothing when SELinux is not enabled.
pub(crate) fn sync_kernel_state() {
    if let Ok(selinux) = Selinux::as_self() {
        selinux.avc().sync_kernel_state();
    }
}

impl Avc {
    /// A second AVC, detached from the [`Selinux::avc`] singleton. Tests
    /// only: [`sync_kernel_state`] applies kernel changes to the
    /// singleton, so this instance never flushes its cache on a policy
    /// reload and its callbacks never see `SetEnforcing`/`PolicyLoad`.
    #[cfg(test)]
    pub(crate) fn new() -> Result<Self> {
        let selinux = crate::init::Selinux::enabled()?;
        Self::from_mount(selinux.mount_path(), selinux.page_size())
    }

    /// Construct from an explicit mount path + page size. Used by
    /// [`Selinux::as_self`]'s init closure so [`Status::from_mount`]
    /// doesn't recurse back into the singleton initializer.
    pub(crate) fn from_mount(mount_path: &std::path::Path, page_size: usize) -> Result<Self> {
        let status = Status::from_mount(mount_path, page_size)?;
        // Prime the enforcing flag from the kernel status page, matching
        // libselinux's `avc_init_internal` (`security_getenforce()` before
        // any lookup). Without this the AVC would assume `enforcing` until
        // it observed a *transition*, so a host that boots permissive and
        // never toggles setenforce would have rsguard enforce denials the
        // kernel itself permits. The snapshot also records which page
        // sequence that value belongs to, so a change before the first
        // `has_perm` is applied there; libselinux reads enforcing before
        // it opens the page and records nothing until its first poll,
        // which drops such a change.
        let snap = status.snapshot();
        let table = AvcTable::default();
        table
            .kernel_enforcing
            .store(snap.enforcing, Ordering::Relaxed);
        Ok(Self {
            table,
            status,
            kernel: KernelSync::new(snap),
            callbacks: Mutex::new(Vec::new()),
            next_callback_id: std::sync::atomic::AtomicU64::new(1),
        })
    }

    /// Register a callback to be invoked whenever the AVC observes an
    /// event. Returns a handle the caller stores and later passes back
    /// to `remove_callback`. The callback runs synchronously on the
    /// thread that triggered the event: for kernel events, the thread
    /// that applied the change from the status page, which is the one
    /// whose poll or [`crate::NetlinkListener`] saw it unless another
    /// thread was applying a change at that moment; for `Reset`, `Grant` and `Deny`, the
    /// thread that called [`reset`](Self::reset) or
    /// [`has_perm`](Self::has_perm).
    pub fn add_callback<F>(&self, cb: F) -> CallbackHandle
    where
        F: Fn(&AvcEvent) + Send + Sync + 'static,
    {
        let id = self
            .next_callback_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        lock(&self.callbacks).push((id, std::sync::Arc::new(cb) as AvcCallback));
        CallbackHandle(id)
    }

    /// Detach a previously registered callback. Calling with an
    /// unknown or already-removed handle is a no-op.
    pub fn remove_callback(&self, handle: CallbackHandle) {
        lock(&self.callbacks).retain(|(id, _)| *id != handle.0);
    }

    /// Fire `event` to every registered callback. The lock is dropped
    /// before calling the user code so a callback that re-enters the
    /// AVC (e.g. to query something via `has_perm`, which can itself
    /// `dispatch`, or to add/remove callbacks) doesn't deadlock on the
    /// non-reentrant `Mutex`.
    pub(crate) fn dispatch(&self, event: AvcEvent) {
        // Snapshot the `Arc`-wrapped closures under the lock, then
        // release it before invoking so callbacks are free to re-enter.
        let snapshot: Vec<AvcCallback> = lock(&self.callbacks)
            .iter()
            .map(|(_, cb)| cb.clone())
            .collect();
        for cb in &snapshot {
            cb(&event);
        }
    }

    /// Clear the cache
    pub fn clear(&self) {
        self.table.clear();
    }

    /// Capture an immutable snapshot of the cache counters: a relaxed
    /// atomic load per field and per stripe (16 stripes), with no lock.
    pub fn stats(&self) -> AvcStats {
        self.table.stats()
    }

    /// Reset cache and statistics
    pub fn reset(&self) {
        self.table.reset();
        self.dispatch(AvcEvent::Reset);
    }

    /// The SID of `context`'s raw string in this AVC's SID table, added
    /// on first use; libselinux's `avc_context_to_sid`. The kernel is
    /// not asked, so the context is not checked against the policy.
    pub fn context_to_sid(&self, context: &SecurityContext) -> SecurityId {
        self.table.context_to_sid(context)
    }

    /// The SID of an object of `tclass` that `ssid` creates in or under
    /// `tsid`; libselinux's `avc_compute_create`.
    /// [`SecurityContext::compute_create`] gives the context without the
    /// AVC.
    ///
    /// The answer is kept in the AVC's entry for the three, so later
    /// calls do not ask the kernel; it goes with the entry when the
    /// entry is evicted, on [`reset`](Self::reset) and on a policy load.
    /// Without an entry, one is made first from a decision for no
    /// permission, as libselinux does, so the first call asks the kernel
    /// twice. Unlike libselinux, an answer computed under a policy that
    /// has since been replaced is returned but not kept.
    pub fn compute_create(
        &self,
        ssid: &SecurityId,
        tsid: &SecurityId,
        tclass: SecurityClass,
    ) -> Result<SecurityId> {
        sync_kernel_state();
        let key = AvcKey::new(ssid, tsid, tclass);
        let selinux = Selinux::enabled()?;
        let seqno = match self.table.create_entry(key) {
            Some((Some(sid), _)) => return Ok(sid),
            Some((None, seqno)) => Some(seqno),
            None => {
                let avd =
                    selinux.compute_av_flags_raw(ssid.context(), tsid.context(), tclass, 0)?;
                let seqno = avd.seqno;
                // A policy load since the query leaves no entry to keep
                // the answer in; it is still returned.
                match self.table.insert(ssid, tsid, tclass, 0, AvcEntry::new(avd)) {
                    Ok(_) => Some(seqno),
                    Err(Error::SeqnoOutdated { .. }) => None,
                    Err(e) => return Err(e),
                }
            }
        };
        let raw = selinux.compute_create_raw(ssid.context(), tsid.context(), tclass)?;
        let sid = self.context_to_sid(&SecurityContext::from_raw(raw));
        if let Some(seqno) = seqno {
            self.table.save_create_sid(key, &sid, seqno);
        }
        Ok(sid)
    }

    /// The SID of a polyinstantiated member of `tsid` for `ssid`;
    /// libselinux's `avc_compute_member`. The kernel is asked every
    /// time, as in libselinux. [`SecurityContext::compute_member`] gives
    /// the context without the AVC.
    pub fn compute_member(
        &self,
        ssid: &SecurityId,
        tsid: &SecurityId,
        tclass: SecurityClass,
    ) -> Result<SecurityId> {
        let selinux = Selinux::enabled()?;
        let raw = selinux.compute_member_raw(ssid.context(), tsid.context(), tclass)?;
        Ok(self.context_to_sid(&SecurityContext::from_raw(raw)))
    }

    pub(crate) fn ss_reset(&self, seqno: u32) {
        self.table.ss_reset(seqno)
    }
}

/// Lock `m`, taking the data of a lock poisoned by a panicking holder.
/// No code under these locks leaves the data invalid: the callbacks and
/// the sidtab are only pushed to, and the cache goes through
/// [`AvcTable::cache`], which empties it after a poisoning.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl AvcTable {
    /// Lock the cache. A thread that panicked holding it may have left
    /// an entry half-written, so a poisoned cache is emptied and its
    /// poisoning cleared: the next lookups ask the kernel again, as
    /// after a policy load.
    fn cache(&self) -> MutexGuard<'_, AvcCache> {
        self.cache.lock().unwrap_or_else(|poisoned| {
            let mut cache = poisoned.into_inner();
            self.drop_decisions(&mut cache);
            self.cache.clear_poison();
            cache
        })
    }

    /// Lookup an AVC entry in the cache. Returns the [`Outcome`] of
    /// `requested` on hit.
    pub(crate) fn lookup(
        &self,
        ssid: &SecurityId,
        tsid: &SecurityId,
        tclass: SecurityClass,
        requested: AccessVector,
    ) -> Option<Outcome> {
        self.cache_stats.count(|s| &s.entry_lookups);
        let key = AvcKey::new(ssid, tsid, tclass);

        // This thread's copy answers unless the answer would change the
        // shared node: a permissive denial ORs the requested bits into
        // it (below), which makes later lookups from every thread
        // allowed and unaudited, as in libselinux. Read without the
        // lock, the mode may be a moment old here; nothing is written.
        let enforcing = self.enforcing();
        let generation = self.generation.load(Ordering::Acquire);
        // `try_with`: during thread exit the copy may be gone already;
        // the shared cache still answers.
        let local = LOCAL_AVC
            .try_with(|local| {
                let mut local = local.borrow_mut();
                local.sync(self.id, generation);
                let avd = local.decisions.get(&key)?;
                if avd.decided & requested != requested {
                    return None;
                }
                let outcome = avd.clone().decide(requested, enforcing);
                (outcome.denied == 0 || !outcome.permissive).then_some(outcome)
            })
            .ok()
            .flatten();
        if local.is_some() {
            self.cache_stats.count(|s| &s.entry_hits);
            return local;
        }

        let mut cache = self.cache();
        let generation = self.generation.load(Ordering::Acquire);
        // Under the lock, so that no OR below follows a switch to
        // enforcing that has already dropped the cache.
        let enforcing = self.enforcing();

        if let Some(entry) = cache.entries.get_mut(&key) {
            // Check if the requested permissions are already decided
            if (entry.avd.decided & requested) == requested {
                self.cache_stats.count(|s| &s.entry_hits);
                let outcome = entry.avd.decide(requested, enforcing);
                keep_local(self.id, generation, key, &entry.avd);
                return Some(outcome);
            }
        }

        self.cache_stats.count(|s| &s.entry_misses);

        None
    }

    /// Insert an AVC entry into the cache. Returns the same [`Outcome`]
    /// as `lookup` so the caller can dispatch Grant/Deny events without
    /// re-querying.
    pub(crate) fn insert(
        &self,
        ssid: &SecurityId,
        tsid: &SecurityId,
        tclass: SecurityClass,
        requested: AccessVector,
        mut ae: AvcEntry,
    ) -> Result<Outcome> {
        // Check if the sequence number is outdated
        let mut cache = self.cache();
        // Read under the lock, as in `lookup`.
        let enforcing = self.enforcing();

        if ae.avd.seqno < cache.latest_notif {
            log::warn!(
                "WARNING: seqno {} < latest_notif {}",
                ae.avd.seqno,
                cache.latest_notif
            );
            return Err(Error::SeqnoOutdated {
                seqno: ae.avd.seqno,
                latest_notif: cache.latest_notif,
            });
        }

        let outcome = ae.avd.decide(requested, enforcing);

        let key = AvcKey::new(ssid, tsid, tclass);

        keep_local(
            self.id,
            self.generation.load(Ordering::Acquire),
            key,
            &ae.avd,
        );
        cache.entries.push(key, ae);

        Ok(outcome)
    }

    /// Drop every cached decision, here and in every thread's copy.
    /// Called with the cache lock held, so that a lookup that reads the
    /// generation under the lock sees the emptied cache with it.
    fn drop_decisions(&self, cache: &mut AvcCache) {
        cache.entries.clear();
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// The entry for `key`: its saved create SID, and its decision's
    /// seqno. `None` when the key has no entry. Marks the entry used, as
    /// libselinux's `avc_lookup` does.
    fn create_entry(&self, key: AvcKey) -> Option<(Option<SecurityId>, u32)> {
        self.cache()
            .entries
            .get(&key)
            .map(|e| (e.create_sid.clone(), e.avd.seqno))
    }

    /// Save `sid` as the create SID of `key`'s entry, if the entry is
    /// still there and `seqno`, the policy the SID was computed under,
    /// is not older than the latest policy load: a load in between
    /// would leave the old policy's answer in the new cache. libselinux
    /// saves it in any case.
    fn save_create_sid(&self, key: AvcKey, sid: &SecurityId, seqno: u32) {
        let mut cache = self.cache();
        if seqno < cache.latest_notif {
            return;
        }
        if let Some(entry) = cache.entries.peek_mut(&key) {
            entry.create_sid = Some(sid.clone());
        }
    }

    fn clear(&self) {
        self.drop_decisions(&mut self.cache());
    }

    /// Whether decisions are taken as enforcing: the mode, over the
    /// kernel's value under [`AvcMode::Kernel`].
    pub(crate) fn enforcing(&self) -> bool {
        self.mode()
            .enforcing(self.kernel_enforcing.load(Ordering::Relaxed))
    }

    pub(crate) fn mode(&self) -> AvcMode {
        AvcMode::from_u8(self.mode.load(Ordering::Relaxed))
    }

    /// Apply `change` to the kernel value and mode with the cache locked.
    /// When decisions go from permissive to enforcing, the cache is
    /// dropped as libselinux's `avc_ss_reset(0)` does: a permissive
    /// denial ORed its bits into the cached node, which would stay
    /// allowed otherwise. Lookups take the value under the same lock
    /// before they OR, so none ORs after the drop with the old value.
    fn change_enforcing<T>(&self, change: impl FnOnce(&Self) -> T) -> T {
        let mut cache = self.cache();
        let before = self.enforcing();
        let out = change(self);
        if !before && self.enforcing() {
            self.drop_decisions(&mut cache);
            self.cache_stats.reset();
        }
        out
    }

    /// Record the kernel's enforcing mode. `false` when it is the value
    /// already recorded: the page changed for a policy load, or the mode
    /// changed and changed back between two reads.
    pub(crate) fn set_kernel_enforcing(&self, enforcing: bool) -> bool {
        self.change_enforcing(|t| {
            t.kernel_enforcing.swap(enforcing, Ordering::Relaxed) != enforcing
        })
    }

    pub(crate) fn set_mode(&self, mode: AvcMode) {
        self.change_enforcing(|t| t.mode.store(mode as u8, Ordering::Relaxed))
    }

    fn stats(&self) -> AvcStats {
        self.cache_stats.snapshot()
    }

    fn reset(&self) {
        let mut cache = self.cache();
        self.drop_decisions(&mut cache);
        cache.latest_notif = 0;
        drop(cache);
        self.cache_stats.reset();
    }

    pub(crate) fn context_to_sid(&self, context: &SecurityContext) -> SecurityId {
        let raw = context.raw();
        let local = LOCAL_AVC
            .try_with(|local| {
                let mut local = local.borrow_mut();
                local.sync(self.id, self.generation.load(Ordering::Acquire));
                local.sids.get(raw).cloned()
            })
            .ok()
            .flatten();
        if let Some(sid) = local {
            return sid;
        }

        let shared = lock(&self.sidtab).get_or_insert(context.raw_arc()).id;
        // This thread's own allocation of the string, so that clones of
        // the SID it hands out never touch another thread's refcount.
        let sid = SecurityId {
            id: shared,
            context: Arc::from(raw),
        };
        let _ = LOCAL_AVC.try_with(|local| {
            let mut local = local.borrow_mut();
            if local.sids.len() >= LOCAL_SIDS {
                local.sids.clear();
            }
            local.sids.insert(Arc::clone(&sid.context), sid.clone());
        });
        sid
    }

    fn ss_reset(&self, seqno: u32) {
        // Clear the cache and update latest_notif
        let mut cache = self.cache();
        if seqno > cache.latest_notif {
            cache.latest_notif = seqno;
        }
        self.drop_decisions(&mut cache);
        self.cache_stats.reset();
    }
}

/// Copy a shared decision into this thread's copies of table `owner`.
fn keep_local(owner: u64, generation: u64, key: AvcKey, avd: &AvDecision) {
    let _ = LOCAL_AVC.try_with(|local| {
        let mut local = local.borrow_mut();
        local.sync(owner, generation);
        local.keep_decision(key, avd);
    });
}

impl Avc {
    /// The kernel's enforcing mode as the AVC last saw it, whatever
    /// its [`mode`](Self::mode).
    #[cfg(test)]
    pub(crate) fn kernel_enforcing(&self) -> bool {
        self.table.kernel_enforcing.load(Ordering::Relaxed)
    }

    /// Whether this AVC denies what the policy denies: its
    /// [`mode`](Self::mode), or under [`AvcMode::Kernel`] the kernel's
    /// mode as last seen. [`Selinux::is_enforcing`] and
    /// [`Status::is_enforcing`] read the kernel's mode itself.
    pub fn is_enforcing(&self) -> bool {
        self.table.enforcing()
    }

    /// The mode set with [`set_mode`](Self::set_mode); [`AvcMode::Kernel`]
    /// until then.
    pub fn mode(&self) -> AvcMode {
        self.table.mode()
    }

    /// Decide as an enforcing or a permissive system whatever the
    /// kernel's mode, or follow it again with [`AvcMode::Kernel`];
    /// libselinux's `avc_open` option `AVC_OPT_SETENFORCE`.
    ///
    /// The mode decides [`has_perm`](Self::has_perm) and its variants,
    /// and so [`SecurityContext::check_access`]: whether a denial is
    /// returned or let through as permissive, and whether a class or
    /// permission the policy does not know is allowed. The kernel's own
    /// checks of system calls do not change, nor do
    /// [`Selinux::is_enforcing`] and [`Status::is_enforcing`].
    ///
    /// A change from permissive to enforcing decisions drops the cache,
    /// whose nodes hold the permissive grants. No [`AvcEvent`] is sent.
    /// While the mode is fixed, a kernel change is still reported as
    /// [`AvcEvent::SetEnforcing`], once. libselinux reports it again on
    /// every later status page change, and its `selinux_check_access`
    /// clears the option the first time it is called; here the mode
    /// stays until it is set again.
    pub fn set_mode(&self, mode: AvcMode) {
        self.table.set_mode(mode)
    }

    /// Apply what changed on the status page since this AVC last applied
    /// it: the kernel's enforcing mode and a policy load. This is the
    /// only writer of that state. `has_perm`, `compute_create`,
    /// `check_access` and [`Status::updated`] call it, and a
    /// [`NetlinkListener`](crate::NetlinkListener) calls it when a
    /// message arrives; a message's own value is never applied.
    ///
    /// The page is the only source because its sequence orders every
    /// change. Values read at different times from different sources
    /// (two threads, or a thread and a netlink message) carry no order,
    /// and applying them as they arrive let an older value overwrite a
    /// newer one until the next kernel change. A snapshot is read only
    /// by the thread that applies it, under [`SyncGate`], so the AVC
    /// never goes back to an older one.
    ///
    /// libselinux's `selinux_status_updated` has no lock, and its
    /// `avc_has_perm` stops reading the page once a netlink thread or
    /// `avc_netlink_acquire_fd` main loop is set up (`avc.c`), leaving
    /// the netlink messages as the only source.
    ///
    /// Callbacks run on the applying thread after the state is
    /// recorded, so a callback that panics is not run again for the
    /// same change. Nor are the callbacks after it, or the change's other
    /// event (`PolicyLoad` after `SetEnforcing`): the panic reaches the
    /// caller once changes other threads saw meanwhile are applied.
    /// While a callback runs, other threads do not wait;
    /// what they see is applied when it returns. A change from enforcing
    /// to permissive and back that falls between two reads is not
    /// reported.
    pub(crate) fn sync_kernel_state(&self) {
        let kernel = &self.kernel;
        kernel.gate.run(
            || kernel.applied_seqno.load(Ordering::SeqCst) == self.status.read_sequence(),
            || {
                for event in self
                    .commit_kernel_state(self.status.snapshot())
                    .into_iter()
                    .flatten()
                {
                    self.dispatch(event);
                }
            },
        );
    }

    /// Record `snap` as the applied state and return the events to
    /// dispatch for what changed. Runs inside [`SyncGate`].
    fn commit_kernel_state(&self, snap: Snapshot) -> [Option<AvcEvent>; 2] {
        let kernel = &self.kernel;
        let set_enforcing = self
            .table
            .set_kernel_enforcing(snap.enforcing)
            .then_some(AvcEvent::SetEnforcing(snap.enforcing));
        let prev = kernel
            .applied_policyload
            .swap(snap.policyload, Ordering::SeqCst);
        // The kernel-issued policyload counter, not the page sequence:
        // `ss_reset` stores it as `latest_notif`, which is compared with
        // the seqno of `compute_av_flags_raw` (also the counter).
        // Passing the sequence would put `latest_notif` ahead of every
        // later `avd.seqno` and reject each `Avc::insert` as outdated.
        let policy_load = (prev != snap.policyload).then(|| {
            self.ss_reset(snap.policyload);
            crate::stringrep::flush_class_cache();
            crate::stringrep::refresh_mapping();
            crate::policy_files::invalidate_caches();
            AvcEvent::PolicyLoad(snap.policyload)
        });
        kernel.applied_seqno.store(snap.seqno, Ordering::SeqCst);
        [set_enforcing, policy_load]
    }

    /// libselinux `avc_has_perm` with no `auditdata`: decides
    /// `requested` from the cache or the kernel, logs and dispatches
    /// the decision if the policy audits it (see [`AvcEvent`]), and
    /// returns `Error::PermissionDenied` when it is denied in
    /// enforcing mode.
    pub fn has_perm(
        &self,
        ssid: &SecurityId,
        tsid: &SecurityId,
        tclass: SecurityClass,
        requested: AccessVector,
    ) -> Result<AvDecision> {
        self.has_perm_audit(ssid, tsid, tclass, requested, None)
    }

    /// [`has_perm`](Self::has_perm) with the caller's audit data, as
    /// libselinux `avc_has_perm` takes `auditdata`. `audit` is rendered
    /// only when the decision is audited; the text goes into the log
    /// line after `for` and into [`AvcAccess::audit_data`].
    pub fn has_perm_with_audit(
        &self,
        ssid: &SecurityId,
        tsid: &SecurityId,
        tclass: SecurityClass,
        requested: AccessVector,
        audit: &dyn std::fmt::Display,
    ) -> Result<AvDecision> {
        self.has_perm_audit(ssid, tsid, tclass, requested, Some(audit))
    }

    /// libselinux `avc_has_perm` is `avc_has_perm_noaudit` followed by
    /// `avc_audit`.
    fn has_perm_audit(
        &self,
        ssid: &SecurityId,
        tsid: &SecurityId,
        tclass: SecurityClass,
        requested: AccessVector,
        audit: Option<&dyn std::fmt::Display>,
    ) -> Result<AvDecision> {
        let check = self.has_perm_noaudit(ssid, tsid, tclass, requested)?;
        // Audit before the success/failure branch, so a permissive
        // denial (allowed, with bits denied) is still reported.
        self.audit(&check, audit);
        if check.outcome.allowed {
            Ok(check.outcome.decision)
        } else {
            Err(Error::PermissionDenied {
                ssid: ssid.clone(),
                tsid: tsid.clone(),
                tclass,
                requested,
            })
        }
    }

    /// Decide `requested` from the cache or the kernel without auditing
    /// it. Equivalent to libselinux's `avc_has_perm_noaudit`; pass the
    /// result to [`audit`](Self::audit) to log it, or read the decision
    /// and audit later, for instance after checking several requests.
    ///
    /// A denial is `Ok` too: [`AvcCheck::allowed`] says whether the
    /// request may proceed. `Err` means no decision was made: SELinux
    /// is not enabled, the kernel rejected the query (an unknown class
    /// or permission in enforcing mode; when not enforcing libselinux
    /// and rsguard allow it), or policy reloads kept invalidating the
    /// answer.
    ///
    /// As in libselinux, a permissive denial is cached as a grant here,
    /// so the next identical request finds nothing denied; a denial
    /// this call does not pass to [`audit`](Self::audit) is never
    /// reported.
    pub fn has_perm_noaudit<'a>(
        &self,
        ssid: &'a SecurityId,
        tsid: &'a SecurityId,
        tclass: SecurityClass,
        requested: AccessVector,
    ) -> Result<AvcCheck<'a>> {
        sync_kernel_state();

        // Stats are bumped exclusively inside `lookup` (entry_lookups +
        // either entry_hits or entry_misses). An earlier version of
        // this function also incremented them here, which produced
        // double-counted lookups and a spurious miss on every hit —
        // breaking the `hits + misses == lookups` invariant.
        let outcome = match self.table.lookup(ssid, tsid, tclass, requested) {
            Some(outcome) => outcome,
            None => {
                let selinux = Selinux::enabled()?;

                // Bound the recompute retries so a host under constant
                // policy churn cannot spin forever; the final attempt
                // propagates `SeqnoOutdated` to the caller.
                let mut attempts = 0;
                loop {
                    attempts += 1;
                    let avd = match selinux.compute_av_flags_raw(
                        ssid.context(),
                        tsid.context(),
                        tclass,
                        requested,
                    ) {
                        Ok(avd) => avd,
                        // The kernel rejects queries for classes/perms
                        // it does not know with EINVAL. When not
                        // enforcing, libselinux (avc.c) treats this as
                        // "allowed" rather than surfacing an error.
                        Err(e)
                            if !self.is_enforcing()
                                && e.errno() == Some(rustix::io::Errno::INVAL) =>
                        {
                            let mut avd = AvDecision {
                                allowed: 0,
                                decided: 0,
                                auditallow: 0,
                                auditdeny: AccessVector::MAX,
                                seqno: 0,
                                flags: SELINUX_AVD_FLAGS_PERMISSIVE,
                            };
                            // Return the decision before the
                            // permissive grant is folded in, as
                            // `lookup` and `insert` do.
                            break avd.decide(requested, self.is_enforcing());
                        }
                        Err(e) => return Err(e),
                    };

                    let entry = AvcEntry::new(avd);

                    match self.table.insert(ssid, tsid, tclass, requested, entry) {
                        Ok(outcome) => break outcome,
                        // A policy reload landed between the lock-free
                        // compute and the insert (we deliberately drop
                        // the cache lock across the selinuxfs round-trip
                        // — see the comment in `insert`). Recompute
                        // against the new policy instead of failing an
                        // otherwise-valid access, mirroring libselinux
                        // holding `avc_lock` across compute+insert.
                        Err(Error::SeqnoOutdated { .. }) if attempts < 5 => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
        };

        Ok(AvcCheck {
            ssid,
            tsid,
            tclass,
            requested,
            outcome,
        })
    }

    /// Log `check` and dispatch it to the callbacks if the policy audits
    /// it, under the rule [`AvcEvent`] describes. Equivalent to
    /// libselinux's `avc_audit` for a decision `avc_has_perm_noaudit`
    /// made. `audit` is rendered only when the decision is audited; the
    /// text goes into the log line after `for` and into
    /// [`AvcAccess::audit_data`].
    ///
    /// Each call reports again, so auditing the same check twice logs
    /// two lines.
    pub fn audit(&self, check: &AvcCheck<'_>, audit: Option<&dyn std::fmt::Display>) {
        let Some(event) = audit_event(check, audit) else {
            return;
        };
        if log::log_enabled!(event.log_level()) {
            log::log!(event.log_level(), "{}", event);
        }
        self.dispatch(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    /// Build an AVC without going through the full Selinux singleton.
    /// `Status::new()` would normally require the SELinux mount; we
    /// skip the test entirely if it fails so this still runs on
    /// hosts without SELinux. The skip is printed, as
    /// [`crate::selinux_enabled_or_skip`] does, so a green run on such a
    /// host is visibly not a pass.
    fn make_avc() -> Option<Avc> {
        match Avc::new() {
            Ok(avc) => Some(avc),
            Err(e) => {
                eprintln!(
                    "SKIP {}: Avc::new failed: {e}",
                    std::thread::current().name().unwrap_or("<test>")
                );
                None
            }
        }
    }

    #[test]
    fn callback_fires_on_dispatch() {
        let avc = match make_avc() {
            Some(a) => a,
            None => return,
        };
        let hits = Arc::new(AtomicU32::new(0));
        let h = hits.clone();
        let handle = avc.add_callback(move |_| {
            h.fetch_add(1, Ordering::Relaxed);
        });

        avc.dispatch(AvcEvent::Reset);
        avc.dispatch(AvcEvent::SetEnforcing(true));
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        avc.remove_callback(handle);
        avc.dispatch(AvcEvent::Reset);
        assert_eq!(
            hits.load(Ordering::Relaxed),
            2,
            "removed callback should no longer fire"
        );
    }

    #[test]
    fn remove_unknown_handle_is_noop() {
        let avc = match make_avc() {
            Some(a) => a,
            None => return,
        };
        avc.remove_callback(CallbackHandle(999));
        // No panic, no error — just exits cleanly.
    }

    fn sid(id: u32, ctx: &str) -> SecurityId {
        SecurityId {
            id,
            context: Arc::<str>::from(ctx),
        }
    }

    /// Run the audit rule on `avd` the way `has_perm` does: classify
    /// with `process_allowed` on a copy, audit against the original.
    fn audit(avd: &AvDecision, requested: AccessVector, enforcing: bool) -> Option<AvcEvent> {
        audit_with(avd, requested, enforcing, None)
    }

    fn audit_with(
        avd: &AvDecision,
        requested: AccessVector,
        enforcing: bool,
        data: Option<&dyn std::fmt::Display>,
    ) -> Option<AvcEvent> {
        audit_outcome(avd.clone().decide(requested, enforcing), requested, data)
    }

    fn audit_outcome(
        outcome: Outcome,
        requested: AccessVector,
        data: Option<&dyn std::fmt::Display>,
    ) -> Option<AvcEvent> {
        let (s, t) = (sid(1, "s"), sid(2, "t"));
        let check = AvcCheck {
            ssid: &s,
            tsid: &t,
            tclass: SecurityClass::new(0xfff0),
            requested,
            outcome,
        };
        audit_event(&check, data)
    }

    /// Counts how often it is rendered.
    struct CountingData(std::cell::Cell<u32>);

    impl std::fmt::Display for CountingData {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.0.set(self.0.get() + 1);
            f.write_str("pid=7 comm=\"x\"")
        }
    }

    #[test]
    fn audit_data_is_rendered_only_when_audited() {
        let data = CountingData(std::cell::Cell::new(0));
        // Allowed without auditallow, and a dontaudit denial: nothing.
        assert!(audit_with(&decision(0b1, 0, AccessVector::MAX), 0b1, true, Some(&data)).is_none());
        assert!(audit_with(&decision(0, 0, !0b1), 0b1, true, Some(&data)).is_none());
        assert_eq!(data.0.get(), 0);

        match audit_with(&decision(0, 0, AccessVector::MAX), 0b1, true, Some(&data)) {
            Some(AvcEvent::Deny { access, .. }) => {
                assert_eq!(access.audit_data.as_deref(), Some("pid=7 comm=\"x\""));
            }
            other => panic!("expected Deny, got {other:?}"),
        }
        assert_eq!(data.0.get(), 1);

        match audit(&decision(0, 0, AccessVector::MAX), 0b1, true) {
            Some(AvcEvent::Deny { access, .. }) => assert_eq!(access.audit_data, None),
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    /// libselinux writes the audit callback's text between `for ` and
    /// ` scontext=`.
    #[test]
    fn display_puts_audit_data_after_for() {
        let data = "pid=7 comm=\"x\"";
        let event = audit_with(&decision(0, 0, AccessVector::MAX), 0b1, true, Some(&data)).unwrap();
        assert_eq!(
            event.to_string(),
            "avc:  denied  { 0x1 } for pid=7 comm=\"x\" scontext=s tcontext=t tclass=65520 \
             permissive=0"
        );
        let event = audit_with(&decision(0b1, 0b1, 0), 0b1, true, Some(&data)).unwrap();
        assert_eq!(
            event.to_string(),
            "avc:  granted  { 0x1 } for pid=7 comm=\"x\" scontext=s tcontext=t tclass=65520"
        );
    }

    fn decision(
        allowed: AccessVector,
        auditallow: AccessVector,
        auditdeny: AccessVector,
    ) -> AvDecision {
        let mut avd = AvDecision::new(0);
        avd.allowed = allowed;
        avd.decided = AccessVector::MAX;
        avd.auditallow = auditallow;
        avd.auditdeny = auditdeny;
        avd
    }

    #[test]
    fn grants_audit_only_auditallow_bits() {
        assert!(audit(&decision(0b11, 0, AccessVector::MAX), 0b11, true).is_none());
        match audit(&decision(0b11, 0b10, AccessVector::MAX), 0b11, true) {
            Some(AvcEvent::Grant(a)) => assert_eq!(a.audited, 0b10),
            other => panic!("expected Grant, got {other:?}"),
        }
    }

    #[test]
    fn denials_skip_dontaudit_bits() {
        // auditdeny lacking a bit is how the kernel expresses dontaudit.
        let all_dontaudit = decision(0b01, 0, !0b10);
        assert!(audit(&all_dontaudit, 0b11, true).is_none());

        let partly = decision(0b00, 0, !0b10);
        match audit(&partly, 0b11, true) {
            Some(AvcEvent::Deny {
                access,
                denied,
                permissive,
            }) => {
                assert_eq!(denied, 0b11);
                assert_eq!(access.audited, 0b01);
                assert!(!permissive);
            }
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[test]
    fn empty_request_is_not_audited() {
        let avd = decision(0, AccessVector::MAX, AccessVector::MAX);
        assert!(audit(&avd, 0, true).is_none());
        assert!(audit(&avd, 0, false).is_none());
    }

    /// The first permissive denial is audited; the cache entry then
    /// holds the grant, so a repeat is not (libselinux behaves alike).
    #[test]
    fn permissive_denial_is_audited_once() {
        let mut cached = decision(0, 0, AccessVector::MAX);
        let outcome = cached.decide(0b1, false);
        assert!(outcome.allowed && outcome.permissive);
        let first = audit_outcome(outcome, 0b1, None);
        assert!(matches!(
            first,
            Some(AvcEvent::Deny {
                permissive: true,
                ..
            })
        ));
        assert!(audit(&cached, 0b1, false).is_none());
    }

    #[test]
    fn display_matches_libselinux_layout() {
        let event = audit(&decision(0, 0, AccessVector::MAX), 0b101, true).unwrap();
        assert_eq!(
            event.to_string(),
            "avc:  denied  { 0x5 } for  scontext=s tcontext=t tclass=65520 permissive=0"
        );
        let event = audit(&decision(0b1, 0b1, 0), 0b1, true).unwrap();
        assert_eq!(
            event.to_string(),
            "avc:  granted  { 0x1 } for  scontext=s tcontext=t tclass=65520"
        );
        assert_eq!(
            AvcEvent::SetEnforcing(true).to_string(),
            "avc:  op=setenforce lsm=selinux enforcing=1 res=1"
        );
        assert_eq!(
            AvcEvent::PolicyLoad(3).to_string(),
            "avc:  op=load_policy lsm=selinux seqno=3 res=1"
        );
    }

    #[test]
    fn process_allowed_classifies_grant() {
        // All requested bits already in `allowed` → grant, no denied bits.
        let mut avd = AvDecision::new(0);
        avd.allowed = 0b1111;
        avd.decided = 0b1111;
        let (allowed, denied, permissive) =
            avd.process_allowed(0b0011, /* enforcing = */ true);
        assert!(allowed);
        assert_eq!(denied, 0);
        assert!(!permissive);
    }

    #[test]
    fn process_allowed_classifies_enforcing_deny() {
        let mut avd = AvDecision::new(0);
        avd.allowed = 0b0001;
        avd.decided = 0b1111;
        let (allowed, denied, permissive) = avd.process_allowed(0b0011, true);
        assert!(!allowed, "enforcing deny must propagate to caller");
        assert_eq!(denied, 0b0010);
        assert!(!permissive);
    }

    #[test]
    fn process_allowed_classifies_permissive_deny() {
        let mut avd = AvDecision::new(0);
        avd.allowed = 0b0001;
        avd.decided = 0b1111;
        // !enforcing OR SELINUX_AVD_FLAGS_PERMISSIVE flips it to "allowed".
        avd.flags |= SELINUX_AVD_FLAGS_PERMISSIVE;
        let (allowed, denied, permissive) = avd.process_allowed(0b0011, true);
        assert!(allowed, "permissive denial must let caller proceed");
        assert_eq!(denied, 0b0010);
        assert!(permissive, "permissive flag must be reported");
    }

    /// Regression: `has_perm` used to bump `entry_lookups` and
    /// `entry_misses` at its entry, then `lookup` would bump them again,
    /// breaking the `hits + misses == lookups` invariant and recording
    /// a spurious miss on every hit. After the fix, stats are owned
    /// solely by `lookup`.
    #[test]
    fn has_perm_hit_path_keeps_stats_invariant() {
        let avc = match make_avc() {
            Some(a) => a,
            None => return,
        };

        // Seed the cache so `lookup` hits without consulting selinuxfs
        // (which `make_avc` may not have access to in test environments).
        let ssid = SecurityId {
            id: 1,
            context: Arc::<str>::from("u:r:t:s0"),
        };
        let tsid = SecurityId {
            id: 2,
            context: Arc::<str>::from("u:r:t:s0"),
        };
        let tclass = SecurityClass::new(7);
        let requested: AccessVector = 0b0001;

        let mut avd = AvDecision::new(0);
        avd.allowed = 0b1111;
        avd.decided = 0b1111;
        let entry = AvcEntry::new(avd);
        avc.table
            .insert(&ssid, &tsid, tclass, requested, entry)
            .expect("seed cache entry");

        let before = avc.stats();
        let _ = avc.has_perm(&ssid, &tsid, tclass, requested);
        let after = avc.stats();

        let lookups = after.entry_lookups - before.entry_lookups;
        let hits = after.entry_hits - before.entry_hits;
        let misses = after.entry_misses - before.entry_misses;
        assert_eq!(lookups, 1, "exactly one lookup recorded per has_perm");
        assert_eq!(hits, 1, "the seeded entry must register a hit");
        assert_eq!(misses, 0, "hit path must not record a miss");
        assert_eq!(hits + misses, lookups, "invariant hits + misses == lookups");
    }

    /// `has_perm_noaudit` returns a denial as `Ok` and fires no
    /// callback; `audit` then fires it once per call. A denial of the
    /// same request through `has_perm` is `Err` when enforcing.
    #[test]
    fn noaudit_returns_denials_and_audit_reports_them() {
        let avc = match make_avc() {
            Some(a) => a,
            None => return,
        };
        let ssid = SecurityId {
            id: 1,
            context: Arc::<str>::from("u:r:a:s0"),
        };
        let tsid = SecurityId {
            id: 2,
            context: Arc::<str>::from("u:r:b:s0"),
        };
        let tclass = SecurityClass::new(7);
        let mut avd = AvDecision::new(0);
        avd.allowed = 0b01;
        avd.decided = 0b11;
        // Requesting the granted bit folds nothing in, enforcing or not.
        avc.table
            .insert(&ssid, &tsid, tclass, 0b01, AvcEntry::new(avd))
            .expect("seed cache entry");

        let events = Arc::new(AtomicU32::new(0));
        let seen = events.clone();
        let handle = avc.add_callback(move |e| {
            if matches!(e, AvcEvent::Deny { .. }) {
                seen.fetch_add(1, Ordering::Relaxed);
            }
        });

        let enforcing = avc.is_enforcing();
        let check = avc
            .has_perm_noaudit(&ssid, &tsid, tclass, 0b10)
            .expect("a denial is a decision");
        assert_eq!(check.denied(), 0b10);
        assert_eq!(check.decision().allowed(), 0b01);
        assert_eq!(check.allowed(), !enforcing);
        assert_eq!(check.is_permissive(), !enforcing);
        assert_eq!((check.ssid().id(), check.tsid().id()), (1, 2));
        assert_eq!(
            events.load(Ordering::Relaxed),
            0,
            "noaudit must not dispatch"
        );

        avc.audit(&check, None);
        assert_eq!(events.load(Ordering::Relaxed), 1);
        avc.audit(&check, None);
        assert_eq!(events.load(Ordering::Relaxed), 2);

        if enforcing {
            assert!(matches!(
                avc.has_perm(&ssid, &tsid, tclass, 0b10),
                Err(Error::PermissionDenied { .. })
            ));
            assert_eq!(events.load(Ordering::Relaxed), 3);
            // An empty request denies nothing and is still refused.
            let empty = avc.has_perm_noaudit(&ssid, &tsid, tclass, 0).unwrap();
            assert_eq!((empty.denied(), empty.allowed()), (0, false));
        }
        avc.remove_callback(handle);
    }

    #[test]
    fn callbacks_independent() {
        let avc = match make_avc() {
            Some(a) => a,
            None => return,
        };
        let a_hits = Arc::new(AtomicU32::new(0));
        let b_hits = Arc::new(AtomicU32::new(0));
        let a = a_hits.clone();
        let b = b_hits.clone();
        let h_a = avc.add_callback(move |_| {
            a.fetch_add(1, Ordering::Relaxed);
        });
        let _h_b = avc.add_callback(move |_| {
            b.fetch_add(1, Ordering::Relaxed);
        });

        avc.dispatch(AvcEvent::Reset);
        assert_eq!(a_hits.load(Ordering::Relaxed), 1);
        assert_eq!(b_hits.load(Ordering::Relaxed), 1);

        avc.remove_callback(h_a);
        avc.dispatch(AvcEvent::Reset);
        assert_eq!(a_hits.load(Ordering::Relaxed), 1);
        assert_eq!(b_hits.load(Ordering::Relaxed), 2);
    }

    // The tests below drive `AvcTable` directly: it needs no selinuxfs,
    // so they run on any host. They pin down that a thread's copies
    // answer as the shared cache would.

    fn ctx(raw: &str) -> SecurityContext {
        SecurityContext::from_raw(raw)
    }

    fn entry(allowed: AccessVector, decided: AccessVector, flags: u32) -> AvcEntry {
        AvcEntry::new(AvDecision {
            allowed,
            decided,
            auditallow: 0,
            auditdeny: AccessVector::MAX,
            seqno: 0,
            flags,
        })
    }

    const CLASS: SecurityClass = SecurityClass::new(6);

    #[test]
    fn local_sids_match_the_shared_table() {
        let table = Arc::new(AvcTable::default());
        let a = table.context_to_sid(&ctx("u:r:a:s0"));
        let again = table.context_to_sid(&ctx("u:r:a:s0"));
        let b = table.context_to_sid(&ctx("u:r:b:s0"));
        assert_eq!(a, again);
        assert_ne!(a.id(), b.id());
        let t = Arc::clone(&table);
        let (a2, b2) = std::thread::spawn(move || {
            (
                t.context_to_sid(&ctx("u:r:a:s0")),
                t.context_to_sid(&ctx("u:r:b:s0")),
            )
        })
        .join()
        .unwrap();
        assert_eq!((a2, b2), (a, b));
    }

    #[test]
    fn reset_and_policy_load_drop_local_decisions() {
        let table = AvcTable::default();
        let s = table.context_to_sid(&ctx("u:r:a:s0"));
        let t = table.context_to_sid(&ctx("u:r:b:s0"));
        for drop_all in [
            (|t: &AvcTable| t.clear()) as fn(&AvcTable),
            |t| t.reset(),
            |t| t.ss_reset(1),
        ] {
            table.insert(&s, &t, CLASS, 1, entry(1, 1, 0)).unwrap();
            assert!(table.lookup(&s, &t, CLASS, 1).is_some());
            drop_all(&table);
            assert!(table.lookup(&s, &t, CLASS, 1).is_none());
        }
    }

    #[test]
    fn tables_do_not_share_local_decisions() {
        let one = AvcTable::default();
        let two = AvcTable::default();
        let s = one.context_to_sid(&ctx("u:r:a:s0"));
        let t = one.context_to_sid(&ctx("u:r:b:s0"));
        // The same SID numbers in the second table.
        assert_eq!(two.context_to_sid(&ctx("u:r:a:s0")).id(), s.id());
        assert_eq!(two.context_to_sid(&ctx("u:r:b:s0")).id(), t.id());
        one.insert(&s, &t, CLASS, 1, entry(1, 1, 0)).unwrap();
        assert!(two.lookup(&s, &t, CLASS, 1).is_none());
        assert!(one.lookup(&s, &t, CLASS, 1).is_some());
    }

    /// A permissive denial ORs the requested bits into the shared node,
    /// so each denied bit is reported once per process. A thread whose
    /// copy predates another thread's OR must not report it again.
    #[test]
    fn permissive_denials_are_reported_once_across_threads() {
        let table = Arc::new(AvcTable::default());
        let s = table.context_to_sid(&ctx("u:r:a:s0"));
        let t = table.context_to_sid(&ctx("u:r:b:s0"));
        table
            .insert(
                &s,
                &t,
                CLASS,
                0,
                entry(0, 0b11, SELINUX_AVD_FLAGS_PERMISSIVE),
            )
            .unwrap();

        // This thread: bit 0 denied, let through, ORed in; its copy now
        // allows bit 0 only.
        let Outcome {
            allowed,
            denied,
            permissive,
            ..
        } = table.lookup(&s, &t, CLASS, 0b01).unwrap();
        assert!(allowed && permissive);
        assert_eq!(denied, 0b01);

        // Another thread: bit 1 denied and ORed into the shared node.
        let (t2, s2, tt2) = (Arc::clone(&table), s.clone(), t.clone());
        let other = std::thread::spawn(move || t2.lookup(&s2, &tt2, CLASS, 0b10).unwrap())
            .join()
            .unwrap();
        assert_eq!(other.denied, 0b10);

        // Back here, bit 1 is already allowed in the shared node.
        let Outcome {
            allowed,
            denied,
            permissive,
            ..
        } = table.lookup(&s, &t, CLASS, 0b10).unwrap();
        assert!(allowed);
        assert_eq!((denied, permissive), (0, false));
        assert_eq!(table.lookup(&s, &t, CLASS, 0b01).unwrap().denied, 0);
    }

    #[test]
    fn modes_combine_with_the_kernel_value() {
        for kernel in [true, false] {
            assert_eq!(AvcMode::Kernel.enforcing(kernel), kernel);
            assert!(AvcMode::Enforcing.enforcing(kernel));
            assert!(!AvcMode::Permissive.enforcing(kernel));
        }
        for mode in [AvcMode::Kernel, AvcMode::Enforcing, AvcMode::Permissive] {
            assert_eq!(AvcMode::from_u8(mode as u8), mode);
        }
        assert_eq!(AvcMode::default(), AvcMode::Kernel);
    }

    /// A permissive grant ORed into the cache does not outlive a switch
    /// to enforcing decisions, by mode or by the kernel.
    #[test]
    fn switching_to_enforcing_drops_permissive_grants() {
        let table = AvcTable::default();
        let s = table.context_to_sid(&ctx("u:r:a:s0"));
        let t = table.context_to_sid(&ctx("u:r:b:s0"));
        let denied = || entry(0, 0b1, 0);

        table.set_mode(AvcMode::Permissive);
        let first = table.insert(&s, &t, CLASS, 1, denied()).unwrap();
        assert!(first.allowed && first.permissive);
        assert_eq!(first.denied, 1);
        // The grant is in the cache now.
        let cached = table.lookup(&s, &t, CLASS, 1).unwrap();
        assert!(cached.allowed);
        assert_eq!(cached.denied, 0);

        table.set_mode(AvcMode::Enforcing);
        assert!(table.lookup(&s, &t, CLASS, 1).is_none());
        let enforced = table.insert(&s, &t, CLASS, 1, denied()).unwrap();
        assert!(!enforced.allowed);
        assert_eq!(enforced.denied, 1);

        // The kernel: permissive, then enforcing again.
        table.set_mode(AvcMode::Kernel);
        assert!(table.set_kernel_enforcing(false));
        assert!(!table.set_kernel_enforcing(false), "a duplicate");
        assert!(table.lookup(&s, &t, CLASS, 1).unwrap().allowed);
        assert!(table.set_kernel_enforcing(true));
        assert!(table.lookup(&s, &t, CLASS, 1).is_none());
    }

    /// Under a fixed mode a kernel change neither changes decisions nor
    /// drops the cache; leaving permissive decisions drops nothing either.
    #[test]
    fn a_fixed_mode_ignores_kernel_changes() {
        let table = AvcTable::default();
        let s = table.context_to_sid(&ctx("u:r:a:s0"));
        let t = table.context_to_sid(&ctx("u:r:b:s0"));
        table.set_mode(AvcMode::Enforcing);
        table.insert(&s, &t, CLASS, 1, entry(0, 0b1, 0)).unwrap();

        assert!(table.set_kernel_enforcing(false));
        assert!(table.enforcing());
        assert!(table.set_kernel_enforcing(true));
        assert!(
            !table.lookup(&s, &t, CLASS, 1).unwrap().allowed,
            "still cached, still denied"
        );

        // Enforcing to permissive keeps the cached decision.
        table.set_mode(AvcMode::Permissive);
        assert!(table.lookup(&s, &t, CLASS, 1).is_some());
        assert_eq!(table.mode(), AvcMode::Permissive);
    }

    /// The mode on a detached [`Avc`]: `has_perm` lets a denial through
    /// as permissive, and denies it again after the switch back.
    #[test]
    fn set_mode_decides_has_perm() {
        let Some(avc) = make_avc() else {
            return;
        };
        let ssid = SecurityId {
            id: 1,
            context: Arc::<str>::from("u:r:a:s0"),
        };
        let tsid = SecurityId {
            id: 2,
            context: Arc::<str>::from("u:r:b:s0"),
        };
        let tclass = SecurityClass::new(7);
        let seed = || {
            let mut avd = AvDecision::new(0);
            avd.decided = 0b1;
            avc.table
                .insert(&ssid, &tsid, tclass, 0, AvcEntry::new(avd))
                .expect("seed cache entry");
        };
        let permissive = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&permissive);
        let handle = avc.add_callback(move |e| {
            if let AvcEvent::Deny { permissive, .. } = e {
                seen.lock().unwrap().push(*permissive);
            }
        });

        avc.set_mode(AvcMode::Permissive);
        assert_eq!(avc.mode(), AvcMode::Permissive);
        assert!(!avc.is_enforcing());
        seed();
        avc.has_perm(&ssid, &tsid, tclass, 0b1)
            .expect("let through as permissive");
        assert_eq!(*permissive.lock().unwrap(), [true]);

        avc.set_mode(AvcMode::Enforcing);
        assert!(avc.is_enforcing());
        seed();
        assert!(matches!(
            avc.has_perm(&ssid, &tsid, tclass, 0b1),
            Err(Error::PermissionDenied { .. })
        ));
        assert_eq!(*permissive.lock().unwrap(), [true, false]);

        avc.set_mode(AvcMode::Kernel);
        assert_eq!(avc.is_enforcing(), avc.kernel_enforcing());
        avc.remove_callback(handle);
    }

    /// A thread that panics holding the cache lock leaves the cache
    /// emptied and usable, not failing: the next lock takes the data,
    /// drops every entry and clears the poisoning.
    #[test]
    fn a_poisoned_cache_is_emptied_and_used() {
        let table = Arc::new(AvcTable::default());
        let s = table.context_to_sid(&ctx("u:r:a:s0"));
        let t = table.context_to_sid(&ctx("u:r:b:s0"));
        table
            .insert(&s, &t, CLASS, 0b1, entry(0b1, 0b1, 0))
            .unwrap();
        let key = AvcKey::new(&s, &t, CLASS);
        assert!(table.create_entry(key).is_some());

        let holder = Arc::clone(&table);
        let panicked = std::thread::spawn(move || {
            let _cache = holder.cache.lock().unwrap();
            panic!("poison the cache");
        })
        .join();
        assert!(panicked.is_err());
        assert!(table.cache.is_poisoned());

        assert!(table.create_entry(key).is_none(), "entries dropped");
        assert!(!table.cache.is_poisoned(), "poisoning cleared");
        table
            .insert(&s, &t, CLASS, 0b1, entry(0b1, 0b1, 0))
            .unwrap();
        assert!(table.create_entry(key).is_some(), "used again");
    }

    /// A saved create SID lives as long as its entry: it is kept until
    /// the cache is dropped or the entry evicted, and an answer from an
    /// older policy is not saved.
    #[test]
    fn create_sids_go_with_their_entry() {
        let table = AvcTable::default();
        let s = table.context_to_sid(&ctx("u:r:a:s0"));
        let t = table.context_to_sid(&ctx("u:r:b:s0"));
        let new = table.context_to_sid(&ctx("u:r:new:s0"));
        let key = AvcKey::new(&s, &t, CLASS);
        assert!(table.create_entry(key).is_none());

        for drop_all in [
            (|t: &AvcTable| t.clear()) as fn(&AvcTable),
            |t| t.reset(),
            |t| t.ss_reset(0),
        ] {
            table.insert(&s, &t, CLASS, 0, entry(0, 0, 0)).unwrap();
            assert_eq!(table.create_entry(key), Some((None, 0)));
            table.save_create_sid(key, &new, 0);
            assert_eq!(table.create_entry(key), Some((Some(new.clone()), 0)));
            drop_all(&table);
            assert!(table.create_entry(key).is_none());
        }

        // Computed under policy 0, after policy 1 was loaded.
        table.ss_reset(1);
        let mut current = entry(0, 0, 0);
        current.avd.seqno = 1;
        table.insert(&s, &t, CLASS, 0, current).unwrap();
        table.save_create_sid(key, &new, 0);
        assert_eq!(table.create_entry(key), Some((None, 1)));
        table.save_create_sid(key, &new, 1);
        assert_eq!(table.create_entry(key), Some((Some(new.clone()), 1)));

        // Evicted with the entry.
        for n in 0..AVC_CACHE_SLOTS as u16 {
            let mut other = entry(0, 0, 0);
            other.avd.seqno = 1;
            table
                .insert(&s, &t, SecurityClass::new(1000 + n), 0, other)
                .unwrap();
        }
        assert!(table.create_entry(key).is_none());
    }

    /// `compute_create` and `compute_member` on a detached [`Avc`] give
    /// the SIDs of the contexts the kernel computes, and the create SID
    /// is answered from the entry afterwards.
    #[test]
    fn compute_create_and_member_give_the_kernels_sids() {
        let Some(avc) = make_avc() else {
            return;
        };
        let Ok(scon) = SecurityContext::current() else {
            return;
        };
        // `/` exists and is labeled on Linux and Android alike; Android
        // has no `/tmp`.
        let tcon =
            crate::xattr::SelinuxXattr::get_label(std::path::Path::new("/")).expect("label of /");
        let tclass = crate::string_to_security_class("file").expect("class file");
        let ssid = avc.context_to_sid(&scon);
        let tsid = avc.context_to_sid(&tcon);

        let created = avc.compute_create(&ssid, &tsid, tclass).unwrap();
        let want = scon.compute_create(&tcon, tclass).unwrap();
        assert_eq!(created.context(), want.raw());
        let key = AvcKey::new(&ssid, &tsid, tclass);
        assert_eq!(
            avc.table.create_entry(key).map(|(sid, _)| sid),
            Some(Some(created.clone()))
        );
        assert_eq!(avc.compute_create(&ssid, &tsid, tclass).unwrap(), created);

        let member = avc.compute_member(&ssid, &tsid, tclass).unwrap();
        assert_eq!(
            member.context(),
            scon.compute_member(&tcon, tclass).unwrap().raw()
        );
    }

    #[test]
    fn stats_add_up_across_threads() {
        let table = Arc::new(AvcTable::default());
        let s = table.context_to_sid(&ctx("u:r:a:s0"));
        let t = table.context_to_sid(&ctx("u:r:b:s0"));
        table.insert(&s, &t, CLASS, 1, entry(1, 1, 0)).unwrap();
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let (table, s, t) = (Arc::clone(&table), s.clone(), t.clone());
                std::thread::spawn(move || {
                    for _ in 0..100 {
                        assert!(table.lookup(&s, &t, CLASS, 1).is_some());
                        assert!(table.lookup(&s, &t, SecurityClass::new(7), 1).is_none());
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        let stats = table.stats();
        assert_eq!(stats.entry_lookups, 800);
        assert_eq!(stats.entry_hits, 400);
        assert_eq!(stats.entry_misses, 400);
        table.reset();
        assert_eq!(table.stats().entry_lookups, 0);
    }
}
