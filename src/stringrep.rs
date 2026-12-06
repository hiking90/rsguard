// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Convert between string and numeric representations of SELinux
//! security classes and access vector permissions.
//!
//! ## Naming convention
//!
//! `map_class` / `unmap_class` (and the perm counterparts
//! `map_perm` / `unmap_perm`) follow libselinux's convention:
//!
//! | function | direction |
//! |---|---|
//! | `map_class` | kernel → user |
//! | `unmap_class` | user → kernel |
//!
//! The mnemonic is "kernel ids are mapped into user space, so
//! `map_class` lifts a kernel id to the user-facing one"; callers
//! invoke `unmap_class` right before any selinuxfs write that needs a
//! kernel-native id. With no [`set_class_mapping`] installed (the
//! common case) every path collapses to identity.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::read_dir;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use crate::published::{LocalCopy, Published};

use crate::errors::*;
use crate::init::Selinux;

/// Serializes writers to the global mapping table. `set_class_mapping`,
/// `reset_class_mapping`, and `refresh_mapping` all acquire this
/// `Mutex` for the *entire* read-snapshot → rebuild → write cycle. The
/// `RwLock<MappingTable>` underneath only protects the swap itself; this
/// outer lock is what keeps `refresh_mapping`'s stale snapshot from
/// silently overwriting an intervening `set_class_mapping` call.
static MAPPING_WRITE: Mutex<()> = Mutex::new(());

fn mapping_write_lock() -> &'static Mutex<()> {
    &MAPPING_WRITE
}

/// Maximum number of permission vectors (access vector bits)
const MAXVECTORS: usize = 8 * std::mem::size_of::<AccessVector>();

// POSIX file type bits from `<sys/stat.h>` ("S_IF*"), as `u32`.
//
// These bit values are part of the stable Linux/Android kernel UAPI
// (`include/uapi/linux/stat.h`) and have been fixed since the
// platform's inception. We define them locally instead of going
// through `libc::S_IF*` to sidestep the `libc::mode_t` width drift —
// `mode_t` is `u16` on 32-bit Android (armv7 / i686) but `u32` on
// every other supported target, which makes the constants type-unify
// awkwardly at use-sites. The public API uses `u32` (the width of
// `st_mode` in Linux's UAPI `struct stat`), so a single set of `u32`
// constants is both correct on every platform and the only width
// callers need to deal with.
pub(crate) const S_IFMT: u32 = 0o170000;
pub(crate) const S_IFREG: u32 = 0o100000;
pub(crate) const S_IFDIR: u32 = 0o040000;
pub(crate) const S_IFCHR: u32 = 0o020000;
pub(crate) const S_IFBLK: u32 = 0o060000;
pub(crate) const S_IFIFO: u32 = 0o010000;
pub(crate) const S_IFLNK: u32 = 0o120000;
pub(crate) const S_IFSOCK: u32 = 0o140000;

/// Security class type (equivalent to security_class_t in C)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SecurityClass(u16);

impl SecurityClass {
    /// Create a new SecurityClass from a raw value
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// Get the raw value
    pub const fn value(self) -> u16 {
        self.0
    }

    /// Create SecurityClass from a class name
    pub fn from_name(name: &str) -> Result<Self> {
        string_to_security_class(name)
    }

    /// Create SecurityClass from a POSIX file mode (`stat::st_mode`
    /// or the `mode` argument of `selabel_lookup`). The type is `u32`
    /// — matches the width of `st_mode` in Linux's UAPI `struct stat`,
    /// free from the libc `mode_t` dependency at the API surface.
    pub fn from_mode(mode: u32) -> Result<Self> {
        mode_to_security_class(mode)
    }

    /// Convert to string representation
    pub fn to_string(self) -> Option<String> {
        security_class_to_string(self)
    }

    /// Class number to send in raw selinuxfs writes
    /// (`/sys/fs/selinux/{create,member,relabel,validatetrans,access}`).
    ///
    /// Returns the kernel-native id corresponding to this
    /// user-facing class. With no [`set_class_mapping`] installed
    /// (the common case) this is the identity. Matches libselinux's
    /// `unmap_class`.
    pub fn unmap(self) -> u16 {
        unmap_class(self).value()
    }

    /// Get permission vector from permission name
    pub fn perm_from_name(self, perm_name: &str) -> Result<AccessVector> {
        string_to_av_perm(self, perm_name)
    }

    /// Get permission string from access vector
    pub fn perm_to_string(self, av: AccessVector) -> Option<String> {
        security_av_perm_to_string(self, av)
    }

    /// Get formatted access vector string
    pub fn av_string(self, av: AccessVector) -> Result<String> {
        security_av_string(self, av)
    }

    /// Commonly used security classes as constants
    pub const UNSPECIFIED: Self = Self(0);

    /// Try to get SecurityClass for regular files
    pub fn file() -> Result<Self> {
        Self::from_name("file")
    }

    /// Try to get SecurityClass for directories
    pub fn dir() -> Result<Self> {
        Self::from_name("dir")
    }

    /// Try to get SecurityClass for character devices
    pub fn chr_file() -> Result<Self> {
        Self::from_name("chr_file")
    }

    /// Try to get SecurityClass for block devices
    pub fn blk_file() -> Result<Self> {
        Self::from_name("blk_file")
    }

    /// Try to get SecurityClass for FIFOs
    pub fn fifo_file() -> Result<Self> {
        Self::from_name("fifo_file")
    }

    /// Try to get SecurityClass for symbolic links
    pub fn lnk_file() -> Result<Self> {
        Self::from_name("lnk_file")
    }

    /// Try to get SecurityClass for sockets
    pub fn sock_file() -> Result<Self> {
        Self::from_name("sock_file")
    }
}

impl From<u16> for SecurityClass {
    fn from(value: u16) -> Self {
        Self::new(value)
    }
}

impl From<SecurityClass> for u16 {
    fn from(sc: SecurityClass) -> Self {
        sc.value()
    }
}

impl TryFrom<&str> for SecurityClass {
    type Error = Error;

    fn try_from(name: &str) -> Result<Self> {
        Self::from_name(name)
    }
}

impl TryFrom<String> for SecurityClass {
    type Error = Error;

    fn try_from(name: String) -> Result<Self> {
        Self::from_name(&name)
    }
}

impl TryFrom<u32> for SecurityClass {
    type Error = Error;

    fn try_from(mode: u32) -> Result<Self> {
        Self::from_mode(mode)
    }
}

impl std::str::FromStr for SecurityClass {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_name(s)
    }
}

impl std::fmt::Display for SecurityClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match security_class_to_string(*self) {
            Some(name) => write!(f, "{}", name),
            None => write!(f, "SecurityClass({})", self.0),
        }
    }
}

/// Access vector type (equivalent to access_vector_t in C)
pub type AccessVector = u32;

/// Represents a discovered class node containing class information
#[derive(Debug, Clone)]
struct DiscoverClassNode {
    name: String,
    value: SecurityClass,
    perms: Vec<Option<String>>,
}

impl DiscoverClassNode {
    fn new(name: String, value: SecurityClass) -> Self {
        Self {
            name,
            value,
            perms: vec![None; MAXVECTORS],
        }
    }
}

/// Classes read from selinuxfs, by name and by kernel value. A class is
/// added once, when first named, and the cache is emptied on a policy
/// load, so every access check reads it and almost none change it:
/// readers go through a per-thread snapshot (`Published`).
///
/// An access check by name hashes the class name here, so the maps use
/// foldhash, as the AVC's per-thread copies do. They hold only the
/// policy's classes.
#[derive(Default, Clone)]
struct ClassCache {
    by_name: HashMap<String, Arc<DiscoverClassNode>, foldhash::fast::RandomState>,
    by_value: HashMap<SecurityClass, Arc<DiscoverClassNode>, foldhash::fast::RandomState>,
}

static DISCOVER_CLASS_CACHE: OnceLock<Published<ClassCache>> = OnceLock::new();

thread_local! {
    // clippy 0.1.100 reports this already `const` initializer on Android
    // targets only; 0.1.85 does not.
    #[allow(clippy::missing_const_for_thread_local)]
    static CLASS_CACHE_COPY: LocalCopy<ClassCache> = const { RefCell::new(None) };
}

fn get_cache() -> &'static Published<ClassCache> {
    DISCOVER_CLASS_CACHE.get_or_init(Default::default)
}

/// Put `node` in the discovered-class cache and return the cached copy.
fn cache_class(node: DiscoverClassNode) -> Arc<DiscoverClassNode> {
    let node = Arc::new(node);
    get_cache().update(|cache| {
        cache.by_name.insert(node.name.clone(), Arc::clone(&node));
        cache.by_value.insert(node.value, Arc::clone(&node));
    });
    node
}

/// Put a class in the discovered-class cache as if selinuxfs had listed
/// it, `perms[i]` being permission bit `1 << i`. Used by `__bench`.
pub(crate) fn seed_class(name: &str, value: SecurityClass, perms: &[&str]) {
    let mut node = DiscoverClassNode::new(name.to_string(), value);
    for (slot, perm) in node.perms.iter_mut().zip(perms) {
        *slot = Some(perm.to_string());
    }
    cache_class(node);
}

/// Run `f` on the cached class named `name`, under the read lock.
fn with_class_name<R>(name: &str, f: impl FnOnce(&DiscoverClassNode) -> R) -> Option<R> {
    get_cache()
        .read(&CLASS_CACHE_COPY, |cache| {
            cache.by_name.get(name).map(|n| f(n))
        })
        .flatten()
}

/// Run `f` on the cached class with kernel value `value`.
fn with_class_value<R>(value: SecurityClass, f: impl FnOnce(&DiscoverClassNode) -> R) -> Option<R> {
    get_cache()
        .read(&CLASS_CACHE_COPY, |cache| {
            cache.by_value.get(&value).map(|n| f(n))
        })
        .flatten()
}

/// Discover a security class by reading from the SELinux filesystem
fn discover_class(name: &str) -> Result<Arc<DiscoverClassNode>> {
    let selinux = Selinux::as_self()
        .map_err(|_| Error::operation_failed("discover_class: SELinux not enabled"))?;

    // Check for invalid characters in name
    if name.contains('/') {
        return Err(Error::invalid_data("discover_class: invalid class name"));
    }

    let selinux_mnt = selinux.mount_path();
    let class_path = selinux_mnt.join("class").join(name);

    // Read class index
    let index_path = class_path.join("index");
    let index_content = std::fs::read_to_string(&index_path)
        .map_err(|err| Error::from_io_path("read_to_string", &index_path, err))?;

    let class_value: u16 = index_content
        .trim()
        .parse()
        .map_err(|_| Error::invalid_data("discover_class: parse class index"))?;

    let class_value = SecurityClass::new(class_value);

    let mut node = DiscoverClassNode::new(name.to_string(), class_value);

    // Read permissions
    let perms_dir = class_path.join("perms");
    let perms_entries = read_dir(&perms_dir)
        .map_err(|err| Error::from_io_path("read_dir", &perms_dir, err))?
        .filter_map(|entry| entry.ok())
        // `d_type` from readdir; no `statx` per entry unless the
        // filesystem leaves it unknown.
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_file()));

    for entry in perms_entries {
        let file_name = entry
            .file_name()
            .into_string()
            .unwrap_or_else(|name| name.to_string_lossy().into_owned());
        let perm_path = entry.path();

        let perm_content = std::fs::read_to_string(&perm_path)
            .map_err(|err| Error::from_io_path("read_to_string", &perm_path, err))?;

        let perm_value: u32 = perm_content
            .trim()
            .parse()
            .map_err(|_| Error::invalid_data("discover_class: parse permission value"))?;

        if perm_value == 0 || perm_value > MAXVECTORS as u32 {
            return Err(Error::invalid_data(
                "discover_class: invalid permission value",
            ));
        }

        // Store permission at index (value - 1)
        if let Some(perm_slot) = node.perms.get_mut((perm_value - 1) as usize) {
            *perm_slot = Some(file_name);
        }
    }

    Ok(cache_class(node))
}

/// Flush the class cache
pub fn flush_class_cache() {
    if let Some(cache) = DISCOVER_CLASS_CACHE.get() {
        cache.update(|cache| *cache = ClassCache::default());
    }
}

/// Convert string to security class
pub fn string_to_security_class(name: &str) -> Result<SecurityClass> {
    // First check cache
    if let Some(value) = with_class_name(name, |node| node.value) {
        return Ok(map_class(value));
    }

    // Discover the class
    let node = discover_class(name)?;
    Ok(map_class(node.value))
}

/// Convert a POSIX file mode to the matching SELinux class. `mode`
/// is `u32` (matches `st_mode` in Linux's UAPI `struct stat`) so the
/// public signature stays libc-free.
pub fn mode_to_security_class(mode: u32) -> Result<SecurityClass> {
    let class_name = match mode & S_IFMT {
        S_IFREG => "file",
        S_IFDIR => "dir",
        S_IFCHR => "chr_file",
        S_IFBLK => "blk_file",
        S_IFIFO => "fifo_file",
        S_IFLNK => "lnk_file",
        S_IFSOCK => "sock_file",
        _ => {
            return Err(Error::invalid_data(
                "mode_to_security_class: invalid file mode",
            ))
        }
    };

    string_to_security_class(class_name)
}

/// Convert string permission to access vector
pub fn string_to_av_perm(tclass: SecurityClass, perm_name: &str) -> Result<AccessVector> {
    let kclass = unmap_class(tclass);

    // map_perm takes the mapping lock; call it after the class cache
    // lock is released.
    with_class_value(kclass, |node| {
        node.perms
            .iter()
            .position(|perm| perm.as_deref() == Some(perm_name))
    })
    .flatten()
    .map(|i| map_perm(tclass, 1u32 << i))
    .ok_or_else(|| Error::invalid_data("string_to_av_perm: permission not found"))
}

/// Convert security class to string
pub fn security_class_to_string(tclass: SecurityClass) -> Option<String> {
    let tclass = unmap_class(tclass);
    with_class_value(tclass, |node| node.name.clone())
}

/// Convert access vector permission to string
pub fn security_av_perm_to_string(tclass: SecurityClass, av: AccessVector) -> Option<String> {
    let av = unmap_perm(tclass, av);
    let tclass = unmap_class(tclass);

    with_class_value(tclass, |node| {
        if av != 0 {
            (0..MAXVECTORS)
                .find(|&i| (1u32 << i) & av != 0)
                .and_then(|i| node.perms.get(i).and_then(|p| p.clone()))
        } else {
            None
        }
    })
    .flatten()
}

/// Convert access vector to a formatted string
pub fn security_av_string(tclass: SecurityClass, av: AccessVector) -> Result<String> {
    if av == 0 {
        return Ok("null".to_string());
    }

    let permissions: Vec<String> = (0..32)
        .filter(|&i| (av & (1u32 << i)) != 0)
        .filter_map(|i| security_av_perm_to_string(tclass, av & (1u32 << i)))
        .collect();

    if permissions.is_empty() {
        Ok("null".to_string())
    } else {
        Ok(format!("{{ {} }}", permissions.join(" ")))
    }
}

/// Format an access vector into a `Formatter` using the libselinux
/// "name set" notation — `{ perm1 perm2 ... }` or ` null` when empty.
/// Bits whose names the loaded policy doesn't know fall back to a
/// trailing `0x...` hex literal so audit-shaped output stays useful
/// even with class-mapping gaps.
pub fn fmt_access_vector(
    f: &mut std::fmt::Formatter<'_>,
    tclass: SecurityClass,
    av: AccessVector,
) -> std::fmt::Result {
    if av == 0 {
        return f.write_str(" null");
    }

    f.write_str(" {")?;

    // Walk the set bits in ascending order; bits whose perm name the
    // class mapping doesn't know are left in `unknown` and rendered as
    // the trailing hex literal.
    let mut unknown = av;
    let mut iter = av;
    while iter != 0 {
        let bit = 1u32 << iter.trailing_zeros();
        iter &= iter - 1;
        if let Some(perm_str) = security_av_perm_to_string(tclass, bit) {
            write!(f, " {}", perm_str)?;
            unknown &= !bit;
        }
    }

    if unknown != 0 {
        write!(f, " 0x{:x}", unknown)?;
    }
    f.write_str(" }")
}

// ---------------------------------------------------------------------
// Class / permission mapping
//
// When an application defines its own class/perm enumeration (via
// `set_class_mapping`), the user-space ids do not necessarily match
// the kernel ids the running policy assigned. Every call into the
// kernel must therefore translate user → kernel on the way out and
// kernel → user on the way in.
//
// When no mapping is installed (the common case for tools like
// restorecon) we short-circuit and act as the identity, matching the
// previous behavior. The mapping is held behind an RwLock so that
// readers — the AVC's hot path — pay only a brief read-lock cost.

#[derive(Debug, Clone)]
struct MappedPerm {
    /// The perm name the application registered. Preserved so the
    /// table can be rebuilt against a fresh policy without the caller
    /// having to re-invoke `set_class_mapping`.
    user_name: String,
    /// User-side bit index (0..32). `kernel_value` is the bit the kernel
    /// expects for the perm name at the same index in the user table.
    kernel_value: u32,
}

#[derive(Debug, Clone)]
struct MappedClass {
    /// The class name the application registered; preserved so policy
    /// reload (which renumbers everything) can refresh the table.
    user_name: String,
    /// Kernel-side class id, looked up via `/sys/fs/selinux/class/<name>/index`.
    kernel_value: u16,
    /// One entry per registered user perm, in user-bit-index order.
    perms: Vec<MappedPerm>,
}

#[derive(Debug, Default)]
struct MappingTable {
    /// Indexed by user class id minus 1 (libselinux numbers user
    /// classes 1..N — class 0 is the SECCLASS_UNSPECIFIED sentinel).
    classes: Vec<MappedClass>,
}

static MAPPING: RwLock<Option<MappingTable>> = RwLock::new(None);

/// Whether `MAPPING` holds a table. Written only by `set_mapping`, under
/// the write lock.
static MAPPING_ACTIVE: AtomicBool = AtomicBool::new(false);

fn mapping_lock() -> &'static RwLock<Option<MappingTable>> {
    &MAPPING
}

/// Install a user-defined class/perm mapping. After this call all
/// AVC queries with SecurityClass/AccessVector values from this
/// crate's caller will be translated through the table on the way to
/// the kernel and back.
///
/// `map` is a slice of `(class_name, &[perm_name])`. The position of
/// each entry determines the user-side id. Names are looked up against
/// the running policy via the selinuxfs class directory.
///
/// An empty slice is refused; [`reset_class_mapping`] goes back to the
/// identity mapping.
pub fn set_class_mapping(map: &[(&str, &[&str])]) -> Result<()> {
    if map.is_empty() {
        return Err(Error::invalid_data(
            "set_class_mapping: empty mapping; call reset_class_mapping() to clear",
        ));
    }
    // User class ids are `u16` starting at 1, and a user access vector
    // has 32 bits. libselinux 3.12 rejects the first limit (1c2d4c5c)
    // and drops perms past the second (6d8a01b1); rsguard rejects both.
    if map.len() >= usize::from(u16::MAX) {
        return Err(Error::invalid_data("set_class_mapping: too many classes"));
    }
    if map.iter().any(|(_, perms)| perms.len() > 32) {
        return Err(Error::invalid_data(
            "set_class_mapping: more than 32 perms in a class",
        ));
    }
    // Hold the writer lock across discover_class + swap so a concurrent
    // refresh_mapping cannot interleave a stale snapshot rebuild.
    let _w = mapping_write_lock()
        .lock()
        .map_err(|_| Error::lock_poisoned())?;
    let mut classes = Vec::with_capacity(map.len());
    for (class_name, perm_names) in map {
        let node = discover_class(class_name)?;
        let mut perms = Vec::with_capacity(perm_names.len());
        for perm_name in *perm_names {
            // Linear scan over up to 32 entries — class size is bounded.
            let bit = node
                .perms
                .iter()
                .position(|p| p.as_deref() == Some(*perm_name))
                .ok_or_else(|| {
                    log::error!(
                        "set_class_mapping: perm {:?} not found in class {:?}",
                        perm_name,
                        class_name,
                    );
                    Error::invalid_data("set_class_mapping: perm not found")
                })?;
            perms.push(MappedPerm {
                user_name: (*perm_name).to_owned(),
                kernel_value: 1u32 << bit,
            });
        }
        classes.push(MappedClass {
            user_name: (*class_name).to_owned(),
            kernel_value: node.value.value(),
            perms,
        });
    }
    set_mapping(Some(MappingTable { classes }))
}

/// Install or drop the mapping table. `MAPPING_ACTIVE` follows it, so
/// that a process without a mapping (the usual case) skips the lock.
fn set_mapping(table: Option<MappingTable>) -> Result<()> {
    let mut g = mapping_lock().write().map_err(|_| Error::lock_poisoned())?;
    MAPPING_ACTIVE.store(table.is_some(), Ordering::Release);
    *g = table;
    Ok(())
}

/// Drop the installed mapping. The next AVC call will use identity
/// mapping.
pub fn reset_class_mapping() {
    let _w = match mapping_write_lock().lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    let _ = set_mapping(None);
}

/// Internal reset that assumes the caller already holds the writer
/// serialization lock. Used by `refresh_mapping` to drop the table on
/// stale-name errors without taking the same lock twice (which would
/// deadlock).
fn reset_mapping_locked() {
    let _ = set_mapping(None);
}

/// Rebuild the installed mapping table against the current policy.
/// Called from `Avc::sync_kernel_state` on a policy load because `semodule -B` and friends
/// renumber kernel class/perm ids without the application's
/// knowledge. We preserve the user's class/perm *names* on the table
/// so the same `set_class_mapping(...)` data can be re-resolved
/// without the application having to re-invoke the API.
///
/// If a registered name has disappeared from the policy (rare, but
/// possible across module updates), the mapping is dropped entirely
/// and a warning is logged — better to fall back to identity than to
/// silently translate against stale ids.
pub(crate) fn refresh_mapping() {
    // Hold the writer-serialization lock across snapshot AND rebuild
    // AND swap. This is what guarantees a concurrent
    // `set_class_mapping(new)` either runs to completion before we
    // start, or queues behind us — not interleaved. The inner
    // `RwLock<MappingTable>` is released between the snapshot read
    // and the final write to keep readers (AVC hot path) unblocked
    // while we do filesystem I/O in `discover_class`.
    let _w = match mapping_write_lock().lock() {
        Ok(g) => g,
        Err(_) => return,
    };

    let snapshot: Vec<(String, Vec<String>)> = {
        let g = match mapping_lock().read() {
            Ok(g) => g,
            Err(_) => return,
        };
        match &*g {
            Some(table) => table
                .classes
                .iter()
                .map(|c| {
                    let perm_names = c.perms.iter().map(|p| p.user_name.clone()).collect();
                    (c.user_name.clone(), perm_names)
                })
                .collect(),
            None => return,
        }
    };

    flush_class_cache();
    let mut new_classes = Vec::with_capacity(snapshot.len());
    for (class_name, perm_names) in snapshot {
        let node = match discover_class(&class_name) {
            Ok(n) => n,
            Err(e) => {
                log::warn!(
                    "refresh_mapping: class {:?} no longer present ({}); \
                     dropping mapping table",
                    class_name,
                    e,
                );
                reset_mapping_locked();
                return;
            }
        };
        let mut perms = Vec::with_capacity(perm_names.len());
        for perm_name in perm_names {
            match node
                .perms
                .iter()
                .position(|p| p.as_deref() == Some(perm_name.as_str()))
            {
                Some(bit) => perms.push(MappedPerm {
                    user_name: perm_name,
                    kernel_value: 1u32 << bit,
                }),
                None => {
                    log::warn!(
                        "refresh_mapping: perm {:?} of class {:?} no longer present; \
                         dropping mapping table",
                        perm_name,
                        class_name,
                    );
                    reset_mapping_locked();
                    return;
                }
            }
        }
        new_classes.push(MappedClass {
            user_name: class_name,
            kernel_value: node.value.value(),
            perms,
        });
    }

    let _ = set_mapping(Some(MappingTable {
        classes: new_classes,
    }));
}

fn with_mapping<R>(f: impl FnOnce(&MappingTable) -> R) -> Option<R> {
    // A load only: readers do not write the lock word when no mapping
    // is installed.
    if !MAPPING_ACTIVE.load(Ordering::Acquire) {
        return None;
    }
    let g = mapping_lock().read().ok()?;
    let table = g.as_ref()?;
    Some(f(table))
}

/// Kernel class → user class. Identity when no mapping is installed.
///
/// Matches libselinux's naming convention: `map_class` produces the
/// user-facing class id from a kernel-native one. Inverse of
/// [`unmap_class`].
pub(crate) fn map_class(class: SecurityClass) -> SecurityClass {
    let kernel_id = class.value();
    with_mapping(|t| {
        t.classes
            .iter()
            .position(|c| c.kernel_value == kernel_id)
            .map(|i| SecurityClass::new((i as u16).saturating_add(1)))
            .unwrap_or(class)
    })
    .unwrap_or(class)
}

/// User class → kernel class. Identity when no mapping is installed.
///
/// Matches libselinux's naming convention: `unmap_class` produces the
/// kernel-native class id from a user-facing one — used right before
/// any selinuxfs write that names a class. Inverse of [`map_class`].
pub(crate) fn unmap_class(class: SecurityClass) -> SecurityClass {
    let user_id = class.value();
    if user_id == 0 {
        return class;
    }
    with_mapping(|t| {
        t.classes
            .get((user_id as usize).wrapping_sub(1))
            .map(|c| SecurityClass::new(c.kernel_value))
            .unwrap_or(class)
    })
    .unwrap_or(class)
}

/// Kernel permission bitmask → user permission bitmask, scoped to a
/// class. The class id passed here is the **user-facing** id — same
/// convention as libselinux's `map_perm`.
pub(crate) fn map_perm(tclass: SecurityClass, perm: AccessVector) -> AccessVector {
    let user_id = tclass.value();
    if user_id == 0 || perm == 0 {
        return perm;
    }
    with_mapping(|t| {
        let mapped = match t.classes.get((user_id as usize).wrapping_sub(1)) {
            Some(c) => c,
            None => return perm,
        };
        let mut out: AccessVector = 0;
        for (i, p) in mapped.perms.iter().enumerate() {
            if perm & p.kernel_value != 0 {
                out |= 1u32 << i;
            }
        }
        out
    })
    .unwrap_or(perm)
}

/// User permission bitmask → kernel permission bitmask, scoped to a
/// class. Class id is user-facing. Inverse of [`map_perm`].
pub(crate) fn unmap_perm(tclass: SecurityClass, perm: AccessVector) -> AccessVector {
    let user_id = tclass.value();
    if user_id == 0 || perm == 0 {
        return perm;
    }
    with_mapping(|t| {
        let mapped = match t.classes.get((user_id as usize).wrapping_sub(1)) {
            Some(c) => c,
            None => return perm,
        };
        let mut out: AccessVector = 0;
        for (i, p) in mapped.perms.iter().enumerate() {
            let user_bit = 1u32 << i;
            if perm & user_bit != 0 {
                out |= p.kernel_value;
            }
        }
        out
    })
    .unwrap_or(perm)
}

/// Translate the four perm bitmasks inside an `AvDecision` from kernel
/// to user-side bits. Called immediately after `compute_av_flags_raw`
/// before the decision is cached.
pub(crate) fn map_decision(tclass: SecurityClass, avd: &mut crate::avc::AvDecision) {
    let user_id = tclass.value();
    if user_id == 0 {
        return;
    }
    with_mapping(|t| {
        if let Some(class) = t.classes.get(usize::from(user_id) - 1) {
            map_decision_for(class, avd);
        }
    });
}

/// libselinux's `map_decision` for one mapped class: each user bit is
/// set when its kernel bit is. `auditdeny` also gets every bit past the
/// mapped perms, so a check of an unmapped perm is always audited. The
/// `allow_unknown` branches of libselinux never apply: every mapped
/// perm has a kernel bit, since [`set_class_mapping`] rejects the rest.
fn map_decision_for(class: &MappedClass, avd: &mut crate::avc::AvDecision) {
    let map = |kernel: AccessVector| {
        class
            .perms
            .iter()
            .enumerate()
            .filter(|(_, p)| kernel & p.kernel_value != 0)
            .fold(0, |out, (i, _)| out | (1u32 << i))
    };
    avd.allowed = map(avd.allowed);
    avd.decided = map(avd.decided);
    avd.auditallow = map(avd.auditallow);
    let unmapped = u32::MAX.checked_shl(class.perms.len() as u32).unwrap_or(0);
    avd.auditdeny = map(avd.auditdeny) | unmapped;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_class_cache() {
        flush_class_cache();
        // Basic cache operations would be tested here
    }

    /// Kernel bits become user bits, as libselinux's `map_decision`
    /// does; `auditdeny` keeps every bit past the mapped perms.
    #[test]
    fn map_decision_turns_kernel_bits_into_user_bits() {
        let perm = |name: &str, kernel_bit: u32| MappedPerm {
            user_name: name.to_owned(),
            kernel_value: 1 << kernel_bit,
        };
        // User bit 0 is kernel bit 5, user bit 1 is kernel bit 2.
        let class = MappedClass {
            user_name: "file".to_owned(),
            kernel_value: 7,
            perms: vec![perm("write", 5), perm("read", 2)],
        };
        let mut avd = crate::avc::AvDecision::new(0);
        avd.allowed = 1 << 5 | 1 << 9;
        avd.decided = u32::MAX;
        avd.auditallow = 1 << 2;
        avd.auditdeny = 0;
        map_decision_for(&class, &mut avd);
        assert_eq!(avd.allowed, 0b01);
        assert_eq!(avd.decided, 0b11);
        assert_eq!(avd.auditallow, 0b10);
        assert_eq!(avd.auditdeny, !0b11);

        let full = MappedClass {
            perms: (0..32).map(|i| perm("p", i)).collect(),
            ..class
        };
        let mut avd = crate::avc::AvDecision::new(0);
        avd.auditdeny = 0;
        map_decision_for(&full, &mut avd);
        assert_eq!(avd.auditdeny, 0, "no bit lies past 32 mapped perms");
    }

    #[test]
    fn test_mode_to_security_class() {
        // Test file type conversions
        let result = mode_to_security_class(S_IFREG);
        // This would depend on SELinux being available
        if result.is_ok() {
            println!("Regular file class: {:?}", result);
        }
    }

    #[test]
    fn test_security_av_string() {
        let result = security_av_string(SecurityClass::new(1), 0);
        assert_eq!(result.unwrap(), "null");
    }

    #[test]
    fn test_security_class_new() {
        let sc = SecurityClass::new(42);
        assert_eq!(sc.value(), 42);
    }

    #[test]
    fn test_security_class_from_u16() {
        let sc: SecurityClass = 42u16.into();
        assert_eq!(sc.value(), 42);
    }

    #[test]
    fn test_security_class_to_u16() {
        let sc = SecurityClass::new(42);
        let value: u16 = sc.into();
        assert_eq!(value, 42);
    }

    #[test]
    fn test_security_class_try_from_str() {
        // This would fail unless SELinux is available and has the "file" class
        let result = SecurityClass::try_from("file");
        println!("SecurityClass from 'file': {:?}", result);
    }

    #[test]
    fn test_security_class_try_from_mode() {
        // This would fail unless SELinux is available
        let result = SecurityClass::try_from(S_IFREG);
        println!("SecurityClass from S_IFREG: {:?}", result);
    }

    #[test]
    fn test_security_class_constants() {
        assert_eq!(SecurityClass::UNSPECIFIED.value(), 0);
    }

    #[test]
    fn test_security_class_convenience_methods() {
        // These would fail unless SELinux is available
        let _ = SecurityClass::file();
        let _ = SecurityClass::dir();
        let _ = SecurityClass::chr_file();
    }

    #[test]
    fn test_security_class_display() {
        let sc = SecurityClass::new(42);
        let display_str = format!("{}", sc);
        // Should show either the class name or SecurityClass(42)
        println!("Display: {}", display_str);
    }

    #[test]
    fn mapping_identity_when_unset() {
        reset_class_mapping();
        let c = SecurityClass::new(7);
        assert_eq!(map_class(c).value(), 7);
        assert_eq!(unmap_class(c).value(), 7);
        assert_eq!(map_perm(c, 0b1010), 0b1010);
        assert_eq!(unmap_perm(c, 0b1010), 0b1010);
    }

    #[test]
    fn empty_mapping_is_rejected() {
        // The reset path is explicit (`reset_class_mapping`). An
        // empty slice argument used to silently reset; now it's a
        // hard error so callers don't conflate "I have no mapping"
        // with "set this empty mapping".
        reset_class_mapping();
        let err = set_class_mapping(&[]);
        assert!(err.is_err());
    }

    #[test]
    fn mapping_round_trip_with_injected_table() {
        // Construct a fake table without touching the kernel: user
        // class 1 → kernel class 99; user perms 0..2 → kernel bits 4, 8.
        //
        // Hold `mapping_write_lock()` across the whole test so a
        // concurrent `refresh_mapping` (a policy reload noticed by
        // another test's `has_perm`) can't wipe the synthetic table
        // mid-assertion.
        let _w = mapping_write_lock().lock().unwrap();

        let table = MappingTable {
            classes: vec![MappedClass {
                user_name: "fake".into(),
                kernel_value: 99,
                perms: vec![
                    MappedPerm {
                        user_name: "perm_a".into(),
                        kernel_value: 1 << 4,
                    },
                    MappedPerm {
                        user_name: "perm_b".into(),
                        kernel_value: 1 << 8,
                    },
                ],
            }],
        };
        set_mapping(Some(table)).unwrap();

        // libselinux convention: `unmap_class` translates user→kernel
        // (used right before a selinuxfs write); `map_class` is the
        // inverse, used right after a kernel-issued id reaches us.
        let user_cls = SecurityClass::new(1);
        let kern_cls = unmap_class(user_cls);
        assert_eq!(kern_cls.value(), 99);
        assert_eq!(map_class(kern_cls).value(), 1);

        // Likewise for perm bitmasks: user→kernel via `unmap_perm`,
        // kernel→user via `map_perm`. The class arg names the
        // user-facing class on both sides.
        let user_av = 0b11; // both perm bits set
        let kern_av = unmap_perm(user_cls, user_av);
        assert_eq!(kern_av, (1 << 4) | (1 << 8));
        assert_eq!(map_perm(user_cls, kern_av), user_av);

        // Reset without dropping the write lock — the inner RwLock
        // write is enough to clear the table, and we still want
        // `_w` held until function exit so any pending refresh
        // observes a clean reset rather than the synthetic state.
        let _ = set_mapping(None);
    }
}
