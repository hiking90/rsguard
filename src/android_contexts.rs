// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Android's per-partition context files.
//!
//! Since Treble, each partition (`system`, `system_ext`, `product`,
//! `vendor`, `odm`) ships its own part of every context file, and the
//! readers load the parts one after another. [`ContextKind`] holds the
//! path tables AOSP uses:
//!
//! - `file_contexts`, the `*service_contexts` family and
//!   `keystore2_key_contexts`: AOSP libselinux's
//!   `libselinux/src/android/android.c` and `android_seapp.c`. For each
//!   partition the first readable candidate is used.
//! - `property_contexts`: `init`'s `CreateSerializedPropertyInfo`
//!   (`system/core/init/property_service.cpp`), which reads the
//!   partitions in a different order and picks the `/system/etc/selinux`
//!   set or the root-directory set as a whole.
//!
//! The tables are plain data, so they are available on every target;
//! [`ContextKind::existing_files`] takes the root to resolve them under.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::errors::{Error, Result};
use crate::text;

/// One kind of Android context file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ContextKind {
    /// `*_file_contexts`, loaded with [`LabelFile`](crate::LabelFile).
    File,
    /// `*_property_contexts`.
    Property,
    /// `*_service_contexts` (binder services).
    Service,
    /// `*_hwservice_contexts` (HIDL services).
    HwService,
    /// `vndservice_contexts` (vendor binder services).
    VndService,
    /// `*_tee_service_contexts`.
    TeeService,
    /// `*_keystore2_key_contexts`.
    Keystore2Key,
}

/// Candidate paths of one partition, in preference order.
type Partition = &'static [&'static str];

const FILE: &[Partition] = &[
    &[
        "/system/etc/selinux/plat_file_contexts",
        "/plat_file_contexts",
    ],
    &[
        "/system_ext/etc/selinux/system_ext_file_contexts",
        "/system_ext_file_contexts",
    ],
    &[
        "/product/etc/selinux/product_file_contexts",
        "/product_file_contexts",
    ],
    &[
        "/vendor/etc/selinux/vendor_file_contexts",
        "/vendor_file_contexts",
    ],
    &["/odm/etc/selinux/odm_file_contexts", "/odm_file_contexts"],
];

const SERVICE: &[Partition] = &[
    &[
        "/system/etc/selinux/plat_service_contexts",
        "/plat_service_contexts",
    ],
    &[
        "/system_ext/etc/selinux/system_ext_service_contexts",
        "/system_ext_service_contexts",
    ],
    &[
        "/product/etc/selinux/product_service_contexts",
        "/product_service_contexts",
    ],
    &[
        "/vendor/etc/selinux/vendor_service_contexts",
        "/vendor_service_contexts",
    ],
    &["/odm/etc/selinux/odm_service_contexts"],
];

const HW_SERVICE: &[Partition] = &[
    &[
        "/system/etc/selinux/plat_hwservice_contexts",
        "/plat_hwservice_contexts",
    ],
    &[
        "/system_ext/etc/selinux/system_ext_hwservice_contexts",
        "/system_ext_hwservice_contexts",
    ],
    &[
        "/product/etc/selinux/product_hwservice_contexts",
        "/product_hwservice_contexts",
    ],
    &[
        "/vendor/etc/selinux/vendor_hwservice_contexts",
        "/vendor_hwservice_contexts",
    ],
    &[
        "/odm/etc/selinux/odm_hwservice_contexts",
        "/odm_hwservice_contexts",
    ],
];

const VND_SERVICE: &[Partition] = &[&[
    "/vendor/etc/selinux/vndservice_contexts",
    "/vndservice_contexts",
]];

const TEE_SERVICE: &[Partition] = &[
    &[
        "/system/etc/selinux/plat_tee_service_contexts",
        "/plat_tee_service_contexts",
    ],
    &[
        "/system_ext/etc/selinux/system_ext_tee_service_contexts",
        "/system_ext_tee_service_contexts",
    ],
    &[
        "/product/etc/selinux/product_tee_service_contexts",
        "/product_tee_service_contexts",
    ],
    &[
        "/vendor/etc/selinux/vendor_tee_service_contexts",
        "/vendor_tee_service_contexts",
    ],
];

const KEYSTORE2_KEY: &[Partition] = &[
    &[
        "/system/etc/selinux/plat_keystore2_key_contexts",
        "/plat_keystore2_key_contexts",
    ],
    &[
        "/system_ext/etc/selinux/system_ext_keystore2_key_contexts",
        "/system_ext_keystore2_key_contexts",
    ],
    &[
        "/product/etc/selinux/product_keystore2_key_contexts",
        "/product_keystore2_key_contexts",
    ],
    &[
        "/vendor/etc/selinux/vendor_keystore2_key_contexts",
        "/vendor_keystore2_key_contexts",
    ],
];

/// `init` reads vendor before product, unlike the libselinux tables.
const PROPERTY_ETC: &[&str] = &[
    "/system/etc/selinux/plat_property_contexts",
    "/system_ext/etc/selinux/system_ext_property_contexts",
    "/vendor/etc/selinux/vendor_property_contexts",
    "/product/etc/selinux/product_property_contexts",
    "/odm/etc/selinux/odm_property_contexts",
];

/// Used as a whole when the first entry of [`PROPERTY_ETC`] is missing.
const PROPERTY_ROOT: &[&str] = &[
    "/plat_property_contexts",
    "/system_ext_property_contexts",
    "/vendor_property_contexts",
    "/product_property_contexts",
    "/odm_property_contexts",
];

impl ContextKind {
    /// The files of this kind that exist under `root` (`/` on a
    /// device), in the order AOSP loads them.
    ///
    /// For every kind but [`Property`](Self::Property), each partition
    /// contributes its first readable candidate, if any. For
    /// `Property`, the `/system/etc/selinux` set is used when
    /// `plat_property_contexts` is readable there, otherwise the
    /// root-directory set; either way only readable files are returned.
    pub fn existing_files(self, root: &Path) -> Vec<PathBuf> {
        let table = match self {
            ContextKind::File => FILE,
            ContextKind::Service => SERVICE,
            ContextKind::HwService => HW_SERVICE,
            ContextKind::VndService => VND_SERVICE,
            ContextKind::TeeService => TEE_SERVICE,
            ContextKind::Keystore2Key => KEYSTORE2_KEY,
            ContextKind::Property => {
                let set = if readable(&under(root, PROPERTY_ETC[0])) {
                    PROPERTY_ETC
                } else {
                    PROPERTY_ROOT
                };
                return set
                    .iter()
                    .map(|p| under(root, p))
                    .filter(|p| readable(p))
                    .collect();
            }
        };
        table
            .iter()
            .filter_map(|candidates| {
                candidates
                    .iter()
                    .map(|p| under(root, p))
                    .find(|p| readable(p))
            })
            .collect()
    }
}

/// `path` (absolute) resolved under `root`.
fn under(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// libselinux and `init` test candidates with `access(R_OK)`.
fn readable(path: &Path) -> bool {
    rustix::fs::access(path, rustix::fs::Access::READ_OK).is_ok()
}

/// Name standing for a `from_bytes` input in errors.
pub(crate) const MEMORY_SOURCE: &str = "<memory>";

pub(crate) fn read_regular(path: &Path) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path).map_err(|e| Error::from_io_path("open", path, e))?;
    read_opened_regular(file, path)
}

/// The bytes of `file`, opened from `path`, which must be a regular
/// file: libselinux's backends refuse anything else (`EINVAL`).
pub(crate) fn read_opened_regular(mut file: std::fs::File, path: &Path) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let meta = file
        .metadata()
        .map_err(|e| Error::from_io_path("stat", path, e))?;
    if !meta.is_file() {
        return Err(Error::from_io_path(
            "open",
            path,
            std::io::Error::from_raw_os_error(rustix::io::Errno::INVAL.raw_os_error()),
        ));
    }
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|e| Error::from_io_path("read", path, e))?;
    Ok(data)
}

fn open_all<T>(
    paths: &[PathBuf],
    mut add: impl FnMut(&mut T, &[u8], &Path) -> Result<()>,
    mut acc: T,
) -> Result<T> {
    if paths.is_empty() {
        return Err(Error::from_io_path(
            "open",
            Path::new(""),
            std::io::ErrorKind::NotFound.into(),
        ));
    }
    for path in paths {
        let data = read_regular(path)?;
        add(&mut acc, &data, path)?;
    }
    Ok(acc)
}

// ---- *service_contexts, keystore2_key_contexts ----------------------------

/// A `*service_contexts` or `keystore2_key_contexts` lookup table: AOSP
/// libselinux's exact-match backend (`SELABEL_CTX_ANDROID_SERVICE`,
/// `SELABEL_CTX_ANDROID_KEYSTORE2_KEY`).
///
/// Each line is `<key> <context>`; anything after the second field is
/// ignored. A key is looked up by equality, and `*` applies to every
/// key not listed. Loading fails, as in libselinux, on a line with one
/// field, a non-ASCII byte or a field of 65535 bytes or more in either
/// of the first two fields, or a key listed again with another context.
/// A key listed again with the same context is only logged.
///
/// ```no_run
/// use rsguard::android_contexts::{ContextKind, ServiceContexts};
///
/// let services = ServiceContexts::open_default(ContextKind::Service)?;
/// println!("{:?}", services.lookup("activity"));
/// # Ok::<(), rsguard::Error>(())
/// ```
#[derive(Debug, Clone, Default)]
pub struct ServiceContexts {
    specs: HashMap<String, String>,
    paths: Vec<PathBuf>,
}

impl ServiceContexts {
    /// Load these files in order and merge them.
    pub fn open<P: AsRef<Path>, I: IntoIterator<Item = P>>(paths: I) -> Result<Self> {
        let paths: Vec<PathBuf> = paths.into_iter().map(|p| p.as_ref().to_owned()).collect();
        let mut table = open_all(&paths, Self::add, Self::default())?;
        table.paths = paths;
        Ok(table)
    }

    /// Load the files of `kind` under `/`, as
    /// `selinux_android_service_context_handle` and its siblings do.
    /// Fails for [`ContextKind::File`] and [`ContextKind::Property`],
    /// which are not this format, and when no file of `kind` exists.
    pub fn open_default(kind: ContextKind) -> Result<Self> {
        if matches!(kind, ContextKind::File | ContextKind::Property) {
            return Err(Error::invalid_data(
                "ServiceContexts::open_default: not a service-like kind",
            ));
        }
        Self::open(kind.existing_files(Path::new("/")))
    }

    /// Parse one file's worth of lines held in memory.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut table = Self::default();
        table.add(data, Path::new(MEMORY_SOURCE))?;
        Ok(table)
    }

    fn add(&mut self, data: &[u8], path: &Path) -> Result<()> {
        // libselinux reads each line with `getline` and splits it on C
        // `isspace` (`read_spec_entries`); a line ends at its first NUL,
        // since the reader measures it with `strlen`.
        for (idx, line) in text::c_lines(data).enumerate() {
            let malformed = |reason| Error::MalformedLine {
                path: path.to_owned(),
                lineno: idx + 1,
                reason,
            };
            let mut fields = text::fields(line);
            let Some(key) = fields.next() else { continue };
            if key[0] == b'#' {
                continue;
            }
            let Some(ctx) = fields.next() else {
                return Err(malformed("missing fields"));
            };
            let key = spec_field(key).map_err(malformed)?;
            let ctx = spec_field(ctx).map_err(malformed)?;
            match self.specs.get(key) {
                Some(first) if first != ctx => {
                    return Err(Error::DuplicateKey {
                        path: path.to_owned(),
                        key: key.to_owned(),
                        first: first.clone(),
                        second: ctx.to_owned(),
                    });
                }
                Some(_) => log::warn!("{}: multiple same specifications for {key}", path.display()),
                None => {
                    self.specs.insert(key.to_owned(), ctx.to_owned());
                }
            }
        }
        Ok(())
    }

    /// The context for `key`: its own entry, else the `*` entry.
    pub fn lookup(&self, key: &str) -> Option<&str> {
        self.specs
            .get(key)
            .or_else(|| self.specs.get("*"))
            .map(String::as_str)
    }

    /// Number of distinct keys, `*` included.
    pub fn len(&self) -> usize {
        self.specs.len()
    }

    /// `true` when no key was loaded.
    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    /// Files loaded, in order; empty for [`from_bytes`](Self::from_bytes).
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }
}

/// libselinux's `read_spec_entry` checks on one field.
fn spec_field(field: &[u8]) -> std::result::Result<&str, &'static str> {
    if !field.is_ascii() {
        return Err("non-ASCII characters found");
    }
    if field.len() >= u16::MAX as usize {
        return Err("spec entry too long");
    }
    // ASCII is UTF-8.
    Ok(std::str::from_utf8(field).expect("ASCII"))
}

// ---- property_contexts -------------------------------------------------------

/// A `property_contexts` lookup table, resolved the way `init`'s
/// property_info trie resolves it (`system/core/property_service`),
/// which is what decides the context of a property on a device.
///
/// Each line is `<name> <context> [exact|prefix] [<type>...]`. A name
/// is matched by an `exact` entry equal to it, otherwise by the longest
/// `prefix` entry it starts with. libselinux's own property backend
/// (`SELABEL_CTX_ANDROID_PROP`) reads two fields and treats every entry
/// as a prefix, so it gives `exact` entries a wider reach than `init`.
///
/// As in `init`, a line with a bad match operation (anything but
/// `exact`, `prefix` or nothing) or a bad type is logged and skipped,
/// and a name listed twice with the same match operation fails the
/// load. Types are checked but not exposed.
#[derive(Debug, Clone, Default)]
pub struct PropertyContexts {
    exact: HashMap<String, String>,
    /// Sorted by descending name length before lookups.
    prefixes: Vec<(String, String)>,
    skipped_lines: usize,
    paths: Vec<PathBuf>,
}

impl PropertyContexts {
    /// What `init` assigns to a property no entry matches.
    pub const DEFAULT_CONTEXT: &'static str = "u:object_r:default_prop:s0";

    /// Load these files in order and merge them.
    pub fn open<P: AsRef<Path>, I: IntoIterator<Item = P>>(paths: I) -> Result<Self> {
        let paths: Vec<PathBuf> = paths.into_iter().map(|p| p.as_ref().to_owned()).collect();
        let mut table = open_all(&paths, Self::add, Self::default())?;
        table.paths = paths;
        table.finish();
        Ok(table)
    }

    /// Load the files `init` reads, under `/`
    /// ([`ContextKind::Property`]).
    pub fn open_default() -> Result<Self> {
        Self::open(ContextKind::Property.existing_files(Path::new("/")))
    }

    /// Parse one file's worth of lines held in memory.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut table = Self::default();
        table.add(data, Path::new(MEMORY_SOURCE))?;
        table.finish();
        Ok(table)
    }

    fn add(&mut self, data: &[u8], path: &Path) -> Result<()> {
        // `init` splits the file on `\n`, trims each line and splits it
        // into fields on C `isspace` (`Trim`, `SpaceTokenizer`). It keeps
        // a NUL as an ordinary byte; a line that is not UTF-8 cannot be
        // held here and is skipped.
        let is_space = |c: char| u8::try_from(c).is_ok_and(text::is_c_space);
        for (idx, line) in data.split(|&b| b == b'\n').enumerate() {
            let line = match std::str::from_utf8(text::trim(line)) {
                Ok(l) => l,
                Err(_) => {
                    self.skip(path, idx + 1, "not valid UTF-8");
                    continue;
                }
            };
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut fields = line.split(is_space).filter(|f| !f.is_empty());
            let name = fields.next().expect("trimmed line is non-empty");
            let Some(ctx) = fields.next() else {
                self.skip(path, idx + 1, "no context");
                continue;
            };
            let exact = match fields.next() {
                Some("exact") => true,
                Some("prefix") | None => false,
                Some(_) => {
                    self.skip(path, idx + 1, "match operation is not 'prefix' or 'exact'");
                    continue;
                }
            };
            let types: Vec<&str> = fields.collect();
            if !types.is_empty() && !valid_property_type(&types) {
                self.skip(path, idx + 1, "invalid type");
                continue;
            }

            let first = if exact {
                self.exact.get(name)
            } else {
                self.prefixes
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, c)| c)
            };
            if let Some(first) = first {
                return Err(Error::DuplicateKey {
                    path: path.to_owned(),
                    key: name.to_owned(),
                    first: first.clone(),
                    second: ctx.to_owned(),
                });
            }
            if exact {
                self.exact.insert(name.to_owned(), ctx.to_owned());
            } else {
                self.prefixes.push((name.to_owned(), ctx.to_owned()));
            }
        }
        Ok(())
    }

    fn skip(&mut self, path: &Path, lineno: usize, why: &str) {
        log::error!("{}: line {lineno} skipped: {why}", path.display());
        self.skipped_lines += 1;
    }

    fn finish(&mut self) {
        // Stable, so equal lengths keep file order; two prefixes of the
        // same name and length are the same string, which `add` rejects.
        self.prefixes
            .sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
    }

    /// The context for property `name`, or `None` when no entry
    /// matches (`init` then uses [`Self::DEFAULT_CONTEXT`]).
    ///
    /// The longest-prefix rule gives the trie's answer: prefix entries
    /// sit at the trie node of their dot-separated head, deeper nodes
    /// hold longer names, and within a node prefixes are tried longest
    /// first.
    pub fn lookup(&self, name: &str) -> Option<&str> {
        if let Some(ctx) = self.exact.get(name) {
            return Some(ctx);
        }
        self.prefixes
            .iter()
            .find(|(prefix, _)| name.starts_with(prefix.as_str()))
            .map(|(_, ctx)| ctx.as_str())
    }

    /// Number of entries, exact and prefix.
    pub fn len(&self) -> usize {
        self.exact.len() + self.prefixes.len()
    }

    /// `true` when no entry, exact or prefix, was loaded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Lines skipped as malformed, as `init` logs and skips them.
    pub fn skipped_lines(&self) -> usize {
        self.skipped_lines
    }

    /// Files loaded, in order; empty for [`from_bytes`](Self::from_bytes).
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }
}

/// `IsTypeValid` from `property_info_file.cpp`.
fn valid_property_type(types: &[&str]) -> bool {
    match types {
        ["enum", _, ..] => true,
        [one] => matches!(*one, "string" | "bool" | "int" | "uint" | "double" | "size"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Root(PathBuf);

    impl Root {
        fn new(name: &str) -> Self {
            let dir = std::env::var_os("CARGO_TARGET_TMPDIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
                .join(format!("android_contexts-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Root(dir)
        }

        fn touch(&self, path: &str) -> PathBuf {
            let p = under(&self.0, path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"").unwrap();
            p
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn first_readable_candidate_per_partition_in_table_order() {
        let root = Root::new("file");
        let vendor = root.touch("/vendor/etc/selinux/vendor_file_contexts");
        let plat_ramdisk = root.touch("/plat_file_contexts");
        // Both candidates of `odm` exist; the first wins.
        let odm = root.touch("/odm/etc/selinux/odm_file_contexts");
        root.touch("/odm_file_contexts");
        assert_eq!(
            ContextKind::File.existing_files(&root.0),
            [plat_ramdisk, vendor, odm]
        );
        assert!(ContextKind::Service.existing_files(&root.0).is_empty());
    }

    #[test]
    fn property_sets_follow_init() {
        let root = Root::new("prop");
        let product = root.touch("/product/etc/selinux/product_property_contexts");
        let vendor = root.touch("/vendor/etc/selinux/vendor_property_contexts");
        let root_plat = root.touch("/plat_property_contexts");
        // No /system/etc/selinux/plat_property_contexts: the root set.
        assert_eq!(ContextKind::Property.existing_files(&root.0), [root_plat]);

        let plat = root.touch("/system/etc/selinux/plat_property_contexts");
        // Vendor before product, as `init` reads them.
        assert_eq!(
            ContextKind::Property.existing_files(&root.0),
            [plat, vendor, product]
        );
    }
}
