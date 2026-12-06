// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Contexts for X server and database objects: libselinux's
//! `SELABEL_CTX_X` (`label_x.c`, the policy's `contexts/x_contexts`)
//! and `SELABEL_CTX_DB` (`label_db.c`, `contexts/sepgsql_contexts`).
//!
//! Each line of either file is `<object class> <pattern> <context>`.
//! A lookup scans the lines in file order and returns the context of
//! the first one whose class is the one asked for and whose pattern
//! matches the key under `fnmatch(pattern, key, 0)`: `*` and `?` also
//! match `/` and `.`, and `\` escapes the next character. The C
//! library's `fnmatch` is called, as libselinux does, so results follow
//! that library (glibc, musl or bionic) and the current locale.
//!
//! Lookups return the raw context as written. libselinux's
//! `selabel_lookup` also translates it through mcstrans and, when the
//! handle was opened with `SELABEL_OPT_VALIDATE`, checks it against the
//! policy; apply [`raw_to_trans_context`](crate::raw_to_trans_context)
//! and [`check_context_raw`](crate::check_context_raw) to the result
//! for those.
//!
//! ```no_run
//! use rsguard::object_contexts::{DbContexts, DbObjectKind, XContexts, XObjectKind};
//!
//! let x = XContexts::open_default()?;
//! println!("{:?}", x.lookup(XObjectKind::Property, "WM_NAME"));
//! let db = DbContexts::open_default()?;
//! println!("{:?}", db.lookup(DbObjectKind::Table, "postgres.pg_catalog.pg_class"));
//! # Ok::<(), rsguard::Error>(())
//! ```

use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};

use crate::android_contexts::{read_opened_regular, read_regular, MEMORY_SOURCE};
use crate::config::{FilePathIndex, PolicyRoot};
use crate::errors::{Error, Result};

macro_rules! object_kinds {
    (
        $(#[$meta:meta])*
        $name:ident { $($(#[$vmeta:meta])* $variant:ident = $value:literal, $text:literal;)* }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $($(#[$vmeta])* $variant,)*
        }

        impl $name {
            /// Every kind, in the order of its `label.h` value.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// The class name used in the file.
            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)*
                }
            }

            /// The `type` argument libselinux's `selabel_lookup` takes
            /// for this kind.
            pub fn selabel_type(self) -> i32 {
                match self {
                    $(Self::$variant => $value,)*
                }
            }

            fn from_name(name: &[u8]) -> Option<Self> {
                match name {
                    $(n if n == $text.as_bytes() => Some(Self::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

object_kinds! {
    /// The object class of an `x_contexts` line (`SELABEL_X_*`).
    XObjectKind {
        /// `property`: a window property name.
        Property = 1, "property";
        /// `extension`: a protocol extension name.
        Extension = 2, "extension";
        /// `client`: the context of remote clients.
        Client = 3, "client";
        /// `event`: an event name.
        Event = 4, "event";
        /// `selection`: a selection name.
        Selection = 5, "selection";
        /// `poly_property`: a polyinstantiated property name.
        PolyProperty = 6, "poly_property";
        /// `poly_selection`: a polyinstantiated selection name.
        PolySelection = 7, "poly_selection";
    }
}

object_kinds! {
    /// The object class of a `sepgsql_contexts` line (`SELABEL_DB_*`).
    DbObjectKind {
        /// `db_database`
        Database = 1, "db_database";
        /// `db_schema`
        Schema = 2, "db_schema";
        /// `db_table`
        Table = 3, "db_table";
        /// `db_column`
        Column = 4, "db_column";
        /// `db_sequence`
        Sequence = 5, "db_sequence";
        /// `db_view`
        View = 6, "db_view";
        /// `db_procedure`
        Procedure = 7, "db_procedure";
        /// `db_blob`
        Blob = 8, "db_blob";
        /// `db_tuple`
        Tuple = 9, "db_tuple";
        /// `db_language`
        Language = 10, "db_language";
        /// `db_exception`
        Exception = 11, "db_exception";
        /// `db_datatype`
        Datatype = 12, "db_datatype";
    }
}

#[derive(Debug, Clone)]
struct Spec<K> {
    kind: K,
    /// Kept as a C string for `fnmatch`; lines are cut at NUL when read.
    pattern: CString,
    context: String,
}

/// libc's `fnmatch(pattern, key, 0) == 0`, the call libselinux makes, so
/// that a pattern matches what it matches for libselinux in the same
/// process: the C library's syntax and its handling of malformed
/// patterns, under the current locale.
fn fnmatch(pattern: &CStr, key: &CStr) -> bool {
    // SAFETY: both are NUL-terminated and live across the call;
    // fnmatch only reads them.
    unsafe { libc::fnmatch(pattern.as_ptr(), key.as_ptr(), 0) == 0 }
}

/// The specs of one file, in file order.
#[derive(Debug, Clone)]
struct Specs<K> {
    specs: Vec<Spec<K>>,
    skipped: usize,
}

impl<K> Default for Specs<K> {
    fn default() -> Self {
        Self {
            specs: Vec::new(),
            skipped: 0,
        }
    }
}

impl<K: Copy + Eq> Specs<K> {
    fn lookup(&self, kind: K, key: &[u8]) -> Option<&str> {
        // libselinux takes the key as a C string.
        let key = key.split(|&b| b == 0).next().unwrap_or_default();
        let key = CString::new(key).expect("cut at the first NUL");
        self.specs
            .iter()
            .find(|s| s.kind == kind && fnmatch(&s.pattern, &key))
            .map(|s| s.context.as_str())
    }

    /// Add a spec of three fields; `None` when the class is unknown or
    /// the context is not UTF-8, both logged.
    fn push(
        &mut self,
        fields: [&[u8]; 3],
        from_name: fn(&[u8]) -> Option<K>,
        path: &Path,
        lineno: usize,
    ) {
        let [class, pattern, context] = fields;
        let Some(kind) = from_name(class) else {
            log::warn!(
                "{}:  line {lineno} has invalid object type {}",
                path.display(),
                String::from_utf8_lossy(class)
            );
            self.skipped += 1;
            return;
        };
        let Ok(context) = std::str::from_utf8(context) else {
            log::warn!(
                "{}:  line {lineno} has a context that is not UTF-8, skipping",
                path.display()
            );
            self.skipped += 1;
            return;
        };
        let Ok(pattern) = CString::new(pattern) else {
            log::warn!(
                "{}:  line {lineno} has a NUL in its pattern, skipping",
                path.display()
            );
            self.skipped += 1;
            return;
        };
        self.specs.push(Spec {
            kind,
            pattern,
            context: context.to_owned(),
        });
    }
}

/// The C locale's `isspace`, which `sscanf` uses to split fields.
/// `u8::is_ascii_whitespace` leaves out `\v`.
fn is_c_space(b: &u8) -> bool {
    matches!(*b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// The lines `getline` returns, numbered from 1, each cut at its first
/// NUL as `sscanf` reads it.
fn c_lines(data: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    data.split(|&b| b == b'\n')
        .map(|line| line.split(|&b| b == 0).next().unwrap_or_default())
        .enumerate()
        .map(|(i, line)| (i + 1, line))
}

fn fields(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    line.split(is_c_space).filter(|f| !f.is_empty())
}

/// `label_x.c`'s `process_line`.
fn parse_x(data: &[u8], path: &Path) -> Specs<XObjectKind> {
    let mut specs = Specs::default();
    for (lineno, line) in c_lines(data) {
        // Only a line whose first non-blank character is `#` is a
        // comment; `#` later on is an ordinary character.
        match line.iter().find(|b| !is_c_space(b)) {
            None | Some(b'#') => continue,
            Some(_) => {}
        }
        // Fields past the third are ignored.
        let mut it = fields(line);
        let (Some(class), Some(pattern), Some(context)) = (it.next(), it.next(), it.next()) else {
            log::warn!(
                "{}:  line {lineno} is missing fields, skipping",
                path.display()
            );
            specs.skipped += 1;
            continue;
        };
        specs.push(
            [class, pattern, context],
            XObjectKind::from_name,
            path,
            lineno,
        );
    }
    specs
}

/// `label_db.c`'s `process_line`.
fn parse_db(data: &[u8], path: &Path) -> Specs<DbObjectKind> {
    let mut specs = Specs::default();
    for (lineno, line) in c_lines(data) {
        // Everything from the first `#` on is a comment.
        let line = line.split(|&b| b == b'#').next().unwrap_or_default();
        let found: Vec<&[u8]> = fields(line).take(4).collect();
        let [class, pattern, context] = found[..] else {
            // A line of exactly three fields is a spec; any other
            // non-empty line is skipped.
            if !found.is_empty() {
                log::warn!(
                    "{}:  line {lineno} has invalid format, skipped",
                    path.display()
                );
                specs.skipped += 1;
            }
            continue;
        };
        specs.push(
            [class, pattern, context],
            DbObjectKind::from_name,
            path,
            lineno,
        );
    }
    specs
}

macro_rules! object_contexts {
    (
        $(#[$meta:meta])*
        $name:ident, $kind:ident, $parse:ident, $index:expr, $c_path:literal
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone)]
        pub struct $name {
            specs: Specs<$kind>,
            path: Option<PathBuf>,
        }

        impl $name {
            /// Load `path`, which must be a regular file. `path` is
            /// opened as given; unlike [`open_in`](Self::open_in), no
            /// other configuration root is searched, where libselinux
            /// 3.12 also searches for a `SELABEL_OPT_PATH` that lies
            /// below the policy root.
            pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
                let path = path.as_ref();
                let data = read_regular(path)?;
                Ok(Self {
                    specs: $parse(&data, path),
                    path: Some(path.to_owned()),
                })
            }

            #[doc = concat!(
                "Load the policy's default file, found through `/etc/selinux/config` ",
                "as libselinux's `", $c_path, "` does. ",
                "SELinux need not be enabled.",
            )]
            pub fn open_default() -> Result<Self> {
                Self::open_in(PolicyRoot::system())
            }

            #[doc = concat!(
                "[`open_default`](Self::open_default) below `root`, as `", $c_path,
                "` gives it after `selinux_set_policy_root`. The file is found ",
                "through the configuration roots, as [`PolicyRoot::open`] finds it, ",
                "and [`path`](Self::path) names the one opened.",
            )]
            pub fn open_in(root: &PolicyRoot) -> Result<Self> {
                let path = root.path($index);
                let (opened, file) = root
                    .open_path(path)
                    .map_err(|e| Error::from_io_path("open", path, e))?;
                let data = read_opened_regular(file, &opened)?;
                Ok(Self {
                    specs: $parse(&data, &opened),
                    path: Some(opened),
                })
            }

            /// Parse one file's worth of lines held in memory.
            pub fn from_bytes(data: &[u8]) -> Self {
                Self {
                    specs: $parse(data, Path::new(MEMORY_SOURCE)),
                    path: None,
                }
            }

            /// The context of the first line whose class is `kind` and
            /// whose pattern matches `key`. A key is read up to its
            /// first NUL byte, as libselinux reads a C string.
            pub fn lookup(&self, kind: $kind, key: impl AsRef<[u8]>) -> Option<&str> {
                self.specs.lookup(kind, key.as_ref())
            }

            /// Number of specs loaded.
            pub fn len(&self) -> usize {
                self.specs.specs.len()
            }

            /// `true` when no spec was loaded.
            pub fn is_empty(&self) -> bool {
                self.specs.specs.is_empty()
            }

            /// Lines skipped with a warning: too few fields, an unknown
            /// class, or a context that is not UTF-8.
            pub fn skipped_lines(&self) -> usize {
                self.specs.skipped
            }

            /// The file loaded; `None` for [`from_bytes`](Self::from_bytes).
            pub fn path(&self) -> Option<&Path> {
                self.path.as_deref()
            }
        }
    };
}

object_contexts! {
    /// `x_contexts`: the X server's object labels
    /// (`selabel_open(SELABEL_CTX_X)`).
    ///
    /// A line is a comment when its first non-blank character is `#`.
    /// A line with fewer than three fields or an unknown class is
    /// skipped; fields past the third are ignored.
    XContexts, XObjectKind, parse_x, FilePathIndex::XContexts, "selinux_x_context_path"
}

object_contexts! {
    /// `sepgsql_contexts`: database object labels
    /// (`selabel_open(SELABEL_CTX_DB)`). Keys name an object through
    /// its namespaces, such as `postgres.pg_catalog.pg_class` for a
    /// table.
    ///
    /// Everything from the first `#` on a line is a comment. A line
    /// that does not have exactly three fields, or has an unknown
    /// class, is skipped.
    DbContexts, DbObjectKind, parse_db, FilePathIndex::SepgsqlContexts,
    "selinux_sepgsql_context_path"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x_first_match_in_file_order() {
        let x = XContexts::from_bytes(
            b"# comment\n\
              property WM_NAME system_u:object_r:wm_name_t:s0\n\
              property * system_u:object_r:x_default_t:s0\n\
              property WM_* system_u:object_r:never_t:s0\n\
              selection PRIMARY system_u:object_r:primary_t:s0\n",
        );
        assert_eq!(x.len(), 4);
        assert_eq!(
            x.lookup(XObjectKind::Property, "WM_NAME"),
            Some("system_u:object_r:wm_name_t:s0")
        );
        assert_eq!(
            x.lookup(XObjectKind::Property, "WM_CLASS"),
            Some("system_u:object_r:x_default_t:s0")
        );
        assert_eq!(
            x.lookup(XObjectKind::Selection, "PRIMARY"),
            Some("system_u:object_r:primary_t:s0")
        );
        assert_eq!(x.lookup(XObjectKind::Selection, "CLIPBOARD"), None);
        assert_eq!(x.lookup(XObjectKind::Event, "X11:Expose"), None);
    }

    #[test]
    fn x_line_rules() {
        let x = XContexts::from_bytes(
            b"   # indented comment\n\
              \n\
              property short\n\
              bogus K ctx_bogus\n\
              property a#b ctx_hash extra fields\n\
              \x0bclient\x0b*\x0bctx_vtab\n\
              event E ctx_\xff\n\
              event F ctx_f\0 trailing\n",
        );
        assert_eq!(x.skipped_lines(), 3);
        assert_eq!(x.lookup(XObjectKind::Property, "a#b"), Some("ctx_hash"));
        assert_eq!(x.lookup(XObjectKind::Client, "anything"), Some("ctx_vtab"));
        assert_eq!(x.lookup(XObjectKind::Event, "E"), None);
        assert_eq!(x.lookup(XObjectKind::Event, "F"), Some("ctx_f"));
        assert_eq!(x.lookup(XObjectKind::Event, b"F\0G"), Some("ctx_f"));
    }

    #[test]
    fn db_line_rules() {
        let db = DbContexts::from_bytes(
            b"db_database template1 ctx_db # trailing comment\n\
              db_schema *.pg_catalog ctx_schema\n\
              db_table *.pg_catalog.* ctx_sys\n\
              db_table a b c d\n\
              db_table only_two\n\
              db_view v#x ctx_cut\n\
              db_bogus x ctx\n\
              # db_column * ctx_comment\n",
        );
        assert_eq!(db.len(), 3);
        assert_eq!(db.skipped_lines(), 4);
        assert_eq!(
            db.lookup(DbObjectKind::Database, "template1"),
            Some("ctx_db")
        );
        assert_eq!(
            db.lookup(DbObjectKind::Schema, "postgres.pg_catalog"),
            Some("ctx_schema")
        );
        assert_eq!(
            db.lookup(DbObjectKind::Table, "postgres.pg_catalog.pg_class"),
            Some("ctx_sys")
        );
        assert_eq!(db.lookup(DbObjectKind::Table, "a"), None);
        assert_eq!(db.lookup(DbObjectKind::View, "v"), None);
        assert_eq!(db.lookup(DbObjectKind::Column, "x"), None);
    }

    #[test]
    fn kinds_round_trip() {
        for &k in XObjectKind::ALL {
            assert_eq!(XObjectKind::from_name(k.name().as_bytes()), Some(k));
        }
        for &k in DbObjectKind::ALL {
            assert_eq!(DbObjectKind::from_name(k.name().as_bytes()), Some(k));
        }
        assert_eq!(XObjectKind::PolySelection.selabel_type(), 7);
        assert_eq!(DbObjectKind::Datatype.selabel_type(), 12);
    }

    #[test]
    fn open_rejects_a_directory() {
        assert!(XContexts::open("/").is_err());
        assert!(DbContexts::open("/nonexistent/sepgsql_contexts").is_err());
    }
}
