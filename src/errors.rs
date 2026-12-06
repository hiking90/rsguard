// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0 AND MIT

// Much was taken from error.rs in crate selinux.

// Copyright (c) 2021-2024 Koutheir Attouchi.

// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:

// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.

// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use std::io;
use std::num::TryFromIntError;
use std::panic::Location;
use std::path::PathBuf;
use std::str::Utf8Error;
use std::sync::Arc;

use crate::{FileKind, SecurityClass, SecurityId};

/// Result of a fallible function.
pub type Result<T> = std::result::Result<T, Error>;

/// Underlying cause of an [`Error::Io`]. It displays as the inner error
/// and passes on that error's own source, so an error chain does not
/// print the inner error twice.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum IoSource {
    /// `std::io::Error` (from `std::fs`, `BufReader`, sockets, …).
    /// Wrapped in `Arc` so `Error: Clone` stays cheap.
    Io(Arc<io::Error>),
    /// `rustix::io::Errno` (from the rustix syscall wrappers used
    /// throughout rsguard).
    Errno(rustix::io::Errno),
}

impl std::fmt::Display for IoSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IoSource::Io(e) => std::fmt::Display::fmt(e.as_ref(), f),
            IoSource::Errno(e) => std::fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for IoSource {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            IoSource::Io(e) => e.source(),
            IoSource::Errno(_) => None,
        }
    }
}

/// Optional target on which an [`Error::Io`] occurred. `None` is the
/// "no extra context" form (used by raw `read`/`write` on already-open
/// file descriptors); `Path` adds the path the call was made on.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum IoContext {
    /// No path: the call was made on an open file descriptor or socket.
    None,
    /// The path the call was made on.
    Path(PathBuf),
}

impl std::fmt::Display for IoContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IoContext::None => Ok(()),
            IoContext::Path(p) => write!(f, " on path '{}'", p.display()),
        }
    }
}

/// Error.
///
/// `Clone` is supported so callers can stash an error and pass it
/// through `?` more than once — useful for the singleton init paths
/// in [`crate::Selinux::as_self`]. Variants that wrap `io::Error`
/// keep the source behind an `Arc` to make cloning cheap.
#[derive(thiserror::Error, Debug, Clone)]
#[non_exhaustive]
pub enum Error {
    /// Generic operation error.
    #[error("operation failed at {location}: {operation}")]
    OperationFailed {
        /// Short description of what failed, such as
        /// `"SecurityContext::current: empty"`.
        operation: &'static str,
        /// Where the error was built: the call site of the
        /// `#[track_caller]` helper that built it.
        location: &'static Location<'static>,
    },

    /// Path is invalid.
    #[error("path is invalid: '{}'", .0.display())]
    PathIsInvalid(PathBuf),

    /// Pid is invalid.
    #[error("pid is invalid: '{:?}'", .0)]
    PidIsInvalid(rustix::process::Pid),

    /// Input security contexts have different formats.
    #[error("input security contexts have different formats")]
    SecurityContextFormatMismatch,

    /// Security context has an expected format.
    #[error("security context has an expected format")]
    UnexpectedSecurityContextFormat,

    /// Maximum number of items exceeded.
    #[error("Maximum number of items exceeded at {location}")]
    Overflow {
        /// Where the error was built: the call site of the
        /// `#[track_caller]` helper that built it.
        location: &'static Location<'static>,
    },

    /// Not enough data.
    #[error("Not enough data at {location}")]
    NotEnoughData {
        /// Where the error was built: the call site of the
        /// `#[track_caller]` helper that built it.
        location: &'static Location<'static>,
    },

    /// Invalid data.
    #[error("Invalid data in {operation} at {location}")]
    InvalidData {
        /// Short description of the data and the fault, such as
        /// `"fcontext_bin: bad magic"`.
        operation: &'static str,
        /// Where the error was built: the call site of the
        /// `#[track_caller]` helper that built it.
        location: &'static Location<'static>,
    },

    /// A `file_contexts` spec names a context the loaded policy rejects.
    ///
    /// Returned by loads with
    /// [`LabelFileBuilder::validate(true)`](crate::LabelFileBuilder::validate)
    /// when the kernel refuses the context (`EINVAL` from
    /// `<selinuxfs>/context`). The message matches libselinux's
    /// `compat_validate` diagnostic.
    ///
    /// `lineno` is the 1-based source line for text input and the
    /// 1-based spec index for a v5 `file_contexts.bin` (which stores no
    /// line numbers). It is `None` for v6 `.bin` and `.bin.ra` input,
    /// whose contexts are checked once per unique string.
    #[error("{}: {}has invalid context {}", .path.display(), line_prefix(.lineno), .context)]
    InvalidSpecContext {
        /// File the spec was loaded from.
        path: PathBuf,
        /// Position of the spec in `path`, when the format records one.
        lineno: Option<usize>,
        /// The rejected context string.
        context: String,
    },

    /// The base `file_contexts` holds two specs for the same pattern
    /// whose file kinds overlap (equal, or either one unrestricted).
    ///
    /// Returned only by loads with
    /// [`LabelFileBuilder::validate(true)`](crate::LabelFileBuilder::validate),
    /// matching libselinux's `nodups_spec_node`, which runs on the base
    /// file before the `.homedirs` / `.local` overlays are added.
    #[error(
        "{}: multiple specifications for {} {:?} ({} and {})",
        .path.display(), .spec, .file_kind, .first, .second
    )]
    DuplicateSpec {
        /// Base file the specs were loaded from.
        path: PathBuf,
        /// The pattern as written in the file.
        spec: String,
        /// File kind of the first spec.
        file_kind: FileKind,
        /// Context of the first spec.
        first: String,
        /// Context of the second spec (may equal `first`).
        second: String,
    },

    /// An Android context file names the same key twice with different
    /// contexts (`*service_contexts`), or twice at all with the same
    /// match type (`property_contexts`). See
    /// [`android_contexts`](crate::android_contexts).
    #[error(
        "{}: multiple specifications for {} ({} and {})",
        .path.display(), .key, .first, .second
    )]
    DuplicateKey {
        /// File holding the second specification.
        path: PathBuf,
        /// The name given twice, as written in the line's first field.
        key: String,
        /// Context of the first specification.
        first: String,
        /// Context of the second specification (may equal `first`).
        second: String,
    },

    /// A line of an Android `*service_contexts` /
    /// `keystore2_key_contexts` file that libselinux rejects, which
    /// fails the whole load as it does there.
    #[error("{}: line {lineno}: {reason}", .path.display())]
    MalformedLine {
        /// File holding the line, or `<memory>` for input given as
        /// bytes.
        path: PathBuf,
        /// 1-based line number in `path`.
        lineno: usize,
        /// Why the line is rejected, such as `"missing fields"`.
        reason: &'static str,
    },

    /// restorecon reached an inode through `path` whose spec gives a
    /// context other than the one `other` gave it earlier, under
    /// `conflict_error`. See [`crate::restorecon#hard-links`].
    #[error(
        "conflicting specifications for {} and {}",
        .path.display(), .other.display()
    )]
    HardlinkConflict {
        /// The path being relabeled when the conflict was found.
        path: PathBuf,
        /// The earlier path to the same inode.
        other: PathBuf,
    },

    /// Lock was poisoned.
    #[error("Poisoned Lock at {location}")]
    LockPoisoned {
        /// Where the error was built: the call site of the
        /// `#[track_caller]` helper that built it.
        location: &'static Location<'static>,
    },

    /// An OS-level operation failed.
    ///
    /// Carries two independent axes — source (`std::io::Error` vs a
    /// `rustix` errno) and context (none or a path) — so a single
    /// variant covers every OS failure rsguard reports.
    #[error("{operation} failed{context} - {source}")]
    Io {
        /// Underlying cause: either `std::io::Error` or a `rustix` errno.
        source: IoSource,
        /// Short operation name (`"open"`, `"read"`, `"setxattr"`, …).
        operation: &'static str,
        /// The path the call was made on, if any.
        context: IoContext,
        /// Where the error was built: the call site of the
        /// `#[track_caller]` helper that built it.
        location: &'static Location<'static>,
    },

    /// Data is not encoded as UTF-8.
    #[error("{operation}: not valid UTF-8: {source}")]
    NotUTF8 {
        /// Short name of the value that was decoded, such as
        /// `"getsockopt(SO_PEERSEC)"`.
        operation: &'static str,
        /// The UTF-8 decoding error.
        #[source]
        source: Utf8Error,
        /// Where the error was built: the call site of the
        /// `#[track_caller]` helper that built it.
        location: &'static Location<'static>,
    },

    /// Integer is out of valid range.
    #[error(transparent)]
    IntegerOutOfRange(#[from] TryFromIntError),

    /// Sequence number is outdated.
    #[error(
        "sequence number {} is outdated (latest notification: {})",
        seqno,
        latest_notif
    )]
    SeqnoOutdated {
        /// The policy sequence number of the decision being cached.
        seqno: u32,
        /// The latest policy sequence number the AVC has seen.
        latest_notif: u32,
    },

    /// SELinux is not enabled.
    #[error("SELinux is not enabled")]
    SelinuxNotEnabled,

    /// Permission denied.
    /// This error is returned when a security decision denies access to a resource.
    /// It contains the source and target security contexts, the requested permissions, and the target class.
    #[error(
        "Permission denied: ssid: {ssid}, tsid: {tsid}, tclass: {tclass}, requested: {requested}"
    )]
    PermissionDenied {
        /// Source security context.
        ssid: SecurityId,
        /// Target security context.
        tsid: SecurityId,
        /// Target class.
        tclass: SecurityClass,
        /// Requested permissions.
        requested: u32,
    },
}

/// `"line N "` for [`Error::InvalidSpecContext`]'s message, empty when the
/// source format has no line numbers.
fn line_prefix(lineno: &Option<usize>) -> String {
    match lineno {
        Some(n) => format!("line {n} "),
        None => String::new(),
    }
}

impl Error {
    #[track_caller]
    pub(crate) fn from_io(operation: &'static str, source: io::Error) -> Self {
        Error::Io {
            source: IoSource::Io(Arc::new(source)),
            operation,
            context: IoContext::None,
            location: Location::caller(),
        }
    }

    #[track_caller]
    pub(crate) fn from_errno(operation: &'static str, source: rustix::io::Errno) -> Self {
        Error::Io {
            source: IoSource::Errno(source),
            operation,
            context: IoContext::None,
            location: Location::caller(),
        }
    }

    #[track_caller]
    pub(crate) fn from_errno_path(
        operation: &'static str,
        path: impl Into<PathBuf>,
        source: rustix::io::Errno,
    ) -> Self {
        Error::Io {
            source: IoSource::Errno(source),
            operation,
            context: IoContext::Path(path.into()),
            location: Location::caller(),
        }
    }

    #[track_caller]
    pub(crate) fn from_io_path(
        operation: &'static str,
        path: impl Into<PathBuf>,
        source: io::Error,
    ) -> Self {
        Error::Io {
            source: IoSource::Io(Arc::new(source)),
            operation,
            context: IoContext::Path(path.into()),
            location: Location::caller(),
        }
    }

    #[track_caller]
    pub(crate) fn not_enough_data() -> Self {
        Error::NotEnoughData {
            location: Location::caller(),
        }
    }

    #[track_caller]
    pub(crate) fn overflow() -> Self {
        Error::Overflow {
            location: Location::caller(),
        }
    }

    #[track_caller]
    pub(crate) fn invalid_data(operation: &'static str) -> Self {
        Error::InvalidData {
            operation,
            location: Location::caller(),
        }
    }

    #[track_caller]
    pub(crate) fn operation_failed(operation: &'static str) -> Self {
        Error::OperationFailed {
            operation,
            location: Location::caller(),
        }
    }

    #[track_caller]
    pub(crate) fn lock_poisoned() -> Self {
        Error::LockPoisoned {
            location: Location::caller(),
        }
    }

    #[track_caller]
    pub(crate) fn not_utf8(operation: &'static str, source: Utf8Error) -> Self {
        Error::NotUTF8 {
            operation,
            source,
            location: Location::caller(),
        }
    }

    /// The `errno` of an [`Error::Io`]: a `rustix` errno, or the OS error
    /// code of a `std::io::Error`. An `io::Error` that rsguard built
    /// without a code, such as a lookup that found no spec, counts as
    /// `ENOENT` when its kind is `NotFound`. `None` for any other error.
    pub fn errno(&self) -> Option<rustix::io::Errno> {
        match self {
            Error::Io { source, .. } => match source {
                IoSource::Errno(e) => Some(*e),
                IoSource::Io(e) => match (e.raw_os_error(), e.kind()) {
                    (Some(n), _) => Some(rustix::io::Errno::from_raw_os_error(n)),
                    (None, io::ErrorKind::NotFound) => Some(rustix::io::Errno::NOENT),
                    (None, _) => None,
                },
            },
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    /// `Error::Io` shows its cause in its own message, and the chain
    /// below it holds the cause once: `IoSource` passes on only the
    /// inner error's source. A chain printer shows the OS message twice
    /// at most, not three times.
    #[test]
    fn an_io_error_chain_holds_its_cause_once() {
        let errno = Error::from_errno("open", rustix::io::Errno::NOENT);
        let io = Error::from_io_path("open", "/x", io::Error::from_raw_os_error(libc::ENOENT));
        for err in [errno, io] {
            let source = err.source().expect("Error::Io has a source");
            assert!(source.source().is_none(), "{err}");
            assert_eq!(err.errno(), Some(rustix::io::Errno::NOENT), "{err}");
        }
        let kind = Error::from_io_path("lookup", "/x", io::ErrorKind::NotFound.into());
        assert_eq!(kind.errno(), Some(rustix::io::Errno::NOENT));
        assert_eq!(Error::invalid_data("x").errno(), None);
    }
}
