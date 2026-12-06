// Copyright 2024 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! `SELABEL_CTX_FILE` backend — the `file_contexts` parser, spec
//! tree, regex compiler, and lookup engine.
//!
//! Parses the text format (`file_contexts`, `.local`, `.homedirs`,
//! `.subs[_dist]`) and the compiled `file_contexts.bin` cache in both
//! v5 (flat) and v6 (TREE_LAYOUT) layouts (the PCRE2 blob is skipped and
//! each regex is recompiled through the `regex_compat` RE2 adapter).
//!
//! See [`crate::LabelFile`] for the user-facing front-end; this module
//! is the engine room.

use core::str;
use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{metadata, File, Metadata};
use std::ops::ControlFlow;
use std::sync::Arc;
// `Read` is only used by `subs_init`, which is itself
// `#[cfg(not(target_os = "android"))]`.
#[cfg(not(target_os = "android"))]
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex_automata::dfa::dense::{BuildError, Builder as DenseBuilder, DFA};
use regex_automata::dfa::sparse::DFA as SparseDFA;
use regex_automata::dfa::Automaton;
use regex_automata::nfa::thompson;
use regex_automata::util::primitives::StateID;
use regex_automata::util::start::Config as StartConfig;
use regex_automata::util::syntax;
use regex_automata::{Anchored, Input};

use crate::restorecon::{SehashAlgorithm, SehashFormat, SehashInput};
use crate::{errors::*, label::*, mmap::*, regex_compat};

/// Magic at the head of a libselinux `file_contexts.bin` (v1-v6).
/// `fcontext_bin` only handles v6 TREE_LAYOUT today; the magic is
/// used to distinguish binary input from text in `process_file`.
/// Defined once in `fcontext_bin_common` and shared with the readers.
use crate::fcontext_bin_common::SELINUX_MAGIC_COMPILED_FCONTEXT;

/// Name that stands for a [`LabelFile::from_bytes`] input in error
/// messages and in [`LabelStats`]'s `Display`. Never opened.
const MEMORY_SOURCE: &str = "<memory>";

/*
 * Max depth of specification nodes
 *
 * Measure before changing:
 *   - 2  leads to slower lookup
 *   - >4 require more memory (and allocations) for no performance gain
 */
const SPEC_NODE_MAX_DEPTH: u32 = 3;

/// The file type a `file_contexts` spec applies to, written as the
/// spec's optional mode marker (`--`, `-d`, …); libselinux's
/// `LABEL_FILE_KIND_*`.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FileKind {
    /// Any file type: a spec without a mode marker, or a lookup with
    /// mode 0.
    #[default]
    All,
    /// `--`, a regular file (`S_IFREG`).
    Regular,
    /// `-d`, a directory (`S_IFDIR`).
    Directory,
    /// `-s`, a socket (`S_IFSOCK`).
    Socket,
    /// `-l`, a symbolic link (`S_IFLNK`).
    Symlink,
    /// `-b`, a block device (`S_IFBLK`).
    BlockDevice,
    /// `-c`, a character device (`S_IFCHR`).
    CharDevice,
    /// `-p`, a FIFO (`S_IFIFO`).
    Fifo,
}

impl FileKind {
    /// Parse a file_contexts mode marker like `-d`, `-b`, `-c`, etc.
    /// into the matching `FileKind`. Use [`FromStr`](std::str::FromStr)
    /// for the trait form; this method exists because the return is
    /// `Option` (mode strings come from a closed set, so absence ==
    /// "no recognized prefix").
    pub fn from_mode_str(mode: &str) -> Option<Self> {
        // Exactly two bytes, as libselinux's `string_to_file_kind`
        // checks `mode[2] == '\0'`: `-dx` is not `-d`.
        let &[b'-', kind] = mode.as_bytes() else {
            return None;
        };
        match kind {
            b'd' => Some(Self::Directory),
            b'b' => Some(Self::BlockDevice),
            b'c' => Some(Self::CharDevice),
            b's' => Some(Self::Socket),
            b'l' => Some(Self::Symlink),
            b'p' => Some(Self::Fifo),
            b'-' => Some(Self::Regular),
            _ => None,
        }
    }

    /// Build a `FileKind` from a POSIX file mode (`stat::st_mode` or the
    /// `mode` argument of `selabel_lookup`). A zero argument is treated as
    /// "any kind" — mirroring libselinux's behavior when the caller cannot
    /// or does not want to constrain by file type.
    pub fn from_mode(mode: u32) -> Self {
        use crate::stringrep::{
            S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
        };
        if mode == 0 {
            return Self::All;
        }
        match mode & S_IFMT {
            S_IFREG => Self::Regular,
            S_IFDIR => Self::Directory,
            S_IFSOCK => Self::Socket,
            S_IFLNK => Self::Symlink,
            S_IFBLK => Self::BlockDevice,
            S_IFCHR => Self::CharDevice,
            S_IFIFO => Self::Fifo,
            _ => Self::All,
        }
    }

    /// Does this `FileKind` (associated with a spec) cover `wanted`?
    /// `All` is the wildcard. Equal kinds always match. Anything else fails.
    fn covers(self, wanted: FileKind) -> bool {
        matches!(self, FileKind::All) || matches!(wanted, FileKind::All) || self == wanted
    }
}

/// The on-disk `file_kind` byte. These values are libselinux's
/// `LABEL_FILE_KIND_*` numbering (`libselinux/src/label_file.h`), which
/// is the byte written into a compiled `file_contexts.bin` (v6
/// TREE_LAYOUT) and read back verbatim — so the mapping MUST match
/// upstream. rsguard's own random-access archive
/// (`fcontext_bin_ra`) reuses the same encoding, so this single
/// conversion is the source of truth for both directions and both
/// formats (previously two hand-written `match`es had diverged from each
/// other and from upstream).
impl From<FileKind> for u8 {
    fn from(k: FileKind) -> u8 {
        match k {
            FileKind::All => 0,
            FileKind::Directory => 1,
            FileKind::CharDevice => 2,
            FileKind::BlockDevice => 3,
            FileKind::Socket => 4,
            FileKind::Fifo => 5,
            FileKind::Symlink => 6,
            FileKind::Regular => 7,
        }
    }
}

/// A byte above 7 is an error, as in libselinux 3.11's compiled-file
/// loader (35ac53b5). Earlier releases kept such a byte, which then
/// matched only lookups with mode 0.
impl TryFrom<u8> for FileKind {
    type Error = Error;

    fn try_from(b: u8) -> Result<FileKind> {
        Ok(match b {
            0 => FileKind::All,
            1 => FileKind::Directory,
            2 => FileKind::CharDevice,
            3 => FileKind::BlockDevice,
            4 => FileKind::Socket,
            5 => FileKind::Fifo,
            6 => FileKind::Symlink,
            7 => FileKind::Regular,
            _ => return Err(Error::invalid_data("compiled spec: file kind byte above 7")),
        })
    }
}

impl std::str::FromStr for FileKind {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_mode_str(s)
            .ok_or_else(|| Error::invalid_data("FileKind: unrecognized file_contexts mode marker"))
    }
}

#[derive(Default)]
struct SelabelLookupRec {
    /// Raw security context string. May borrow into an mmap-backed
    /// archive (zero-copy graft) or own a heap string (text-compile
    /// path). The borrowed variant's `'static` lifetime is laundered;
    /// safety rests on `LabelFile::mmap_regions` outliving every
    /// reachable `RegexSpec`, same invariant as `dfa_bytes`.
    ctx_raw: std::borrow::Cow<'static, str>,
    ctx_trans: Option<String>,
    lineno: usize,
}

/// In-memory regex form for a single spec.
///
/// Three variants split along two axes:
///
/// - **Dense vs Sparse** — which regex-automata DFA representation.
///   Archive-grafted specs inherit the archive's `dfa_kind`; text-
///   compiled specs always land as Dense.
/// - **Owned vs Borrowed** — does the DFA own its transition table
///   (`Vec<u32>`) or borrow it from an mmap region (`&'static [u32]`
///   / `&'static [u8]`)? Sparse never lands as owned: archive sparse
///   is always borrowed and text compilation always emits Dense.
///
/// The borrowed variants are the **true zero-copy** lookup path:
/// `DFA::from_bytes_unchecked` returns a `DFA<&[u32]>` view straight
/// over the archive bytes, and we keep it that way instead of calling
/// `to_owned()`. That eliminates ~3.5 MB of per-process heap (731
/// dense specs × ~5 KB transition table) and lets multiple processes
/// share the mmap's page-cache backing for DFA bytes.
///
/// The `'static` lifetime is laundered: the borrows actually live as
/// long as the `Arc<Mmap>` parked on [`LabelFile::mmap_regions`].
/// Field-drop order (`root` above `mmap_regions`) guarantees the
/// borrows expire first. See [`crate::fcontext_bin_ra::read_mmap`]
/// for the same invariant.
enum CompiledDfa {
    DenseOwned(DFA<Vec<u32>>),
    DenseBorrowed(DFA<&'static [u32]>),
    SparseBorrowed(SparseDFA<&'static [u8]>),
}

/// Dispatch over every [`CompiledDfa`] variant.
///
/// The three variants are *different concrete types* in
/// `regex-automata` — `DFA<Vec<u32>>` and `DFA<&'static [u32]>` share
/// no trait that's both object-safe and inlinable. We accept the
/// fan-out, but keep it in one macro so each accessor reads as a
/// single delegation rather than a multi-line `match`.
macro_rules! dispatch {
    ($self:expr, $dfa:ident => $body:expr) => {
        match $self {
            CompiledDfa::DenseOwned($dfa) => $body,
            CompiledDfa::DenseBorrowed($dfa) => $body,
            CompiledDfa::SparseBorrowed($dfa) => $body,
        }
    };
}

impl CompiledDfa {
    /// Whether the search matches; `Err` when the DFA gives up (a quit
    /// byte, which only a DFA built elsewhere can carry).
    fn try_search_fwd(&self, input: &Input<'_>) -> std::result::Result<bool, MatchError> {
        dispatch!(self, d => d.try_search_fwd(input).map(|m| m.is_some()).map_err(|_| MatchError::Quit))
    }

    fn start_state(&self, config: &StartConfig) -> std::result::Result<StateID, ()> {
        dispatch!(self, d => d.start_state(config).map_err(|_| ()))
    }

    fn next_state(&self, state: StateID, byte: u8) -> StateID {
        dispatch!(self, d => d.next_state(state, byte))
    }

    fn is_dead_state(&self, state: StateID) -> bool {
        dispatch!(self, d => d.is_dead_state(state))
    }

    fn is_quit_state(&self, state: StateID) -> bool {
        dispatch!(self, d => d.is_quit_state(state))
    }
}

/// Tags how `dfa_bytes` (if any) should be decoded into [`CompiledDfa`].
/// Text-compiled specs use `Dense`; archive-grafted specs inherit
/// whatever the archive header recorded.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum DfaBytesKind {
    #[default]
    Dense,
    Sparse,
}

#[derive(Default)]
struct RegexSpec {
    lookup_rec: SelabelLookupRec,
    /// Original regex source string. `Cow::Borrowed` for archive-
    /// grafted specs (zero-copy into mmap), `Cow::Owned` for text.
    regex_str: std::borrow::Cow<'static, str>,
    regex: OnceLock<std::result::Result<CompiledDfa, DfaBuildError>>,
    /// Pre-serialized DFA from a `.bin.ra` archive, used as the lazy
    /// init source when present. None means the DFA must be built from
    /// `regex_str` via `regex_compat` + `build_byte_dfa`.
    ///
    /// Storing the raw bytes (rather than calling
    /// `deserialize_dense_dfa` eagerly during graft) keeps cold-load
    /// O(text load time): a typical restorecon walker skips most regex
    /// patterns via `partial_match` and never deserializes them at
    /// all. Patterns that *do* match pay one deserialize on first
    /// lookup, identical in cost to text's first-compile.
    ///
    /// `Cow` lets us point the slice straight into an mmap-backed
    /// archive (zero-copy graft, [`Cow::Borrowed`]) **or** keep an
    /// owned heap copy ([`Cow::Owned`], used by tests and by callers
    /// who hand us a buffer they don't keep alive). The borrowed
    /// variant's `'static` lifetime is laundered — see
    /// [`crate::fcontext_bin_ra::read_mmap`] for the invariant.
    dfa_bytes: Option<std::borrow::Cow<'static, [u8]>>,
    /// How to interpret [`Self::dfa_bytes`]. Ignored when `dfa_bytes`
    /// is `None` (text path always builds dense).
    dfa_kind: DfaBytesKind,
    lineno: usize,
    prefix_len: usize,
    inputno: usize,
    file_kind: FileKind,
}

impl RegexSpec {
    #[allow(clippy::result_large_err)] // OnceLock closure mirrors build_byte_dfa's signature
    fn regex(&self) -> std::result::Result<&CompiledDfa, &DfaBuildError> {
        self.regex
            .get_or_init(|| {
                // Archive-backed path: deserialize the precompiled DFA
                // directly into a borrowed view over the mmap region —
                // no `to_owned()`, no transition-table copy. The borrow
                // is laundered to `'static`; safety rests on
                // `LabelFile::mmap_regions` outliving every reachable
                // `RegexSpec`, enforced by field-drop order
                // (`root` declared above `mmap_regions`).
                //
                // The checked `from_bytes` validates the transition
                // table. The archive's `src_sha256` stamp only ties it
                // to the text it was built from (and is not checked at
                // all when that text is missing); nothing vouches for
                // the archive's own bytes, and regex-automata documents
                // an invalid table as undefined behavior under
                // `from_bytes_unchecked`. The check runs once per DFA,
                // on its first use. Alignment: the writer puts each blob
                // on an 8-byte multiple from the archive base and the
                // mmap base is page-aligned, which covers the 4-byte
                // `StateID` a dense DFA needs; a misaligned blob is an
                // error here, not UB.
                if let Some(bytes) = self.dfa_bytes.as_ref() {
                    // Lifetime laundering: the `Cow::Borrowed` variant
                    // already pretends `'static`; relaunder through the
                    // central helper so the `unsafe` lives in exactly
                    // one place. Owned `Cow` (text-side test specs)
                    // falls through the same borrow form but is harmless
                    // — the resulting `DenseBorrowed` is bounded by the
                    // Cow's drop, which is tied to the `RegexSpec`
                    // anyway (the OnceLock holding the laundered borrow
                    // is declared above `dfa_bytes`, so it drops first).
                    //
                    // SAFETY: see [`crate::mmap::launder_static`].
                    let static_bytes: &'static [u8] =
                        unsafe { crate::mmap::launder_static(bytes.as_ref()) };
                    match self.dfa_kind {
                        DfaBytesKind::Dense => {
                            let view = DFA::from_bytes(static_bytes);
                            match view {
                                Ok((dfa, _)) => return Ok(CompiledDfa::DenseBorrowed(dfa)),
                                Err(e) => {
                                    log::warn!(
                                        "fcontext_bin_ra: lazy dense dfa decode failed for {:?}: {}; \
                                         falling back to text compile",
                                        self.regex_str,
                                        e
                                    );
                                }
                            }
                        }
                        DfaBytesKind::Sparse => {
                            // Sparse DFAs have alignment 1.
                            let view = SparseDFA::from_bytes(static_bytes);
                            match view {
                                Ok((dfa, _)) => return Ok(CompiledDfa::SparseBorrowed(dfa)),
                                Err(e) => {
                                    log::warn!(
                                        "fcontext_bin_ra: lazy sparse dfa decode failed for {:?}: {}; \
                                         falling back to text compile",
                                        self.regex_str,
                                        e
                                    );
                                }
                            }
                        }
                    }
                }
                let translated = match regex_compat::compat_translate(
                    &self.regex_str,
                    Path::new("<file_contexts>"),
                    self.lineno,
                ) {
                    Ok(t) => t,
                    Err(e) => {
                        log::error!(
                            "regex_compat rejected {:?}: {}",
                            self.regex_str,
                            e
                        );
                        return build_byte_dfa("^$").map(CompiledDfa::DenseOwned);
                    }
                };
                build_byte_dfa(&translated).map(CompiledDfa::DenseOwned)
            })
            .as_ref()
    }

    /// Run an anchored fullmatch against `key`: whether the path matches
    /// this regex, or [`MatchError`] when the DFA cannot be built or
    /// gives up.
    fn matches(&self, key: &[u8]) -> std::result::Result<bool, MatchError> {
        let dfa = self.regex().map_err(|_| MatchError::Build)?;
        let input = Input::new(key).anchored(Anchored::Yes);
        dfa.try_search_fwd(&input)
    }

    /// Whether some path with `prefix` as its first bytes could match
    /// this regex, for `partial_match` and the partial-match digest, or
    /// [`MatchError`] when the DFA cannot be built or gives up.
    fn could_match_prefix(&self, prefix: &[u8]) -> std::result::Result<bool, MatchError> {
        let dfa = self.regex().map_err(|_| MatchError::Build)?;
        // Walk the DFA byte-by-byte over `prefix`. If at any point we reach
        // a dead state, we can prove no continuation can match. Otherwise
        // the prefix is a viable lead.
        let config = StartConfig::new().anchored(Anchored::Yes);
        // A DFA without an anchored start state cannot be used at all,
        // as one that failed to build.
        let mut state = dfa.start_state(&config).map_err(|()| MatchError::Build)?;
        for &b in prefix {
            state = dfa.next_state(state, b);
            if dfa.is_quit_state(state) {
                return Err(MatchError::Quit);
            }
            if dfa.is_dead_state(state) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// A regex spec that could not be matched. libselinux fails a lookup
/// that meets such a spec, takes a partial match as possible, and (3.12)
/// gives no partial-match digest. rsguard's DFA has no backtracking, so
/// PCRE2's match limit, which 3.12 reports as a match error (4ea9d8e1),
/// never applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchError {
    /// The DFA failed to build: libselinux's `compile_regex` failing,
    /// which leaves `EINVAL`.
    Build,
    /// The search gave up (a quit byte, which only a DFA built elsewhere
    /// can carry): libselinux's `REGEX_ERROR` from `regex_match`, which
    /// 3.12 reports as `EIO`.
    Quit,
}

impl MatchError {
    /// The `errno` a lookup that meets this spec fails with.
    fn errno(self) -> rustix::io::Errno {
        match self {
            MatchError::Build => rustix::io::Errno::INVAL,
            MatchError::Quit => rustix::io::Errno::IO,
        }
    }
}

#[derive(Default)]
struct LiteralSpec {
    lookup_rec: SelabelLookupRec,
    /// Original regex source (kept for diagnostics).
    regex_str: std::borrow::Cow<'static, str>,
    /// Decoded literal-match key (no metacharacters; what an exact
    /// match compares against). Borrowed when grafted from an mmap-
    /// backed archive, owned for text-compiled specs.
    literal_match: std::borrow::Cow<'static, str>,
    lineno: usize,
    prefix_len: usize,
    inputno: usize,
    file_kind: FileKind,
}

impl LiteralSpec {
    fn matches(&self, key: &[u8]) -> bool {
        self.literal_match.as_bytes() == key
    }
}

/// The spec a lookup settles on.
#[derive(Clone, Copy)]
enum Hit<'a> {
    Literal(&'a LiteralSpec),
    Regex(&'a RegexSpec),
}

impl<'a> Hit<'a> {
    fn lookup_rec(self) -> &'a SelabelLookupRec {
        match self {
            Hit::Literal(s) => &s.lookup_rec,
            Hit::Regex(s) => &s.lookup_rec,
        }
    }

    fn prefix_len(self) -> usize {
        match self {
            Hit::Literal(s) => s.prefix_len,
            Hit::Regex(s) => s.prefix_len,
        }
    }

    fn regex_str(self) -> &'a str {
        match self {
            Hit::Literal(s) => &s.regex_str,
            Hit::Regex(s) => &s.regex_str,
        }
    }
}

/// Which libselinux lookup [`LabelFile::lookup_as`] follows.
#[derive(Clone, Copy)]
enum LookupOrder {
    /// 3.8 and later: [`LabelFile::lookup_tree`].
    Tree,
    /// 3.7 and earlier, and AOSP: [`LabelFile::lookup_array`].
    Array,
}

#[derive(Default)]
pub(crate) struct SpecNode {
    /// Literal-prefix segment that selects this node's children
    /// during tree descent. Borrowed when grafted from an mmap-backed
    /// archive, owned for text-built nodes.
    stem: std::borrow::Cow<'static, str>,
    literal_specs: Vec<LiteralSpec>,
    /// In the order they were added, which libselinux keeps (it sorts a
    /// node's literals and children, not its regex specs) and walks, as
    /// lookups and digests here do, in this order or its reverse. The
    /// inputs are added in order and a text input line by line, so this
    /// is input, then line order; a compiled `.bin` keeps its own order.
    regex_specs: Vec<RegexSpec>,
    children: Vec<SpecNode>,
}

/// A loaded `file_contexts` configuration and its lookup engine;
/// libselinux's `selabel_open(SELABEL_CTX_FILE, …)` handle. Build one
/// with [`LabelFile::open_default`], [`LabelFile::open`],
/// [`LabelFile::from_bytes`] or [`LabelFile::builder`], and map a path
/// to its context with [`LabelFile::lookup`].
pub struct LabelFile {
    /// Base `file_contexts` files, in load order; empty for a
    /// [`LabelFile::from_bytes`] load. Exposed via `paths()`.
    paths: Vec<PathBuf>,
    /// Distribution substitutions (`file_contexts.subs_dist`), applied
    /// by `apply_subs`.
    dist_subs: SubsTable,
    /// Local substitutions (`file_contexts.subs`), applied by
    /// `apply_subs` before `dist_subs`.
    subs: SubsTable,

    /// Root of the spec tree. `SpecNode` is intentionally private;
    /// callers should drive lookups through `Backend` methods.
    ///
    /// `RegexSpec`s reachable from here may borrow into one of
    /// [`Self::mmap_regions`] when the spec was grafted from an
    /// mmap-backed `.bin.ra` archive (see
    /// [`crate::fcontext_bin_ra::read_mmap`]). Rust field-drop order
    /// runs top-down, so the spec tree is torn down — releasing
    /// every borrow — **before** the mmap handles below. Keep this
    /// declaration above `mmap_regions`.
    pub(crate) root: SpecNode,
    /// Total number of `Spec`s loaded (literal + regex, all inputs).
    /// Exposed read-only via `num_specs()`.
    num_specs: usize,

    /// Specs dropped at load time because the source pattern uses a
    /// PCRE feature the pure-Rust `regex-automata` backend cannot
    /// express (lookaround, backref, atomic groups). The count is
    /// surfaced via [`LabelStats::dropped_specs`] so callers can
    /// detect silent loss of policy.
    dropped_specs: usize,

    /// Whether the load kept only the specs of one subset
    /// ([`LabelFileBuilder::subset`]), so the tree is not the whole of
    /// its input.
    subset: bool,

    validating: bool,
    /// The check of [`LabelFileBuilder::validate_with`]; `None` checks
    /// with the kernel. Dropped when `load` returns.
    validator: Option<Validator>,
    /// Contexts already accepted during the current validating load,
    /// with the context each was replaced by. [`validate_context`]
    /// consults it so each unique context is checked once instead of
    /// once per spec line. Emptied when `load` returns, so a loaded
    /// `LabelFile` carries no copy of it.
    validated_contexts: HashMap<String, Option<String>>,
    digest: Digest,
    /// See [`Self::flat_spec_order`].
    flat_spec_order: OnceLock<Vec<FlatSpecRef>>,
    /// See [`Self::stemless_nodes_v3_7`].
    stemless_nodes_v3_7: OnceLock<Vec<Vec<usize>>>,
    /// See [`Self::substitution_digest`]; one per [`SehashAlgorithm`],
    /// SHA-1 first.
    substitution_digests: [OnceLock<Vec<u8>>; 2],

    /// Number of `.bin.ra` archives grafted into [`Self::root`]; an
    /// archive rejected after it was mapped (the load fell back to text)
    /// is not counted. Read by tests through `__bench::grafted_archives`.
    grafted_archives: usize,

    /// `.bin.ra` mmap handles backing any `Cow::Borrowed` `dfa_bytes`
    /// reachable from [`Self::root`]. Each loaded archive contributes
    /// one entry; the order here is irrelevant — what matters is
    /// that this field drops *after* `root` so borrowed DFA slices
    /// remain valid for the entire lifetime of the labeler.
    ///
    /// `Arc` is used (rather than a bare `Mmap`) so the handle can
    /// move through the loader without reopening the file, and to
    /// keep the door open for sharing the same mapping between
    /// `LabelFile` instances in the future.
    mmap_regions: Vec<std::sync::Arc<Mmap>>,
}

impl std::fmt::Debug for LabelFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LabelFile")
            .field("paths", &self.paths)
            .field("num_specs", &self.num_specs)
            .finish_non_exhaustive()
    }
}

impl LabelFile {
    /// The base `file_contexts` files, in load order; empty when the
    /// specs came from [`LabelFile::from_bytes`]. Overlays are not
    /// listed.
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// Total number of `Spec`s loaded from every input file.
    pub fn num_specs(&self) -> usize {
        self.num_specs
    }

    /// Raw SHA-1 bytes of the spec-files digest. 20 bytes when at
    /// least one spec file fed the hasher; empty slice for the
    /// degenerate "no input" case. Internal — `label.rs`'s
    /// `LabelDigest` wrapper is the public surface.
    pub(crate) fn digest_bytes(&self) -> &[u8] {
        self.digest.bytes()
    }

    /// Spec files that contributed to the digest, in load order.
    /// Internal — see `LabelDigest::spec_files` for the public form.
    pub(crate) fn digest_specfile_list(&self) -> &[std::path::PathBuf] {
        &self.digest.specfile_list
    }

    /// Force-initialize every `RegexSpec`'s lazy DFA so subsequent
    /// lookups never pay the compile cost.
    ///
    /// **Bench-oriented**, not something most callers should reach
    /// for. The library's default lazy-compile model is faster end
    /// to end because `partial_match`-driven walkers skip most
    /// regex patterns entirely. Use this when you need a fair
    /// "everything ready" timing comparison between the text and
    /// `.bin.ra` load paths (where the archive eagerly stages each
    /// DFA's bytes but defers `from_bytes` until first hit).
    ///
    /// Returns the number of regex specs that successfully compiled
    /// (vs. patterns that `regex_compat` rejected — those are
    /// excluded from lookup at runtime anyway).
    #[doc(hidden)]
    pub fn __force_compile_all_regex(&self) -> usize {
        let mut ok = 0usize;
        fn walk(node: &SpecNode, ok: &mut usize) {
            for rx in &node.regex_specs {
                if rx.regex().is_ok() {
                    *ok += 1;
                }
            }
            for child in &node.children {
                walk(child, ok);
            }
        }
        walk(&self.root, &mut ok);
        ok
    }

    /// Serialize the loaded spec tree into rsguard's `.bin.ra` format
    /// using **dense** DFA encoding (the default, fastest-matching
    /// option). See [`Self::to_bin_ra_with`] for the sparse variant.
    pub fn to_bin_ra(&self, source_text: &[u8]) -> Result<Vec<u8>> {
        self.to_bin_ra_with(source_text, BinRaEncoding::Dense)
    }

    /// Serialize with a caller-chosen DFA encoding. **Sparse** trades
    /// ~50% smaller on-disk size for ~2× slower matching — appropriate
    /// for disk-constrained environments (Android system partition,
    /// embedded images) where boot-time RSS or image bytes matter more
    /// than per-lookup latency. See [`BinRaEncoding`].
    ///
    /// `source_text` is the raw `file_contexts` source whose sha256
    /// should be stamped into the archive header. Mismatch with the
    /// live text at load time triggers a fallback to text.
    ///
    /// The archive stands in for `source_text` alone, so the store must
    /// hold exactly that file's specs: load it with
    /// [`LabelFileBuilder::build_from_bytes`] or
    /// [`build_from_bytes_named`](LabelFileBuilder::build_from_bytes_named),
    /// as `rsfcontext_compile` does. This fails when the store holds the
    /// specs of more than one input (a second path or an overlay), was
    /// loaded with a [`subset`](LabelFileBuilder::subset), dropped a spec
    /// at load ([`LabelStats::dropped_specs`]), or has a regex whose DFA
    /// cannot be built.
    pub fn to_bin_ra_with(&self, source_text: &[u8], encoding: BinRaEncoding) -> Result<Vec<u8>> {
        use crate::fcontext_bin_ra::{ra_version, sha256_of, write, DfaKind, RaArchive};

        if self.subset {
            return Err(Error::invalid_data(
                "to_bin_ra: the store was loaded with a subset, not the whole file",
            ));
        }
        if self.dropped_specs > 0 {
            log::error!(
                "to_bin_ra: {} spec(s) were dropped at load, and an archive would leave them out",
                self.dropped_specs
            );
            return Err(Error::invalid_data("to_bin_ra: specs were dropped at load"));
        }

        // Walk the spec tree pre-order so that every child node lands
        // in the flat `nodes: Vec<_>` after its parent. A small
        // recursive helper carries the running sidtab and node list.
        let mut archive = RaArchive {
            src_sha256: sha256_of(source_text),
            ra_version: ra_version().to_owned(),
            dfa_kind: match encoding {
                BinRaEncoding::Dense => DfaKind::Dense,
                BinRaEncoding::Sparse => DfaKind::Sparse,
            },
            sidtab: Vec::new(),
            nodes: Vec::new(),
        };
        let mut sidtab_lookup: std::collections::HashSet<&str> = std::collections::HashSet::new();
        emit_node(
            &self.root,
            None,
            &mut archive.sidtab,
            &mut sidtab_lookup,
            &mut archive.nodes,
            encoding,
        )?;
        write(&archive)
    }
}

/// Encoding choice for [`LabelFile::to_bin_ra_with`].
///
/// Dense DFAs win on matching speed at the cost of disk size; sparse
/// flips that trade-off. Pick **dense** unless you've measured a
/// concrete disk budget that requires sparse — at AOSP-corpus sizes
/// dense's matching is roughly 2× faster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BinRaEncoding {
    /// `regex_automata::dfa::dense::DFA` — fastest matching, ~5× the
    /// PCRE2 reference on disk.
    Dense,
    /// `regex_automata::dfa::sparse::DFA` — ~40-50% smaller than dense,
    /// ~2× slower matching.
    Sparse,
}

fn emit_node<'a>(
    node: &'a SpecNode,
    parent: Option<u32>,
    sidtab: &mut Vec<std::borrow::Cow<'static, str>>,
    sidtab_lookup: &mut std::collections::HashSet<&'a str>,
    out_nodes: &mut Vec<crate::fcontext_bin_ra::RaNode>,
    encoding: BinRaEncoding,
) -> Result<()> {
    use crate::fcontext_bin_ra::{RaLiteralSpec, RaNode, RaRegexSpec};

    // An archive has no input numbers: its specs all take the number of
    // the input it is loaded for, so another input's specs would lose
    // their precedence over the base.
    let inputs = node.literal_specs.iter().map(|s| s.inputno);
    if inputs
        .chain(node.regex_specs.iter().map(|s| s.inputno))
        .any(|n| n != 0)
    {
        return Err(Error::invalid_data(
            "to_bin_ra: the store holds the specs of more than one input",
        ));
    }

    let mut lit_specs = Vec::with_capacity(node.literal_specs.len());
    for lit in &node.literal_specs {
        intern_ctx(&lit.lookup_rec.ctx_raw, sidtab, sidtab_lookup);
        lit_specs.push(RaLiteralSpec {
            ctx_raw: lit.lookup_rec.ctx_raw.clone(),
            lineno: lit.lineno as u32,
            regex_str: lit.regex_str.clone(),
            literal_match: lit.literal_match.clone(),
            file_kind: u8::from(lit.file_kind),
        });
    }

    let mut rx_specs = Vec::with_capacity(node.regex_specs.len());
    for rx in &node.regex_specs {
        intern_ctx(&rx.lookup_rec.ctx_raw, sidtab, sidtab_lookup);
        // Force regex compilation so we can serialize the resulting
        // DFA. Compilation failures are propagated — a half-compiled
        // archive would be useless.
        let compiled = match rx.regex() {
            Ok(d) => d,
            Err(e) => {
                log::warn!(
                    "to_bin_ra: regex compile failed for {:?}: {}",
                    rx.regex_str,
                    e
                );
                return Err(Error::invalid_data("to_bin_ra: regex compile failed"));
            }
        };
        // Serialize via the dense path regardless of whether the
        // in-memory form was owned or borrowed — `to_bytes` and
        // `to_sparse` are `&self` methods, so a borrowed `DFA<&[u32]>`
        // re-emits identical bytes to its owned twin. Sparse specs
        // cannot round-trip back to a dense blob (no recovery path),
        // so we refuse them.
        let dfa_bytes = match compiled {
            CompiledDfa::DenseOwned(dense) => emit_dense_bytes(dense, encoding, &rx.regex_str)?,
            CompiledDfa::DenseBorrowed(dense) => emit_dense_bytes(dense, encoding, &rx.regex_str)?,
            CompiledDfa::SparseBorrowed(_) => {
                // Archive-grafted sparse specs cannot be re-serialized
                // because there's no `from_sparse → dense` in
                // regex-automata. Run `rsfcontext_compile` against a
                // freshly loaded text source instead.
                return Err(Error::invalid_data(
                    "to_bin_ra: cannot re-serialize an archive-loaded sparse spec",
                ));
            }
        };
        rx_specs.push(RaRegexSpec {
            ctx_raw: rx.lookup_rec.ctx_raw.clone(),
            lineno: rx.lineno as u32,
            regex_str: rx.regex_str.clone(),
            prefix_len: rx.prefix_len as u16,
            file_kind: u8::from(rx.file_kind),
            dfa_bytes: std::borrow::Cow::Owned(dfa_bytes),
        });
    }

    let my_idx = out_nodes.len() as u32;
    out_nodes.push(RaNode {
        parent,
        stem: node.stem.clone(),
        literal_specs: lit_specs,
        regex_specs: rx_specs,
    });

    for child in &node.children {
        emit_node(
            child,
            Some(my_idx),
            sidtab,
            sidtab_lookup,
            out_nodes,
            encoding,
        )?;
    }
    Ok(())
}

/// Emit DFA bytes for the writer, picking dense or sparse encoding per
/// the archive-wide tag. Generic over the source DFA's storage
/// (`Vec<u32>` or `&[u32]`) so both owned (text-compiled) and
/// borrowed (mmap-grafted) variants funnel through here without an
/// explicit `to_owned()`.
fn emit_dense_bytes<T>(dense: &DFA<T>, encoding: BinRaEncoding, regex_str: &str) -> Result<Vec<u8>>
where
    T: AsRef<[u32]>,
{
    match encoding {
        // Without the leading padding regex-automata adds for the
        // address of its own buffer: the archive places the blob on an
        // 8-byte boundary itself, so padding sized for another address
        // would move the DFA off the 4-byte alignment it needs.
        BinRaEncoding::Dense => {
            let (mut bytes, padding) = dense.to_bytes_little_endian();
            bytes.drain(..padding);
            Ok(bytes)
        }
        BinRaEncoding::Sparse => dense
            .to_sparse()
            .map_err(|e| {
                log::warn!(
                    "to_bin_ra: dense → sparse conversion failed for {:?}: {}",
                    regex_str,
                    e
                );
                Error::invalid_data("to_bin_ra: dense → sparse conversion failed")
            })
            .map(|sparse| sparse.to_bytes_little_endian()),
    }
}

fn intern_ctx<'a>(
    ctx: &'a str,
    sidtab: &mut Vec<std::borrow::Cow<'static, str>>,
    sidtab_lookup: &mut std::collections::HashSet<&'a str>,
) {
    if sidtab_lookup.insert(ctx) {
        sidtab.push(std::borrow::Cow::Owned(ctx.to_owned()));
    }
}

/// Fluent builder for [`LabelFile`].
///
/// Defaults match libselinux's `selabel_open` behavior: load the
/// distribution-default `file_contexts` (plus its `.homedirs` /
/// `.local` overlays and `.subs[_dist]` substitution maps) without
/// pre-validation.
///
/// ```no_run
/// use rsguard::LabelFile;
///
/// // Distribution default — equivalent to libselinux's
/// // `selabel_open(SELABEL_CTX_FILE, NULL, 0)`.
/// let label = LabelFile::open_default()?;
///
/// // Custom file_contexts plus pre-flight validation.
/// let label = LabelFile::builder()
///     .path("/etc/selinux/targeted/contexts/files/file_contexts")
///     .validate(true)
///     .build()?;
/// # Ok::<(), rsguard::Error>(())
/// ```
#[derive(Debug, Default, Clone)]
pub struct LabelFileBuilder {
    paths: Vec<PathBuf>,
    subset: Option<String>,
    base_only: bool,
    validate: bool,
    /// See [`LabelFileBuilder::validate_with`].
    validator: Option<Validator>,
    /// Where the default paths come from; `None` is
    /// [`PolicyRoot::system`](crate::PolicyRoot::system).
    policy_root: Option<crate::PolicyRoot>,
}

/// What a check given to [`LabelFileBuilder::validate_with`] decides
/// about one spec's context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextValidation {
    /// Keep the context.
    Valid,
    /// Keep the spec, with this context instead; libselinux's validate
    /// callback replacing `*ctx`, as setfiles does to canonicalize.
    Replace(String),
    /// Fail the load with [`Error::InvalidSpecContext`].
    Invalid,
}

/// A check given to [`LabelFileBuilder::validate_with`].
#[derive(Clone)]
struct Validator(Arc<ValidateFn>);

type ValidateFn = dyn Fn(&str) -> Result<ContextValidation> + Send + Sync;

// A `LabelFile` holds its validator only while it loads, so a panic
// caught around a loaded one cannot leave the validator's state behind.
// `UnwindSafe` is not required of the check itself: that would refuse
// a closure that keeps a `Mutex` or `RefCell`.
impl std::panic::UnwindSafe for Validator {}
impl std::panic::RefUnwindSafe for Validator {}

impl std::fmt::Debug for Validator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Validator(..)")
    }
}

/// A check for [`LabelFileBuilder::validate_with`] that replaces each
/// context with its canonical form in the running policy, as setfiles
/// does when given no policy file (its `canoncon`). A context the policy
/// rejects is [`ContextValidation::Invalid`]. While SELinux is disabled
/// every context is kept, as setfiles keeps it when selinuxfs is missing.
pub fn canonicalize_spec_context(ctx: &str) -> Result<ContextValidation> {
    let Ok(selinux) = crate::Selinux::as_self() else {
        return Ok(ContextValidation::Valid);
    };
    match selinux.canonicalize_context_raw(ctx) {
        Ok(canonical) if canonical == ctx => Ok(ContextValidation::Valid),
        Ok(canonical) => Ok(ContextValidation::Replace(canonical)),
        Err(Error::InvalidData { .. }) => Ok(ContextValidation::Invalid),
        Err(e) => Err(e),
    }
}

/// Check `ctx` as libselinux's `compat_validate` does for
/// `SELABEL_OPT_VALIDATE` loads, with `validator` or, without one, the
/// kernel. `Some` is the context to use instead. `<<none>>` is never
/// checked.
///
/// libselinux's default validator is `security_check_context` (the
/// trans-form variant), so the kernel check is
/// [`crate::check::check_context`] rather than the raw form.
///
/// Each unique context is checked once per load and remembered in
/// `seen` with its replacement. libselinux's text path repeats the check
/// for every spec line; the outcome is the same unless the policy is
/// reloaded mid-load, which libselinux's v6 `.bin` path (one check per
/// context-array entry) also ignores.
///
/// A rejection becomes [`Error::InvalidSpecContext`]. Other failures —
/// SELinux disabled, selinuxfs I/O, the validator's own errors — pass
/// through unchanged so the caller can tell them apart from a bad spec.
fn validate_context(
    seen: &mut HashMap<String, Option<String>>,
    validator: Option<&Validator>,
    ctx: &str,
    path: &Path,
    lineno: Option<usize>,
) -> Result<Option<String>> {
    if ctx == "<<none>>" {
        return Ok(None);
    }
    if let Some(replaced) = seen.get(ctx) {
        return Ok(replaced.clone());
    }
    let outcome = match validator {
        Some(check) => (check.0)(ctx),
        None => match crate::check::check_context(ctx) {
            Ok(()) => Ok(ContextValidation::Valid),
            Err(Error::InvalidData { .. }) => Ok(ContextValidation::Invalid),
            Err(e) => Err(e),
        },
    };
    let replaced = match outcome {
        Ok(ContextValidation::Valid) => None,
        Ok(ContextValidation::Replace(new)) => Some(new),
        Ok(ContextValidation::Invalid) => {
            let err = Error::InvalidSpecContext {
                path: path.to_owned(),
                lineno,
                context: ctx.to_owned(),
            };
            log::warn!("{err}");
            return Err(err);
        }
        Err(err) => {
            log::warn!(
                "{}: cannot validate context {}: {}",
                path.display(),
                ctx,
                err
            );
            return Err(err);
        }
    };
    seen.insert(ctx.to_owned(), replaced.clone());
    Ok(replaced)
}

/// Most `file_contexts` paths one [`LabelFile`] loads, as libselinux 3.12
/// takes them: its `init` refuses more than `UINT8_MAX` options, each
/// path is one, and so is `SELABEL_OPT_BASEONLY` when given; without it
/// the two overlays take input numbers 254 and 255. Either way 254
/// paths, each with its own `u8` input number. libselinux also counts
/// `SELABEL_OPT_VALIDATE` and `SELABEL_OPT_SUBSET` as options, which
/// lowers its limit further; rsguard does not count them.
const MAX_SPEC_FILES: usize = u8::MAX as usize - 1;

impl LabelFileBuilder {
    /// Override the base `file_contexts` path; same as `paths([p])`.
    pub fn path<P: AsRef<Path>>(self, p: P) -> Self {
        self.paths([p])
    }

    /// Load these `file_contexts` files, in order, instead of the
    /// default one. Mirrors passing several `SELABEL_OPT_PATH` options,
    /// as Android does with one file per partition (AOSP's libselinux).
    ///
    /// A spec in a later file outranks one in an earlier file, as a
    /// later line outranks an earlier one. The `.homedirs` / `.local`
    /// overlays are looked for next to the first file only, and on Linux
    /// only the first file's `.subs_dist` / `.subs` are read, as in
    /// libselinux 3.12. With [`validate`](Self::validate), a spec stated
    /// twice in one file fails the load; on Linux a later file may
    /// restate one of an earlier file (3.12), on Android it may not
    /// (AOSP). At most 254 files, as in libselinux 3.12; see
    /// `MAX_SPEC_FILES`.
    ///
    /// The default, when no path is given, is
    /// [`SelinuxPaths::file_context`](crate::path::SelinuxPaths::file_context)
    /// on Linux (typically `/etc/selinux/<policy>/contexts/files/file_contexts`)
    /// and the partition files of
    /// [`ContextKind::File`](crate::android_contexts::ContextKind::File)
    /// on Android. On Linux the default base, overlays and subs files
    /// are each taken from the first configuration root that has a
    /// readable one, as libselinux 3.12 does (see
    /// [`PolicyRoot`](crate::PolicyRoot)); given paths are not searched.
    pub fn paths<P: AsRef<Path>, I: IntoIterator<Item = P>>(mut self, paths: I) -> Self {
        self.paths = paths.into_iter().map(|p| p.as_ref().to_owned()).collect();
        self
    }

    /// Without [`paths`](Self::paths), load the `file_contexts` of
    /// `root`, with its `.subs_dist` and `.subs`, instead of those of
    /// [`PolicyRoot::system`](crate::PolicyRoot::system). libselinux's
    /// `selinux_set_policy_root` changes the same default for the whole
    /// process.
    ///
    /// Linux only: on Android the default files are the partitions'
    /// ([`ContextKind::File`](crate::android_contexts::ContextKind::File)).
    #[cfg(not(target_os = "android"))]
    pub fn policy_root(mut self, root: &crate::PolicyRoot) -> Self {
        self.policy_root = Some(root.clone());
        self
    }

    /// Restrict the loaded specs to keys with this prefix. Mirrors
    /// libselinux's `SELABEL_OPT_SUBSET`.
    pub fn subset<S: Into<String>>(mut self, s: S) -> Self {
        self.subset = Some(s.into());
        self
    }

    /// When `true`, skip the optional `.homedirs` / `.local` overlays.
    /// Mirrors `SELABEL_OPT_BASEONLY`.
    pub fn base_only(mut self, on: bool) -> Self {
        self.base_only = on;
        self
    }

    /// When `true`, check every spec's context against the loaded policy
    /// at load time. Mirrors `SELABEL_OPT_VALIDATE`.
    ///
    /// Each context other than `<<none>>` goes through
    /// [`check_context`](crate::check_context): trans→raw translation,
    /// then a write to `<selinuxfs>/context`. Each unique context is
    /// checked once per load. Applies to text, v5/v6 `file_contexts.bin`
    /// and `.bin.ra` input alike.
    ///
    /// `build()` then fails with
    /// - [`Error::InvalidSpecContext`] when the policy rejects a context;
    /// - the [`Selinux::as_self`](crate::Selinux::as_self) error when
    ///   SELinux is not enabled and any spec carries a real context —
    ///   libselinux fails the same way (`ENOENT`).
    pub fn validate(mut self, on: bool) -> Self {
        self.validate = on;
        self
    }

    /// Validate with `check` instead of the kernel, and keep the
    /// context it gives; implies [`validate(true)`](Self::validate).
    /// libselinux's `SELINUX_CB_VALIDATE` callback, which setfiles sets
    /// to check against a policy file (`-c`) or to canonicalize
    /// ([`canonicalize_spec_context`]).
    ///
    /// `check` gets each context other than `<<none>>` in its raw form,
    /// once per distinct context and load, and is taken to give the same
    /// answer for the same context. [`ContextValidation::Invalid`] fails
    /// the load with [`Error::InvalidSpecContext`]; an `Err` fails it
    /// with that error. Unlike libselinux's callback, which is global to
    /// the process, `check` applies to this load only.
    ///
    /// ```no_run
    /// use rsguard::{ContextValidation, LabelFile};
    ///
    /// // Refuse a type the target policy lacks.
    /// let label = LabelFile::builder()
    ///     .path("/mnt/image/etc/selinux/targeted/contexts/files/file_contexts")
    ///     .validate_with(|ctx| {
    ///         Ok(if ctx.contains(":unknown_t:") {
    ///             ContextValidation::Invalid
    ///         } else {
    ///             ContextValidation::Valid
    ///         })
    ///     })
    ///     .build()?;
    /// # Ok::<(), rsguard::Error>(())
    /// ```
    pub fn validate_with<F>(mut self, check: F) -> Self
    where
        F: Fn(&str) -> Result<ContextValidation> + Send + Sync + 'static,
    {
        self.validate = true;
        self.validator = Some(Validator(Arc::new(check)));
        self
    }

    /// Drive the load. Errors from a missing or malformed
    /// `file_contexts` propagate as [`Error::Io`] /
    /// [`Error::InvalidData`].
    pub fn build(self) -> Result<LabelFile> {
        LabelFile::load(
            self.paths,
            self.policy_root.as_ref(),
            self.subset,
            self.base_only,
            self.validate.then_some(self.validator),
        )
    }

    /// Load the specs from `data` instead of from a file. `data` is read
    /// as text, v5 or v6 `file_contexts.bin` by the same magic check a
    /// file load uses; a `.bin.ra` archive is not accepted.
    ///
    /// [`subset`](Self::subset) and [`validate`](Self::validate) apply.
    /// [`path`](Self::path) and [`base_only`](Self::base_only) do not:
    /// there is no base path to look for overlays or `subs` files next
    /// to. The result's [`LabelFile::paths`] is empty, and its digest is
    /// the SHA-1 of `data` with an empty spec-file list. Messages about
    /// the input name it `<memory>`; see
    /// [`build_from_bytes_named`](Self::build_from_bytes_named).
    pub fn build_from_bytes(self, data: &[u8]) -> Result<LabelFile> {
        self.build_from_bytes_named(data, MEMORY_SOURCE)
    }

    /// [`build_from_bytes`](Self::build_from_bytes), with `name` in place
    /// of `<memory>` in the warnings and errors the load reports (a
    /// dropped spec, a parse error, a duplicate spec), so they point at
    /// the file `data` was read from. `name` is not opened, and
    /// [`LabelFile::paths`] stays empty.
    pub fn build_from_bytes_named<P: AsRef<Path>>(self, data: &[u8], name: P) -> Result<LabelFile> {
        LabelFile::load_bytes(
            data,
            name.as_ref(),
            self.subset,
            self.validate.then_some(self.validator),
        )
    }
}

/// Outcome of [`LabelFile::try_load_bin_ra`].
enum BinRaLoad {
    /// Archive grafted; the input is fully loaded.
    Loaded,
    /// No archive next to the input; continue with `.bin` / text.
    Absent,
    /// Archive present but unusable (stale stamp, version mismatch,
    /// corrupt). The caller logs the error and continues with `.bin` /
    /// text.
    Unusable(Error),
}

/// One parsed `file_contexts` line, plus the source position needed to
/// report and validate it. Bundled into a struct so [`LabelFile::insert_spec`]
/// takes a single argument rather than a long positional list. `prefix`,
/// `path`, and `inputno` are constant across a `process_text` run; the rest
/// vary per line.
struct SpecEntry<'a> {
    prefix: Option<&'a str>,
    regex_str: &'a str,
    file_kind: FileKind,
    context: &'a str,
    path: &'a Path,
    inputno: u8,
    lineno: usize,
}

impl LabelFile {
    /// Open the distribution-default `file_contexts` (equivalent to
    /// `LabelFile::builder().build()`). On Android this loads every
    /// partition's file with `base_only`, as
    /// `selinux_android_file_context_handle` does.
    pub fn open_default() -> Result<Self> {
        let builder = Self::builder();
        #[cfg(target_os = "android")]
        let builder = builder.base_only(true);
        builder.build()
    }

    /// Open a specific `file_contexts` file (equivalent to
    /// `LabelFile::builder().path(p).build()`).
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::builder().path(path).build()
    }

    /// Load `file_contexts` specs from memory (equivalent to
    /// `LabelFile::builder().build_from_bytes(data)`). See
    /// [`LabelFileBuilder::build_from_bytes`].
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        Self::builder().build_from_bytes(data)
    }

    /// Start building a [`LabelFile`].
    pub fn builder() -> LabelFileBuilder {
        LabelFileBuilder::default()
    }

    /// A `LabelFile` with no specs loaded yet. `validation` is `None`
    /// for a load without validation, and holds the check otherwise
    /// (`None` inside for the kernel's).
    fn empty(
        paths: Vec<PathBuf>,
        dist_subs: SubsTable,
        subs: SubsTable,
        validation: Option<Option<Validator>>,
    ) -> Self {
        Self {
            paths,
            dist_subs,
            subs,
            root: SpecNode::default(),
            num_specs: 0,
            dropped_specs: 0,
            subset: false,
            validating: validation.is_some(),
            validator: validation.flatten(),
            validated_contexts: HashMap::new(),
            digest: Digest::default(),
            flat_spec_order: OnceLock::new(),
            stemless_nodes_v3_7: OnceLock::new(),
            substitution_digests: Default::default(),
            grafted_archives: 0,
            mmap_regions: Vec::new(),
        }
    }

    /// The `grafted_archives` field.
    pub(crate) fn grafted_archives(&self) -> usize {
        self.grafted_archives
    }

    /// Drop what only the load needed.
    fn end_validation(&mut self) {
        self.validator = None;
        self.validated_contexts = HashMap::new();
    }

    fn load_bytes(
        data: &[u8],
        name: &Path,
        subset: Option<String>,
        validation: Option<Option<Validator>>,
    ) -> Result<Self> {
        let mut thiz = Self::empty(Vec::new(), SubsTable::new(), SubsTable::new(), validation);
        thiz.subset = subset.is_some();
        thiz.parse_buffer(data, subset.as_deref(), name, 0)?;
        if thiz.validating {
            thiz.check_no_duplicate_specs(true, |_| name)?;
        }
        thiz.digest.update(data);
        thiz.digest.finalize();
        thiz.end_validation();
        Ok(thiz)
    }

    fn load(
        paths: Vec<PathBuf>,
        policy_root: Option<&crate::PolicyRoot>,
        subset: Option<String>,
        baseonly: bool,
        validation: Option<Option<Validator>>,
    ) -> Result<Self> {
        let validating = validation.is_some();
        if paths.len() > MAX_SPEC_FILES {
            return Err(Error::invalid_data(
                "LabelFile: more than 254 file_contexts paths",
            ));
        }
        let prefix = subset;
        let mut digest = Digest::default();
        let Inputs {
            paths,
            overlays,
            dist_subs,
            subs,
        } = resolve_default_paths_and_subs(paths, policy_root, &mut digest)?;

        // `paths` moves onto `thiz` at the end; nothing reads
        // `thiz.paths` while loading.
        let mut thiz = Self::empty(Vec::new(), dist_subs, subs, validation);
        thiz.subset = prefix.is_some();

        // Base files, inputno 0..n in the given order, as libselinux
        // 3.12's `init` (one pass per SELABEL_OPT_PATH). Duplicates are
        // checked in validating mode only, before the overlays are added.
        // Linux follows 3.12 (1550c8aa): one check after every base file,
        // within each file, so a later file may restate a spec. Android
        // follows AOSP's libselinux: a check after each base file over
        // every spec loaded so far.
        for (inputno, path) in paths.iter().enumerate() {
            thiz.process_file(path, prefix.as_deref(), &mut digest, inputno as u8)?;
            #[cfg(target_os = "android")]
            if validating {
                thiz.check_no_duplicate_specs(false, |_| path)?;
            }
        }
        #[cfg(not(target_os = "android"))]
        if validating {
            thiz.check_no_duplicate_specs(true, |inputno| &paths[inputno])?;
        }

        // file_contexts.homedirs (inputno n) and file_contexts.local
        // (inputno n+1): next to the first given path, or found on their
        // own for the default input. Both are optional; their absence is
        // not an error. Later inputs outrank earlier ones, so local
        // overrides homedirs which overrides the base.
        if !baseonly {
            let n = paths.len() as u8;
            // A missing overlay is fine; a present but broken one fails
            // the load, as libselinux's `status && errno != ENOENT`.
            // `n + i` stays within `u8`: the check above keeps n ≤ 254.
            for (i, overlay) in (0u8..).zip(&overlays) {
                thiz.process_optional_file(overlay, &mut digest, n + i, prefix.as_deref())?;
            }
        }

        digest.finalize();
        thiz.digest = digest;
        thiz.end_validation();
        thiz.paths = paths;

        Ok(thiz)
    }

    /// Load the overlay `path` (`.homedirs`, `.local`). As libselinux's
    /// `status && errno != ENOENT`, the overlay is skipped when its load
    /// fails with `ENOENT`, which [`open_file`] gives when no candidate
    /// is there and none was refused (`stat` failing with `ENOENT`,
    /// `ENOTDIR` or `ELOOP`). A candidate this process may not read
    /// gives `EACCES` instead, which fails the load, as in libselinux
    /// 3.12. Errors from a present but broken overlay are propagated.
    fn process_optional_file(
        &mut self,
        path: &Path,
        digest: &mut Digest,
        inputno: u8,
        prefix: Option<&str>,
    ) -> Result<()> {
        match self.process_file(path, prefix, digest, inputno) {
            Err(e) if e.errno() == Some(rustix::io::Errno::NOENT) => Ok(()),
            other => other,
        }
    }

    fn process_file(
        &mut self,
        path: &Path,
        prefix: Option<&str>,
        digest: &mut Digest,
        inputno: u8,
    ) -> Result<()> {
        // Try `.bin.ra` first — rsguard's pure-Rust compiled cache.
        // Success here lets us skip both the libselinux `.bin` reader
        // and the text parse + regex compile pass.
        match self.try_load_bin_ra(path, prefix, digest, inputno)? {
            BinRaLoad::Loaded => return Ok(()),
            BinRaLoad::Absent => { /* not present; fall through */ }
            BinRaLoad::Unusable(e) => {
                // Present but unusable (stale stamp, bad blob, version
                // mismatch). Log so operators can diagnose a precompile
                // drift, but keep walking the chain.
                log::info!("fcontext_bin_ra fallback for {}: {}", path.display(), e);
            }
        }

        // Try the freshest of `<path>` and `<path>.bin` first; if it
        // fails, fall back to the oldest one — libselinux's retry for
        // file_contexts atomic-rename races.
        let mut last_err: Option<Error> = None;
        let (num_specs, dropped_specs) = (self.num_specs, self.dropped_specs);
        for &open_oldest in &[false, true] {
            if last_err.is_some() {
                // Undo what the failed attempt added, so only the
                // candidate that loads contributes specs. libselinux
                // keeps them; see `remove_input`.
                self.remove_input(inputno);
                (self.num_specs, self.dropped_specs) = (num_specs, dropped_specs);
            }
            let (file, resolved_path) = open_file(path, open_oldest)?;
            // Input that starts with the compiled magic, whatever its
            // name, is mapped; text is read into memory. libselinux maps
            // v6 the same way, refuses v5, and reads text through stdio.
            // A text file truncated in place during the load then reads
            // short instead of raising `SIGBUS` (see `Mmap`). `parse_buffer`
            // checks the magic again on the bytes it gets, so a file
            // rewritten between the two checks parses as what was read.
            let mapped;
            let read;
            let buf: &[u8] = match InputLayout::of_file(&file, &resolved_path)? {
                InputLayout::Text => {
                    read = read_all(&file, &resolved_path)?;
                    &read
                }
                InputLayout::V6 | InputLayout::V5 => {
                    // Sized from the opened file, not from the stat that
                    // chose it. A file emptied since the magic was read
                    // gives no mapping and parses as empty text.
                    mapped = Mmap::new(&file, &resolved_path)?;
                    mapped.as_ref().map_or(&[][..], Mmap::as_slice)
                }
            };
            let parse = self.parse_buffer(buf, prefix, resolved_path.as_path(), inputno);

            match parse {
                Ok(()) => {
                    digest.add_specific(buf, resolved_path.as_path());
                    return Ok(());
                }
                Err(e) => {
                    log::warn!("process_file failed: {}", e);
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.expect("loop runs at least once, so an error is recorded on failure"))
    }

    /// Drop every spec of input `inputno`, and the nodes left empty.
    ///
    /// Each `process_file` call is the only one that inserts with its
    /// input number (base files 0..n, overlays n and n+1), so this
    /// removes exactly what a failed attempt added. Nodes are created
    /// only to hold specs, so a node of another input is never emptied.
    ///
    /// libselinux's `process_file` does not undo a failed attempt before
    /// trying the other candidate; when that one loads, the handle also
    /// holds the specs read before the failure.
    fn remove_input(&mut self, inputno: u8) {
        fn prune(node: &mut SpecNode, inputno: usize) {
            node.literal_specs.retain(|s| s.inputno != inputno);
            node.regex_specs.retain(|s| s.inputno != inputno);
            for child in &mut node.children {
                prune(child, inputno);
            }
            node.children.retain(|c| {
                !(c.literal_specs.is_empty() && c.regex_specs.is_empty() && c.children.is_empty())
            });
        }
        prune(&mut self.root, inputno as usize);
    }

    /// Parse one input buffer as v6 `.bin`, v5 `.bin` or text and add
    /// its specs to the tree. `path` names the input in diagnostics.
    ///
    /// The layout is chosen by [`InputLayout::of`].
    fn parse_buffer(
        &mut self,
        buf: &[u8],
        prefix: Option<&str>,
        path: &Path,
        inputno: u8,
    ) -> Result<()> {
        match InputLayout::of(buf.first_chunk::<4>().copied()) {
            InputLayout::V6 => self.process_binary(buf, path, inputno),
            InputLayout::V5 => self.process_binary_v5(buf, path, inputno),
            InputLayout::Text => self.process_text(buf, prefix, path, inputno),
        }
    }

    /// Probe for a sibling `<path>.bin.ra` archive and graft it when
    /// usable. See [`BinRaLoad`] for the outcomes.
    ///
    /// `Err` is reserved for a validating load whose archive names a
    /// context the policy rejects (or that cannot be checked). The
    /// archive's stamp ties it to the text source, so falling back to the
    /// text would reach the same verdict — and when the archive is the
    /// only source there is nothing to fall back to.
    fn try_load_bin_ra(
        &mut self,
        path: &Path,
        prefix: Option<&str>,
        digest: &mut Digest,
        inputno: u8,
    ) -> Result<BinRaLoad> {
        use std::sync::Arc;

        let candidate = crate::fcontext_bin_ra::candidate_path(path);
        if !candidate.exists() {
            return Ok(BinRaLoad::Absent);
        }
        // A subset the text load refuses fails the archive load too.
        check_subset(prefix)?;
        // Compute the sibling text source's sha256 (if the text file
        // is missing, skip the stamp check — the archive might be the
        // *only* source).
        let want_sha = std::fs::read(path)
            .ok()
            .map(|b| crate::fcontext_bin_ra::sha256_of(&b));

        // mmap the archive instead of reading it into a heap buffer.
        // The two reasons that matters:
        //   1. The kernel fault-handles pages on demand — for the
        //      partial-match-driven walkers that visit only a slice
        //      of regex specs, untouched DFA blobs never page in.
        //   2. `read_mmap` parses without copying each DFA blob,
        //      and graft moves the borrowed Cow straight into the
        //      live `RegexSpec`. The 2 MB memcpy in the old `fs::read`
        //      + `to_vec()` chain disappears.
        let opened = (|| -> Result<_> {
            let file = std::fs::File::open(&candidate)
                .map_err(|e| Error::from_io_path("open .bin.ra", &candidate, e))?;
            let mmap = Mmap::new(&file, &candidate)?
                .ok_or_else(|| Error::invalid_data("fcontext_bin_ra: empty archive file"))?;
            let len = mmap.as_slice().len();
            let mmap = Arc::new(mmap);
            // SAFETY: the borrowed slices inside `archive` point into
            // `mmap.as_slice()`. The caller parks the mapping on `self`
            // before validating or grafting, so the borrows the graft
            // moves into `self.root` stay valid while the `Arc<Mmap>`
            // lives on `self.mmap_regions`. `LabelFile::root` is
            // declared above `mmap_regions`, so field-drop order
            // guarantees every borrow expires before the mapping is
            // torn down at LabelFile drop time. A graft that fails
            // partway pops the mapping early; that relies on the graft
            // leaving borrows only in this input's specs and in the
            // stems of nodes it created, all of which `remove_input`
            // deletes first (see the `Err` arm after `graft_bin_ra`).
            // See the `read_mmap` safety contract.
            let archive =
                unsafe { crate::fcontext_bin_ra::read_mmap(mmap.as_slice(), want_sha.as_ref())? };
            Ok((archive, mmap, len))
        })();
        let (mut archive, mmap, len) = match opened {
            Ok(v) => v,
            Err(e) => return Ok(BinRaLoad::Unusable(e)),
        };
        let node_count = archive.nodes.len();

        log::debug!(
            "fcontext_bin_ra: loaded {} ({} nodes, {} bytes mmapped)",
            candidate.display(),
            node_count,
            len
        );

        // Park the mapping on self BEFORE validation and graft so any
        // early return leaves no dangling borrows. See the safety
        // comment above for the full invariant.
        self.mmap_regions.push(mmap);

        // The nodes the subset keeps, decided once for the check and the
        // graft below.
        let keep = match subset_keep(&archive.nodes, prefix) {
            Ok(keep) => keep,
            Err(e) => {
                // Drop the archive's borrows before the mapping.
                drop(archive);
                self.mmap_regions.pop();
                return Ok(BinRaLoad::Unusable(e));
            }
        };

        // Validate before grafting so a rejected archive adds no specs
        // to the tree. Each distinct context is checked once, and the
        // message names the archive but no line. A spec the subset
        // leaves out is not checked, as in a text load.
        if self.validating {
            for (node, _) in archive.nodes.iter_mut().zip(&keep).filter(|(_, &k)| k) {
                let contexts = node
                    .literal_specs
                    .iter_mut()
                    .map(|s| &mut s.ctx_raw)
                    .chain(node.regex_specs.iter_mut().map(|s| &mut s.ctx_raw));
                for ctx in contexts {
                    if let Some(replaced) = validate_context(
                        &mut self.validated_contexts,
                        self.validator.as_ref(),
                        ctx,
                        &candidate,
                        None,
                    )? {
                        *ctx = std::borrow::Cow::Owned(replaced);
                    }
                }
            }
        }

        let num_specs = self.num_specs;
        match self.graft_bin_ra(archive, &keep, inputno) {
            Ok(()) => {
                // Mix the .bin.ra bytes into the load digest only once
                // grafted, so a downstream restorecon partial-match
                // digest lists the source the specs came from and not
                // an archive the load fell back from.
                let mapped = self.mmap_regions.last().expect("pushed above");
                digest.add_specific(mapped.as_slice(), &candidate);
                self.grafted_archives += 1;
                Ok(BinRaLoad::Loaded)
            }
            Err(e) => {
                // The graft can fail after it inserted the specs of
                // earlier nodes (a later spec's file kind is out of
                // range; `read_mmap` does not check it). Take them out
                // before the caller parses the text with the same input
                // number, or both sets would be in the tree. With them
                // gone nothing borrows from the mapping, so it is
                // unmapped too: the archive was dropped in
                // `graft_bin_ra`, and every node the graft created (its
                // stem borrowed from the mapping) held only this input's
                // specs or such nodes, so `remove_input` pruned it.
                self.remove_input(inputno);
                self.num_specs = num_specs;
                self.mmap_regions.pop();
                Ok(BinRaLoad::Unusable(e))
            }
        }
    }

    /// Graft an [`crate::fcontext_bin_ra::RaArchive`] into the live
    /// spec tree. Walks `archive.nodes` in pre-order (writer
    /// guarantees parent appears before child).
    ///
    /// Only the nodes `keep` marks ([`subset_keep`]) are grafted.
    fn graft_bin_ra(
        &mut self,
        archive: crate::fcontext_bin_ra::RaArchive,
        keep: &[bool],
        inputno: u8,
    ) -> Result<()> {
        use crate::fcontext_bin_ra::DfaKind;

        let dfa_kind_runtime = match archive.dfa_kind {
            DfaKind::Dense => DfaBytesKind::Dense,
            DfaKind::Sparse => DfaBytesKind::Sparse,
        };

        // The live path of each archive node, `None` for one the subset
        // leaves out.
        let mut live_paths: Vec<Option<Vec<usize>>> = Vec::with_capacity(archive.nodes.len());

        for (i, node) in archive.nodes.into_iter().enumerate() {
            let crate::fcontext_bin_ra::RaNode {
                parent,
                stem,
                literal_specs,
                regex_specs,
            } = node;

            if !keep.get(i).copied().unwrap_or(false) {
                live_paths.push(None);
                continue;
            }
            // A kept node's parent is kept too (see `subset_keep`).
            let parent_path = match parent {
                None => Vec::new(),
                Some(p) => live_paths
                    .get(p as usize)
                    .cloned()
                    .flatten()
                    .ok_or_else(|| Error::invalid_data("bin_ra: dangling parent"))?,
            };
            let is_root = i == 0 && parent.is_none();

            let live_path = if is_root {
                Vec::new()
            } else {
                let mut cursor = &mut self.root;
                for &idx in &parent_path {
                    cursor = &mut cursor.children[idx];
                }
                let child_idx = match cursor.children.iter().position(|c| c.stem == stem) {
                    Some(i) => i,
                    None => {
                        cursor.children.push(SpecNode {
                            stem,
                            ..Default::default()
                        });
                        cursor.children.len() - 1
                    }
                };
                let mut p = parent_path;
                p.push(child_idx);
                p
            };

            let mut live = &mut self.root;
            for &idx in &live_path {
                live = &mut live.children[idx];
            }

            live.literal_specs.reserve(literal_specs.len());
            for lit in literal_specs {
                let lookup_rec = SelabelLookupRec {
                    ctx_raw: lit.ctx_raw,
                    lineno: lit.lineno as usize,
                    ..Default::default()
                };
                let prefix_len = lit.literal_match.len();
                live.literal_specs.push(LiteralSpec {
                    regex_str: lit.regex_str,
                    literal_match: lit.literal_match,
                    lineno: lit.lineno as usize,
                    prefix_len,
                    inputno: inputno as usize,
                    file_kind: FileKind::try_from(lit.file_kind)?,
                    lookup_rec,
                });
                self.num_specs += 1;
            }
            live.regex_specs.reserve(regex_specs.len());
            for rx in regex_specs {
                // Move the precompiled DFA bytes into the spec but
                // defer deserialization until first lookup. Patterns
                // that get filtered out by `partial_match` (the common
                // case in restorecon-style walkers) never pay the
                // deserialize at all. This keeps archive cold-load on
                // par with text cold-load.
                let lookup_rec = SelabelLookupRec {
                    ctx_raw: rx.ctx_raw,
                    lineno: rx.lineno as usize,
                    ctx_trans: None,
                };
                live.regex_specs.push(RegexSpec {
                    regex_str: rx.regex_str,
                    regex: OnceLock::new(),
                    dfa_bytes: Some(rx.dfa_bytes),
                    dfa_kind: dfa_kind_runtime,
                    prefix_len: rx.prefix_len as usize,
                    file_kind: FileKind::try_from(rx.file_kind)?,
                    inputno: inputno as usize,
                    lineno: rx.lineno as usize,
                    lookup_rec,
                });
                self.num_specs += 1;
            }

            live_paths.push(Some(live_path));
        }
        Ok(())
    }

    fn process_text(
        &mut self,
        buf: &[u8],
        prefix: Option<&str>,
        path: &Path,
        inputno: u8,
    ) -> Result<()> {
        check_subset(prefix)?;

        for (idx, line) in buf.split(|&b| b == b'\n').enumerate() {
            let lineno = idx + 1; // 1-based for diagnostics
            let Some(entries) = spec_fields(line).map_err(|e| {
                log::error!("{}: line {lineno} error due to: {e}", path.display());
                Error::invalid_data("process_text: invalid UTF-8 in a spec field.")
            })?
            else {
                continue;
            };

            if entries.len() < 2 {
                return Err(Error::invalid_data(
                    "process_text: not enough entries in line.",
                ));
            }

            let (file_kind, context) = if entries.len() == 2 {
                (FileKind::All, entries[1])
            } else {
                // An unknown file kind fails the whole load, as in
                // libselinux's `process_line` and AOSP's.
                let Some(file_kind) = FileKind::from_mode_str(entries[1]) else {
                    log::error!(
                        "{}: line {lineno} has invalid file type {}",
                        path.display(),
                        entries[1]
                    );
                    return Err(Error::invalid_data("process_text: invalid file kind."));
                };
                (file_kind, entries[2])
            };

            self.insert_spec(SpecEntry {
                prefix,
                regex_str: entries[0],
                file_kind,
                context,
                path,
                inputno,
                lineno,
            })?;
        }
        Ok(())
    }

    fn insert_spec(&mut self, spec: SpecEntry<'_>) -> Result<()> {
        let SpecEntry {
            prefix,
            regex_str,
            file_kind,
            context,
            path,
            inputno,
            lineno,
        } = spec;
        if self.num_specs >= u32::MAX as usize {
            return Err(Error::overflow());
        }
        // libselinux's `read_spec_entry` rejects a field of `UINT16_MAX`
        // bytes or more. The asserts on `prefix_len` and stem lengths
        // below rely on it. v5 specs come here too, with lengths read
        // from the file.
        if regex_str.len() >= u16::MAX as usize || context.len() >= u16::MAX as usize {
            log::warn!(
                "insert_spec: spec entry too long at {} line {}",
                path.display(),
                lineno
            );
            return Err(Error::invalid_data("insert_spec: spec entry too long."));
        }

        let (prefix_len, has_meta) = regex_has_meta_chars(regex_str, path, lineno);

        assert!(prefix_len < u16::MAX as usize);

        if has_meta {
            // Preflight: if the PCRE-to-Rust translator rejects the
            // pattern up front, we cannot build a DFA for it. Rather
            // than later emit a silent never-match DFA at lookup time
            // (which left specs invisibly dropped), drop the spec
            // here, bump the dropped_specs counter, and surface as a
            // hard error in validating mode.
            if let Err(e) = regex_compat::compat_translate(regex_str, path, lineno) {
                log::warn!(
                    "process_text: regex_compat rejected {:?} at {}:{}: {} \
                     (spec dropped — files matching this pattern will not be labeled)",
                    regex_str,
                    path.display(),
                    lineno,
                    e,
                );
                self.dropped_specs += 1;
                if self.validating {
                    return Err(Error::invalid_data(
                        "process_text: regex_compat rejected pattern in validating mode",
                    ));
                }
                return Ok(());
            }

            let mut node = &mut self.root;
            let mut p = 0;
            let mut depth = 0;

            while depth < SPEC_NODE_MAX_DEPTH {
                // Only file-context patterns that are absolute paths
                // decompose into stems. Requiring a leading '/' also keeps
                // the byte slicing below char-boundary-safe: after this
                // guard `p + 1` always sits just past an ASCII '/', so
                // `regex_str[p + 1..]` never splits a multi-byte UTF-8
                // sequence (which would panic on a non-ASCII pattern).
                if !regex_str.starts_with('/') {
                    break;
                }

                let q = if let Some(q) = regex_str[p + 1..].find('/') {
                    q + p + 1
                } else {
                    break;
                };

                let regex_stem_len = q - p - 1;
                // Double quote the stem.
                if regex_stem_len == 0 {
                    p = q;
                    continue;
                }

                let Some(stem) =
                    regex_simplify(&regex_str[p + 1..p + 1 + regex_stem_len], path, lineno)
                else {
                    break;
                };

                if depth == 0 && prefix.is_some_and(|p| p[1..] != stem) {
                    return Ok(());
                }

                node = match node.children.iter().position(|c| c.stem == stem) {
                    Some(i) => &mut node.children[i],
                    None => {
                        node.children.push(SpecNode {
                            stem: std::borrow::Cow::Owned(stem),
                            ..Default::default()
                        });
                        node.children.last_mut().expect("Just pushed a new node.")
                    }
                };

                p += regex_stem_len + 1; // +1 for the '/' character
                depth += 1;
            }

            node.regex_specs.push(RegexSpec {
                regex_str: std::borrow::Cow::Owned(regex_str.to_owned()),
                prefix_len,
                file_kind,
                inputno: inputno as usize,
                lineno,
                lookup_rec: SelabelLookupRec {
                    ctx_raw: std::borrow::Cow::Owned(context.to_owned()),
                    ctx_trans: None,
                    lineno,
                },
                regex: OnceLock::new(),
                dfa_bytes: None,
                dfa_kind: DfaBytesKind::default(),
            });

            self.num_specs += 1;

            if self.validating {
                let regex_specs = node
                    .regex_specs
                    .last_mut()
                    .expect("Just pushed a new regex spec.");

                regex_specs.regex().map_err(|e| {
                    log::error!(
                        "process_text: regex compilation failed for {}: {}",
                        regex_str,
                        e
                    );
                    Error::invalid_data("process_text: regex compilation failed.")
                })?;

                // Same order as libselinux's insert_spec: regex first,
                // then the context.
                if let Some(replaced) = validate_context(
                    &mut self.validated_contexts,
                    self.validator.as_ref(),
                    context,
                    path,
                    Some(lineno),
                )? {
                    regex_specs.lookup_rec.ctx_raw = std::borrow::Cow::Owned(replaced);
                }
            }
        } else {
            let mut node = &mut self.root;
            let mut p = 0;
            let mut depth = 0;

            let Some(literal_regex) = regex_simplify(regex_str, path, lineno) else {
                log::warn!(
                    "process_text: regex_simplify failed for {}: {} at line {}",
                    regex_str,
                    path.display(),
                    lineno
                );
                return Err(Error::invalid_data("process_text: regex_simplify failed."));
            };

            while depth < SPEC_NODE_MAX_DEPTH {
                if !literal_regex.starts_with('/') {
                    break;
                }

                let Some(q) = literal_regex[p + 1..].find('/').map(|q| q + p + 1) else {
                    break;
                };

                let length = q - p - 1;
                // Double quote the stem.
                if length == 0 {
                    p = q;
                    continue;
                }

                assert!(length < u16::MAX as usize);

                let stem = &literal_regex[p + 1..p + 1 + length];

                if depth == 0 && prefix.is_some_and(|prefix| &prefix[1..] != stem) {
                    return Ok(());
                }

                node = match node.children.iter().position(|c| c.stem == stem) {
                    Some(i) => &mut node.children[i],
                    None => {
                        node.children.push(SpecNode {
                            stem: std::borrow::Cow::Owned(stem.to_owned()),
                            ..Default::default()
                        });
                        node.children.last_mut().expect("Just pushed a new node.")
                    }
                };

                p = q; // +1 for the '/' character
                depth += 1;
            }

            // Now that `regex_has_meta_chars` counts bytes, `prefix_len`
            // equals the byte length of the de-escaped literal. Keep this
            // as a debug-only check: a mismatch would be an internal logic
            // error, but it must never crash a release build parsing a
            // (possibly untrusted) file_contexts file.
            debug_assert!(prefix_len == literal_regex.len());

            node.literal_specs.push(LiteralSpec {
                regex_str: std::borrow::Cow::Owned(regex_str.to_owned()),
                literal_match: std::borrow::Cow::Owned(literal_regex),
                prefix_len,
                lineno,
                file_kind,
                inputno: inputno as usize,
                lookup_rec: SelabelLookupRec {
                    ctx_raw: std::borrow::Cow::Owned(context.to_owned()),
                    ctx_trans: None,
                    lineno,
                },
            });

            self.num_specs += 1;

            if self.validating {
                if let Some(replaced) = validate_context(
                    &mut self.validated_contexts,
                    self.validator.as_ref(),
                    context,
                    path,
                    Some(lineno),
                )? {
                    let spec = node.literal_specs.last_mut().expect("Just pushed a spec.");
                    spec.lookup_rec.ctx_raw = std::borrow::Cow::Owned(replaced);
                }
            }
        }

        Ok(())
    }

    /// Fail with [`Error::DuplicateSpec`] if two loaded specs share a
    /// pattern and their file kinds overlap. Port of libselinux's
    /// `nodups_spec_node`.
    ///
    /// Duplicate rules:
    /// - literal specs: same `literal_match`;
    /// - regex specs: same `regex_str` (and therefore `prefix_len`);
    /// - and in both cases the kinds are equal or either is `All`.
    ///
    /// libselinux sorts each node and compares neighbours. Sorting puts
    /// equal kinds together and `All` last within a pattern, so a
    /// duplicate pair exists exactly when a neighbouring one does; a hash
    /// lookup per spec gives the same verdict without sorting. Equal
    /// patterns always land in the same node, so checking per pattern
    /// rather than per node changes nothing. Which pair is reported can
    /// differ from libselinux.
    ///
    /// With `per_input`, only specs of the same input count, as in
    /// libselinux 3.12 (1550c8aa), where a later file may restate what an
    /// earlier one says. Without it every pair counts, as AOSP's
    /// libselinux checks after each file. The error names
    /// `input_path(inputno)` for the input of the pair's earlier spec.
    fn check_no_duplicate_specs<'p>(
        &self,
        per_input: bool,
        input_path: impl Fn(usize) -> &'p Path,
    ) -> Result<()> {
        use std::collections::HashMap;

        /// A spec as the check sees it: pattern, input, kind, context.
        type Spec<'a> = (&'a str, usize, FileKind, &'a str);
        /// The first pair: pattern, the earlier spec's input, kind and
        /// context, and the later spec's context.
        type Pair<'a> = (&'a str, usize, FileKind, &'a str, &'a str);
        /// Specs seen so far by (pattern, scope): input, kind, context.
        type Seen<'a> = HashMap<(&'a str, usize), Vec<(usize, FileKind, &'a str)>>;

        fn first_duplicate<'a>(
            per_input: bool,
            specs: impl Iterator<Item = Spec<'a>>,
        ) -> Option<Pair<'a>> {
            let mut seen = Seen::new();
            for (pattern, inputno, kind, ctx) in specs {
                let scope = if per_input { inputno } else { 0 };
                let earlier = seen.entry((pattern, scope)).or_default();
                if let Some(&(i, k, c)) = earlier
                    .iter()
                    .find(|(_, k, _)| *k == kind || *k == FileKind::All || kind == FileKind::All)
                {
                    return Some((pattern, i, k, c, ctx));
                }
                earlier.push((inputno, kind, ctx));
            }
            None
        }

        fn walk<'a>(node: &'a SpecNode, out: &mut Vec<&'a SpecNode>) {
            out.push(node);
            for child in &node.children {
                walk(child, out);
            }
        }
        let mut nodes = Vec::new();
        walk(&self.root, &mut nodes);

        let literals = nodes.iter().flat_map(|n| &n.literal_specs).map(|s| {
            (
                s.literal_match.as_ref(),
                s.inputno,
                s.file_kind,
                s.lookup_rec.ctx_raw.as_ref(),
            )
        });
        let regexes = nodes.iter().flat_map(|n| &n.regex_specs).map(|s| {
            (
                s.regex_str.as_ref(),
                s.inputno,
                s.file_kind,
                s.lookup_rec.ctx_raw.as_ref(),
            )
        });
        // Checked separately: a literal and a regex never duplicate
        // each other, even when the strings coincide.
        let dup =
            first_duplicate(per_input, literals).or_else(|| first_duplicate(per_input, regexes));

        match dup {
            None => Ok(()),
            Some((spec, inputno, file_kind, first, second)) => {
                let err = Error::DuplicateSpec {
                    path: input_path(inputno).to_owned(),
                    spec: spec.to_owned(),
                    file_kind,
                    first: first.to_owned(),
                    second: second.to_owned(),
                };
                log::error!("{err}");
                Err(err)
            }
        }
    }

    fn process_binary(&mut self, buf: &[u8], path: &Path, inputno: u8) -> Result<()> {
        log::debug!("process_binary: loading {}", path.display());
        let mut root = crate::fcontext_bin::parse(buf)?;
        // Drop PCRE2-only regexes first, so, as in a text load, a
        // validating load fails on them before checking their contexts.
        self.drop_unsupported_bin_regexes(&mut root, path)?;
        // Validate before grafting so a rejected file adds no specs to
        // the tree. libselinux checks each entry of the v6 context
        // array once (`load_mmap_ctxarray`); `validate_context`
        // deduplicates to the same effect. v6 records no line numbers
        // for literal specs, so none is reported.
        if self.validating {
            self.validate_bin_node(&mut root, path)?;
        }
        // The binary file gives us a fully-formed spec tree. Graft it
        // into the live tree; each regex is compiled from its pattern
        // on first lookup, as for text-loaded specs, except that a
        // validating load compiles them all now and fails on one that
        // does not compile, as a validating text load does.
        self.graft_binary_root(&root, inputno)?;
        if self.validating {
            Self::compile_input_regexes(&self.root, inputno)?;
        }
        Ok(())
    }

    /// Build the DFA of every regex spec of input `inputno` under
    /// `node`, failing on the first that cannot be built.
    fn compile_input_regexes(node: &SpecNode, inputno: u8) -> Result<()> {
        for spec in &node.regex_specs {
            if spec.inputno == inputno as usize {
                spec.regex().map_err(|e| {
                    log::error!(
                        "process_binary: regex compilation failed for {}: {}",
                        spec.regex_str,
                        e
                    );
                    Error::invalid_data("process_binary: regex compilation failed.")
                })?;
            }
        }
        for child in &node.children {
            Self::compile_input_regexes(child, inputno)?;
        }
        Ok(())
    }

    /// Drop the regex specs of `node` and its descendants that use a
    /// PCRE2-only feature, as [`insert_spec`](Self::insert_spec) does
    /// for text: each is counted in `dropped_specs`, and a validating
    /// load fails.
    fn drop_unsupported_bin_regexes(
        &mut self,
        node: &mut crate::fcontext_bin::BinNode,
        path: &Path,
    ) -> Result<()> {
        let mut rejected = None;
        node.regex_specs.retain(|spec| {
            match regex_compat::compat_translate(&spec.regex_str, path, spec.lineno as usize) {
                Ok(_) => true,
                Err(e) => {
                    log::warn!(
                        "process_binary: regex_compat rejected {:?} in {}: {} \
                         (spec dropped — files matching this pattern will not be labeled)",
                        spec.regex_str,
                        path.display(),
                        e,
                    );
                    rejected.get_or_insert(e);
                    self.dropped_specs += 1;
                    false
                }
            }
        });
        if rejected.is_some() && self.validating {
            return Err(Error::invalid_data(
                "process_binary: regex_compat rejected pattern in validating mode",
            ));
        }
        for child in &mut node.children {
            self.drop_unsupported_bin_regexes(child, path)?;
        }
        Ok(())
    }

    /// Run [`validate_context`] on every spec context in `node` and its
    /// descendants, replacing those the check replaces.
    fn validate_bin_node(
        &mut self,
        node: &mut crate::fcontext_bin::BinNode,
        path: &Path,
    ) -> Result<()> {
        let contexts = node
            .literal_specs
            .iter_mut()
            .map(|s| &mut s.ctx_raw)
            .chain(node.regex_specs.iter_mut().map(|s| &mut s.ctx_raw));
        for ctx in contexts {
            if let Some(replaced) = validate_context(
                &mut self.validated_contexts,
                self.validator.as_ref(),
                ctx,
                path,
                None,
            )? {
                *ctx = replaced;
            }
        }
        for child in &mut node.children {
            self.validate_bin_node(child, path)?;
        }
        Ok(())
    }

    /// Load a v5 (flat, little-endian) compiled `file_contexts.bin`.
    ///
    /// Unlike v6, v5 has no spec tree: it is a flat array of specs whose
    /// `regex_str` is the full anchored pattern. We feed each through the
    /// same [`insert_spec`](Self::insert_spec) builder the text path
    /// uses, so regex compilation, byte-counted prefix length, file-kind
    /// `covers()` and stem-tree placement are all identical. The only v5
    /// specific bit is the kind: v5 stores raw `S_IFMT` mode bits, mapped
    /// via [`FileKind::from_mode`] (v6 stores a `file_kind` enum byte).
    fn process_binary_v5(&mut self, buf: &[u8], path: &Path, inputno: u8) -> Result<()> {
        log::debug!("process_binary_v5: loading {}", path.display());
        let specs = crate::fcontext_bin_v5::parse(buf)?;
        for (idx, spec) in specs.into_iter().enumerate() {
            self.insert_spec(SpecEntry {
                prefix: None,
                regex_str: &spec.regex_str,
                file_kind: FileKind::from_mode(spec.mode),
                context: &spec.ctx_raw,
                path,
                // The v5 spec array is in file order. Among regexes the
                // later spec wins (libselinux's reverse-order scan), so
                // each spec needs a strictly increasing lineno — a flat 0
                // would let an earlier rule (e.g. `/usr/.*` usr_t) shadow
                // a later one (`/usr/(.*/)?bin(/.*)?` bin_t). v5 stores no
                // per-spec line number, so the 1-based array index is the
                // order key.
                inputno,
                lineno: idx + 1,
            })?;
        }
        Ok(())
    }

    /// Walk a `BinNode` tree starting at the root and merge each spec
    /// into `self.root`. Children with matching stems are folded into
    /// the existing subtree so a base + local binary pair end up with
    /// a single tree (same invariant the text path maintains).
    fn graft_binary_root(
        &mut self,
        bin_root: &crate::fcontext_bin::BinNode,
        inputno: u8,
    ) -> Result<()> {
        // SAFETY-of-correctness note: we use raw indices into
        // `self.root` instead of holding a `&mut SpecNode` across
        // recursive descent because Rust's borrow checker would
        // otherwise reject re-borrows when locating an existing child.
        Self::graft_into(&mut self.root, bin_root, inputno, &mut self.num_specs)
    }

    fn graft_into(
        node: &mut SpecNode,
        bin: &crate::fcontext_bin::BinNode,
        inputno: u8,
        num_specs: &mut usize,
    ) -> Result<()> {
        for lit in &bin.literal_specs {
            node.literal_specs.push(LiteralSpec {
                regex_str: std::borrow::Cow::Owned(lit.regex_str.clone()),
                literal_match: std::borrow::Cow::Owned(lit.literal_match.clone()),
                lineno: 0,
                prefix_len: lit.literal_match.len(),
                inputno: inputno as usize,
                file_kind: FileKind::try_from(lit.file_kind)?,
                lookup_rec: SelabelLookupRec {
                    ctx_raw: std::borrow::Cow::Owned(lit.ctx_raw.clone()),
                    ctx_trans: None,
                    lineno: 0,
                },
            });
            *num_specs += 1;
        }
        for rspec in &bin.regex_specs {
            node.regex_specs.push(RegexSpec {
                regex_str: std::borrow::Cow::Owned(rspec.regex_str.clone()),
                prefix_len: rspec.prefix_len as usize,
                file_kind: FileKind::try_from(rspec.file_kind)?,
                inputno: inputno as usize,
                lineno: rspec.lineno as usize,
                lookup_rec: SelabelLookupRec {
                    ctx_raw: std::borrow::Cow::Owned(rspec.ctx_raw.clone()),
                    lineno: rspec.lineno as usize,
                    ..Default::default()
                },
                ..Default::default()
            });
            *num_specs += 1;
        }
        for child in &bin.children {
            let idx = match node
                .children
                .iter()
                .position(|c| c.stem.as_ref() == child.stem)
            {
                Some(i) => i,
                None => {
                    node.children.push(SpecNode {
                        stem: std::borrow::Cow::Owned(child.stem.clone()),
                        ..Default::default()
                    });
                    node.children.len() - 1
                }
            };
            Self::graft_into(&mut node.children[idx], child, inputno, num_specs)?;
        }
        Ok(())
    }
}

impl LabelFile {
    /// Apply the loaded `subs` / `subs_dist` aliases to `key`: the first
    /// entry that applies ([`Sub::matched_len`]) replaces the start of
    /// the key with its destination.
    ///
    /// As libselinux's `selabel_sub_key`: `subs` is applied first, then
    /// `subs_dist` to that result (or to the key when `subs` has no
    /// match). Within a table the first matching entry wins; see
    /// `parse_subs` for the order. A `/` destination does not double
    /// the slash that follows the source.
    fn apply_subs<'a>(&self, key: &'a [u8]) -> Cow<'a, [u8]> {
        fn try_one(key: &[u8], table: &[Sub]) -> Option<Vec<u8>> {
            table
                .iter()
                .find_map(|sub| sub.matched_len(key).map(|len| sub.replace(key, len)))
        }

        match try_one(key, &self.subs) {
            Some(swapped) => match try_one(&swapped, &self.dist_subs) {
                Some(again) => Cow::Owned(again),
                None => Cow::Owned(swapped),
            },
            None => try_one(key, &self.dist_subs).map_or(Cow::Borrowed(key), Cow::Owned),
        }
    }

    /// Collapse consecutive `/` runs and strip a single trailing `/`
    /// (for keys longer than `"/"`). Matches libselinux's
    /// `lookup_all` preamble (label_file.c:2028-2064). Required so
    /// lookups against `/etc//passwd` or `/etc/passwd/` resolve the
    /// same as against `/etc/passwd`.
    fn normalize_key(key: &[u8]) -> Cow<'_, [u8]> {
        let has_double = key.windows(2).any(|w| w == b"//");
        let has_trailing = key.len() > 1 && key.ends_with(b"/");
        if !has_double && !has_trailing {
            return Cow::Borrowed(key);
        }
        let mut out = Vec::with_capacity(key.len());
        let mut prev_slash = false;
        for &b in key {
            if b == b'/' {
                if !prev_slash {
                    out.push(b'/');
                }
                prev_slash = true;
            } else {
                out.push(b);
                prev_slash = false;
            }
        }
        if out.len() > 1 && out.ends_with(b"/") {
            out.pop();
        }
        Cow::Owned(out)
    }

    /// `normalize_key` followed by `apply_subs` — the key every lookup
    /// entry point matches against.
    fn prepare_key<'a>(&self, key: &'a [u8]) -> Cow<'a, [u8]> {
        match Self::normalize_key(key) {
            Cow::Borrowed(k) => self.apply_subs(k),
            Cow::Owned(k) => {
                let swapped = match self.apply_subs(&k) {
                    Cow::Owned(v) => Some(v),
                    Cow::Borrowed(_) => None,
                };
                Cow::Owned(swapped.unwrap_or(k))
            }
        }
    }

    /// Visit, root first, the nodes on `key`'s path that can hold specs
    /// libselinux 3.7 tries for it: the root, which holds most specs
    /// without a stem ([`stem_v3_7`]), and the nodes of the key's
    /// components followed by `/`, and the child of the last one named
    /// by the key's last component, which hold specs whose stem is the
    /// key's ([`key_stem_v3_7`]). A key with one component has no stem,
    /// so no node below the root is visited. A spec of the key's stem
    /// elsewhere begins with a fixed prefix the key does not have, so it
    /// matches only through a regex that leaves its prefix (an
    /// alternation). The caller still checks each spec's stem.
    fn descend_tree<'a, F: FnMut(&'a SpecNode)>(&'a self, key: &[u8], mut visit: F) {
        visit(&self.root);
        let mut node: &SpecNode = &self.root;
        let mut p = 0usize;
        let bytes = key;
        // First descend through "/seg/" boundaries.
        while p < bytes.len() && bytes[p] == b'/' {
            let q = match key[p + 1..].iter().position(|&b| b == b'/') {
                Some(idx) => idx + p + 1,
                None => break,
            };
            if q == p + 1 {
                p = q;
                continue;
            }
            let segment = &key[p + 1..q];
            let mut next: Option<&SpecNode> = None;
            for child in &node.children {
                if child.stem.as_bytes() == segment {
                    next = Some(child);
                    break;
                }
            }
            match next {
                Some(n) => {
                    visit(n);
                    node = n;
                    p = q;
                }
                None => return,
            }
        }
        // The key's last component names a child whose specs share the
        // key's stem (`/var/log/x|/var/log` sits in node `var/log` and
        // matches the key `/var/log`). Without a descent the
        // key has one component and no stem, and 3.7 tries no spec below
        // the root.
        if !std::ptr::eq(node, &self.root)
            && p < bytes.len()
            && bytes[p] == b'/'
            && p + 1 < bytes.len()
        {
            let segment = &key[p + 1..];
            for child in &node.children {
                if child.stem.as_bytes() == segment {
                    visit(child);
                    break;
                }
            }
        }
    }

    /// `true` when [`Self::collect_partial_match_specs`] finds a spec,
    /// as libselinux's `partial_match` tests its partial `lookup_all`,
    /// or meets a spec it cannot match: libselinux 3.12 returns true on
    /// any failure but "no match", since a failed attempt cannot rule
    /// out matching descendants.
    fn partial_match_internal(&self, prefix: &[u8]) -> bool {
        // V3_12's collection, which reports the error that V3_11's
        // collection passes over.
        match self.collect_partial_match_specs(prefix, SehashInput::V3_12) {
            Ok(specs) => specs.is_some_and(|specs| !specs.is_empty()),
            Err(_) => true,
        }
    }
}

/// Inherent lookup / digest / comparison methods — previously the
/// `Backend` trait surface, kept inherent now that there's only one
/// backend in scope.
impl LabelFile {
    /// Look up the policy-prescribed context for `key`. `mode` is a
    /// POSIX file mode (`stat::st_mode` or 0 for "any kind").
    ///
    /// The spec that answers is the one libselinux picks: on Linux 3.12's
    /// tree walk, where a literal equal to the key answers first and the
    /// regex specs are tried from the key's deepest node up; on Android
    /// AOSP's 3.7, where the specs are tried as one array from the last
    /// one loaded. Either way a later input (local, then homedirs, then
    /// base) and a later line rank higher, and a `<<none>>` answer is
    /// [`ErrorKind::NotFound`](std::io::ErrorKind::NotFound).
    ///
    /// `key` is matched as bytes, like libselinux: a path that is not
    /// valid UTF-8 is looked up as-is. Callers holding a raw byte
    /// slice pass `OsStr::from_bytes(bytes)`.
    pub fn lookup(&self, key: impl AsRef<OsStr>, mode: u32) -> Result<LookupRecord> {
        self.lookup_bytes(key.as_ref().as_bytes(), mode)
    }

    /// [`Self::lookup`] as libselinux 3.7 and earlier, and AOSP, answer
    /// it: the order Android's lookups follow, for comparing with such a
    /// libselinux on Linux. Not part of the public API.
    #[doc(hidden)]
    pub fn __lookup_v3_7(&self, key: impl AsRef<OsStr>, mode: u32) -> Result<LookupRecord> {
        self.lookup_as(key.as_ref().as_bytes(), mode, LookupOrder::Array)
    }

    fn lookup_bytes(&self, key: &[u8], mode: u32) -> Result<LookupRecord> {
        let order = if cfg!(target_os = "android") {
            LookupOrder::Array
        } else {
            LookupOrder::Tree
        };
        self.lookup_as(key, mode, order)
    }

    fn lookup_as(&self, key: &[u8], mode: u32, order: LookupOrder) -> Result<LookupRecord> {
        let not_found = |path_key: &[u8]| {
            Error::from_io_path(
                "lookup",
                Path::new(OsStr::from_bytes(path_key)),
                std::io::Error::from(std::io::ErrorKind::NotFound),
            )
        };
        if key.is_empty() {
            // As libselinux's `lookup_all`: no spec at all is checked first
            // (`ENOENT`), then an empty key gives `EINVAL`, at which
            // `lookup_best_match` stops.
            if self.num_specs == 0 {
                return Err(not_found(key));
            }
            return Err(Error::from_errno("lookup", rustix::io::Errno::INVAL));
        }
        let path_key = self.prepare_key(key);
        let path_key: &[u8] = path_key.as_ref();
        let wanted = FileKind::from_mode(mode);

        let found = match order {
            LookupOrder::Tree => self.lookup_tree(path_key, wanted),
            LookupOrder::Array => self.lookup_array(path_key, wanted),
        };
        let hit = match found {
            Ok(Some(hit)) => hit,
            Ok(None) => return Err(not_found(path_key)),
            Err(e) => {
                return Err(Error::from_io_path(
                    "lookup",
                    Path::new(OsStr::from_bytes(path_key)),
                    std::io::Error::from_raw_os_error(e.errno().raw_os_error()),
                ))
            }
        };
        let found = hit.lookup_rec();
        let ctx = match found.ctx_trans.as_deref() {
            Some(t) => crate::SecurityContext::from_raw_with_trans(&*found.ctx_raw, t),
            None => crate::SecurityContext::from_raw(&*found.ctx_raw),
        };
        let mut rec = LookupRecord::new(ctx, true, found.lineno as u32);
        // `lookup_best_match` ranks by these. 3.7 takes both from
        // `spec_hasMetaChars`: a spec without a metacharacter is exact,
        // and the fixed prefix is the raw pattern up to the first one.
        let (prefix_len, is_literal) = match order {
            LookupOrder::Tree => (hit.prefix_len(), matches!(hit, Hit::Literal(_))),
            LookupOrder::Array => {
                let regex = hit.regex_str();
                match flat_meta_prefix(regex) {
                    Some(len) => (len, false),
                    None => (regex.len(), true),
                }
            }
        };
        rec.prefix_len = prefix_len as u32;
        rec.is_literal = is_literal;
        Ok(rec)
    }

    /// libselinux 3.8 and later's lookup (`lookup_check_node` as 3.12
    /// has it): the spec that answers `key`, `None` when none does or
    /// the answer is `<<none>>`.
    ///
    /// 1. Only the deepest node ([`Self::deepest_path`]) can hold a
    ///    literal equal to `key`. Of those whose file kind fits, the one
    ///    of the latest input answers; within one input, the first
    ///    loaded, which is where glibc's `qsort` leaves it in
    ///    `compare_literal_spec` order.
    /// 2. Otherwise the regex specs of the deepest node and then of each
    ///    ancestor, last added first: in each node until one matches,
    ///    and no further than the match so far outranks, by input and
    ///    then line. A later match in an ancestor replaces a deeper one;
    ///    a `<<none>>` match ends the lookup. A spec that cannot be
    ///    matched fails it ([`MatchError`]).
    ///
    /// A node below the deepest one is not tried, and an earlier match
    /// deeper down is not revisited.
    ///
    /// The path is walked by recursion ([`Self::tree_step`]) rather than
    /// collected, so a lookup, which restorecon makes for every file,
    /// allocates nothing.
    fn lookup_tree(
        &self,
        key: &[u8],
        wanted: FileKind,
    ) -> std::result::Result<Option<Hit<'_>>, MatchError> {
        let mut matched = None;
        match Self::tree_step(&self.root, key, 0, wanted, &mut matched)? {
            ControlFlow::Break(answer) => Ok(answer),
            ControlFlow::Continue(()) => Ok(matched.map(Hit::Regex)),
        }
    }

    /// One node of [`Self::lookup_tree`], `key[p..]` being the part of
    /// the key below it. First the child named by the next component
    /// that a `/` follows (empty components skipped), as
    /// `lookup_find_deepest_node` descends ([`Self::deepest_path`]), or,
    /// with no such child, this node's literals; then this node's regex
    /// specs. `Break` ends the lookup with its answer.
    fn tree_step<'a>(
        node: &'a SpecNode,
        key: &[u8],
        mut p: usize,
        wanted: FileKind,
        matched: &mut Option<&'a RegexSpec>,
    ) -> std::result::Result<ControlFlow<Option<Hit<'a>>>, MatchError> {
        let child = loop {
            if key.get(p) != Some(&b'/') {
                break None;
            }
            let Some(q) = key[p + 1..]
                .iter()
                .position(|&b| b == b'/')
                .map(|i| p + 1 + i)
            else {
                break None;
            };
            if q == p + 1 {
                p = q;
                continue;
            }
            let segment = &key[p + 1..q];
            break node
                .children
                .iter()
                .find(|c| c.stem.as_bytes() == segment)
                .map(|c| (c, q));
        };
        match child {
            Some((child, q)) => {
                if let ControlFlow::Break(answer) = Self::tree_step(child, key, q, wanted, matched)?
                {
                    return Ok(ControlFlow::Break(answer));
                }
            }
            None => {
                let mut literal: Option<&LiteralSpec> = None;
                for spec in &node.literal_specs {
                    if spec.matches(key)
                        && spec.file_kind.covers(wanted)
                        && literal.is_none_or(|l| spec.inputno > l.inputno)
                    {
                        literal = Some(spec);
                    }
                }
                if let Some(spec) = literal {
                    let answer =
                        (spec.lookup_rec.ctx_raw != NONE_CONTEXT).then_some(Hit::Literal(spec));
                    return Ok(ControlFlow::Break(answer));
                }
            }
        }

        for spec in node.regex_specs.iter().rev() {
            if matched.is_some_and(|m| (spec.inputno, spec.lineno) < (m.inputno, m.lineno)) {
                break;
            }
            if !spec.file_kind.covers(wanted) || !spec.matches(key)? {
                continue;
            }
            if spec.lookup_rec.ctx_raw == NONE_CONTEXT {
                return Ok(ControlFlow::Break(None));
            }
            *matched = Some(spec);
            break;
        }
        Ok(ControlFlow::Continue(()))
    }

    /// libselinux 3.7's lookup (`lookup_all`), which AOSP's libselinux
    /// keeps: the specs as one array, those with a metacharacter
    /// ([`flat_meta_prefix`]) first and then the others, each part in
    /// load order, tried from the end; the first that matches answers.
    /// `None` when none does or the answer is `<<none>>`.
    ///
    /// 3.7 tries a spec only if its stem ([`stem_v3_7`]) is none or the
    /// key's ([`key_stem_v3_7`]); this checks that of every spec in the
    /// nodes it visits: those [`Self::descend_tree`] visits, and those
    /// that hold a spec without a stem ([`Self::stemless_nodes_v3_7`]).
    /// rsguard places specs by the fixed prefix 3.12 reads, which can put
    /// a spec 3.7 never tries for the key on the key's path (a stem such
    /// as `/a\d` or `/a\-b`), or a spec without a stem off it (`/a\.b/`).
    ///
    /// Rather than walking the specs in array order, one pass keeps the
    /// matched spec and the failed spec that come last in the array, by
    /// metacharacter part, input, line, and then the order visited,
    /// which follows the array's order between specs that tie. The
    /// lookup fails if the failed spec comes later, as 3.7 meets it
    /// first:
    ///
    /// - A regex whose DFA does not build fails it with `EINVAL`, as
    ///   `compile_regex` does.
    /// - A match error is `ENOENT` in 3.7, so the lookup finds nothing.
    fn lookup_array<'a>(
        &'a self,
        key: &[u8],
        wanted: FileKind,
    ) -> std::result::Result<Option<Hit<'a>>, MatchError> {
        /// Where a spec sits in 3.7's array: later is tried first.
        type Rank = (bool, usize, usize, usize);
        let rank = |regex: &str, inputno: usize, lineno: usize, visited: usize| -> Rank {
            (flat_meta_prefix(regex).is_none(), inputno, lineno, visited)
        };
        let key_stem = key_stem_v3_7(key);
        let tried = |regex: &str| stem_v3_7(regex).is_none_or(|s| key_stem == Some(s));
        let stemless = self.stemless_nodes_v3_7();
        let mut on_path: Vec<*const SpecNode> = Vec::new();
        let mut visited = 0usize;
        let mut best: Option<(Rank, Hit<'a>)> = None;
        let mut failed: Option<(Rank, MatchError)> = None;
        let mut visit = |node: &'a SpecNode| {
            for spec in &node.literal_specs {
                visited += 1;
                if spec.file_kind.covers(wanted) && spec.matches(key) && tried(&spec.regex_str) {
                    let r = rank(&spec.regex_str, spec.inputno, spec.lineno, visited);
                    if best.as_ref().is_none_or(|(b, _)| r > *b) {
                        best = Some((r, Hit::Literal(spec)));
                    }
                }
            }
            for spec in &node.regex_specs {
                visited += 1;
                if !spec.file_kind.covers(wanted) || !tried(&spec.regex_str) {
                    continue;
                }
                // 3.7 answers before a spec that comes earlier than the
                // best match so far, so it need not be matched.
                let r = rank(&spec.regex_str, spec.inputno, spec.lineno, visited);
                if best.as_ref().is_some_and(|(b, _)| r < *b) {
                    continue;
                }
                match spec.matches(key) {
                    Ok(false) => {}
                    Ok(true) => best = Some((r, Hit::Regex(spec))),
                    Err(e) => {
                        if failed.as_ref().is_none_or(|(f, _)| r > *f) {
                            failed = Some((r, e));
                        }
                    }
                }
            }
        };
        self.descend_tree(key, |node| {
            if !stemless.is_empty() {
                on_path.push(node);
            }
            visit(node);
        });
        for path in stemless {
            let node = path.iter().fold(&self.root, |n, &i| &n.children[i]);
            if !on_path.contains(&std::ptr::from_ref(node)) {
                visit(node);
            }
        }
        if let Some((f, e)) = failed {
            if best.as_ref().is_none_or(|(b, _)| f > *b) {
                return match e {
                    MatchError::Build => Err(e),
                    MatchError::Quit => Ok(None),
                };
            }
        }
        Ok(best
            .map(|(_, hit)| hit)
            .filter(|hit| hit.lookup_rec().ctx_raw != NONE_CONTEXT))
    }

    /// Return a snapshot of the loaded label store. The returned
    /// struct implements [`Display`](std::fmt::Display) so callers can
    /// `println!("{}", label.stats())` or render it into logs.
    pub fn stats(&self) -> LabelStats {
        LabelStats {
            paths: self.paths.clone(),
            num_specs: self.num_specs,
            root_children: self.root.children.len(),
            dropped_specs: self.dropped_specs,
        }
    }

    /// Return `true` if there is *any* spec that could match a
    /// continuation of `key`. Used by `restorecon` to skip whole
    /// directory subtrees that the policy can't label.
    ///
    /// A `key` a `subs` or `subs_dist` entry could rewrite, one below or
    /// above such a key, or one with `//` while any entry is loaded, is
    /// `true` without a lookup, as in libselinux 3.12 (6e29e27f): with a wildcard entry,
    /// `/srv/web` may match nothing while `/srv/web/x/...`, rewritten,
    /// matches, so the tree below must be walked.
    pub fn partial_match(&self, key: impl AsRef<OsStr>) -> Result<bool> {
        let key = key.as_ref().as_bytes();
        if key.is_empty() {
            // 3.12's partial lookup of an empty key fails with `EINVAL`
            // once any spec is loaded, which counts as a possible match;
            // AOSP's 3.7 takes a failed lookup as none.
            return Ok(cfg!(not(target_os = "android")) && self.num_specs > 0);
        }
        if self.substitution_affected(key) {
            return Ok(true);
        }
        Ok(self.partial_match_internal(&self.prepare_key(key)))
    }

    /// libselinux 3.12's `substitution_affected`: whether a `subs` or
    /// `subs_dist` entry could rewrite `key` (taken as given, before the
    /// key is normalized or rewritten), a key below it, or a key it
    /// leads to by a chain of rewrites.
    ///
    /// A key with `//` counts whenever any entry is loaded, since the
    /// lookup collapses it first. Otherwise an entry counts when its
    /// literal start (before its first `*`) is empty, equals `key`, or
    /// is a path ancestor or descendant of `key`.
    fn substitution_affected(&self, key: &[u8]) -> bool {
        if key.is_empty() {
            return false;
        }
        if key.windows(2).any(|w| w == b"//") {
            return !(self.subs.is_empty() && self.dist_subs.is_empty());
        }
        let overlaps = |sub: &Sub| {
            let (len, plen) = (key.len(), sub.plen);
            let common = len.min(plen);
            if key[..common] != sub.src[..common] {
                return false;
            }
            len == plen
                || common == 0
                || (len < plen && (key[len - 1] == b'/' || sub.src[len] == b'/'))
                || (len > plen && (sub.src[plen - 1] == b'/' || key[plen] == b'/'))
        };
        self.subs.iter().chain(&self.dist_subs).any(overlaps)
    }

    /// libselinux 3.12's substitution digest (`gen_substitution_digest`),
    /// hashed with `algorithm`: the value [`SehashInput::V3_12`] gives
    /// every key [`Self::substitution_affected`] names. Computed once.
    ///
    /// The bytes, in order: `selabel-substitution-inputs-v1` and its
    /// NUL; every spec of the tree ([`hash_spec_tree`]); each `subs`
    /// entry's source and destination with their NULs, in the order they
    /// are tried; `distribution substitutions` and its NUL; the same for
    /// `subs_dist`.
    fn substitution_digest(&self, algorithm: SehashAlgorithm) -> &[u8] {
        fn compute<D: sha2::Digest>(lf: &LabelFile) -> Vec<u8> {
            let mut hasher = D::new();
            hasher.update(b"selabel-substitution-inputs-v1\0");
            hash_spec_tree(&mut hasher, &lf.root);
            let table = |hasher: &mut D, subs: &[Sub]| {
                for sub in subs {
                    hasher.update(&sub.src);
                    hasher.update([0u8]);
                    hasher.update(&sub.dst);
                    hasher.update([0u8]);
                }
            };
            table(&mut hasher, &lf.subs);
            hasher.update(b"distribution substitutions\0");
            table(&mut hasher, &lf.dist_subs);
            hasher.finalize().to_vec()
        }
        match algorithm {
            SehashAlgorithm::Sha1 => {
                self.substitution_digests[0].get_or_init(|| compute::<sha1::Sha1>(self))
            }
            SehashAlgorithm::Sha256 => {
                self.substitution_digests[1].get_or_init(|| compute::<sha2::Sha256>(self))
            }
        }
    }

    /// libselinux 3.8 and later's `lookup_find_deepest_node`: the nodes
    /// from the root to the deepest one whose stems are the components
    /// of `key` followed by `/` (empty components skipped), and the part
    /// of `key` after the last node reached, when a component without a
    /// node, or the last one, stopped the descent.
    fn deepest_path<'k>(&self, key: &'k [u8]) -> (Vec<&SpecNode>, Option<&'k [u8]>) {
        let mut path: Vec<&SpecNode> = vec![&self.root];
        let mut p = 0;
        while key.get(p) == Some(&b'/') {
            let Some(q) = key[p + 1..]
                .iter()
                .position(|&b| b == b'/')
                .map(|i| p + 1 + i)
            else {
                return (path, Some(&key[p + 1..]));
            };
            if q == p + 1 {
                p = q;
                continue;
            }
            let node = path[path.len() - 1];
            match node
                .children
                .iter()
                .find(|c| c.stem.as_bytes() == &key[p + 1..q])
            {
                Some(child) => {
                    path.push(child);
                    p = q;
                }
                None => return (path, Some(&key[p + 1..])),
            }
        }
        (path, None)
    }

    /// The specs the tree lookup of libselinux 3.8 and later,
    /// `lookup_all(key, partial, find_all)`, returns, in its order. The
    /// partial-match digest hashes them in this order, so it must be
    /// followed exactly. `None` where `input` gives no digest.
    ///
    /// 1. Descend through the components of `key` that are followed by
    ///    `/` and have a child node with that stem. `rest` is the part
    ///    of `key` after the last node reached.
    /// 2. 3.11 and later (33930961, "correctly find partial matches"): for
    ///    each child of that node whose stem starts with `rest`, in
    ///    descending stem order, every spec of its subtree
    ///    ([`Self::subtree_specs`]).
    /// 3. The node's literal specs that start with `key`, in
    ///    [`sorted_literals`] order.
    /// 4. The regex specs of the node and then of each ancestor that
    ///    match `key` or could match a continuation of it, last added
    ///    first.
    ///
    /// No file kind is filtered. 3.11 leaves `<<none>>` specs out; 3.8
    /// to 3.10 fail the whole lookup when step 3 or 4 meets one. A regex
    /// spec that cannot be matched in step 4 ([`MatchError`]) fails the
    /// node's lookup, since a partial lookup tries every spec: 3.11 then
    /// still adds step 2's specs (it has no `goto finish` there), the
    /// others give no specs.
    fn collect_partial_match_specs(
        &self,
        key: &[u8],
        input: SehashInput,
    ) -> std::result::Result<Option<Vec<DigestSpec<'_>>>, MatchError> {
        let (path, rest) = self.deepest_path(key);
        let node = path[path.len() - 1];
        let mut out = Vec::new();
        let since_3_11 = matches!(input, SehashInput::V3_11 | SehashInput::V3_12);
        if let (Some(rest), true) = (rest, since_3_11) {
            let mut children: Vec<&SpecNode> = node
                .children
                .iter()
                .filter(|c| c.stem.as_bytes().starts_with(rest))
                .collect();
            children.sort_by(|a, b| b.stem.cmp(&a.stem));
            for child in children {
                Self::subtree_specs(child, &mut out);
            }
        }
        let mut matched = Vec::new();
        for lit in sorted_literals(node, input) {
            if lit.literal_match.as_bytes().starts_with(key) {
                matched.push(lit.digest_spec());
            }
        }
        for n in path.iter().rev() {
            for spec in n.regex_specs.iter().rev() {
                match spec.could_match_prefix(key) {
                    Ok(true) => matched.push(spec.digest_spec()),
                    Ok(false) => {}
                    Err(_) if input == SehashInput::V3_11 => return Ok(Some(out)),
                    Err(e) => return Err(e),
                }
            }
        }
        if !since_3_11 && matched.iter().any(|s| s.2 == NONE_CONTEXT) {
            return Ok(None);
        }
        out.extend(matched.into_iter().filter(|s| s.2 != NONE_CONTEXT));
        Ok(Some(out))
    }

    /// Every spec of `node` and its descendants, as libselinux's
    /// `all_node_specs`: the literals, the regexes in the order they were
    /// added, then each child in stem order. `<<none>>` specs are left
    /// out.
    fn subtree_specs<'a>(node: &'a SpecNode, out: &mut Vec<DigestSpec<'a>>) {
        let literals = sorted_literals(node, SehashInput::V3_11)
            .into_iter()
            .map(LiteralSpec::digest_spec);
        let regexes = node.regex_specs.iter().map(RegexSpec::digest_spec);
        out.extend(literals.chain(regexes).filter(|s| s.2 != NONE_CONTEXT));
        let mut children: Vec<&SpecNode> = node.children.iter().collect();
        children.sort_by(|a, b| a.stem.cmp(&b.stem));
        for child in children {
            Self::subtree_specs(child, out);
        }
    }

    /// The specs libselinux 3.0 to 3.7 hash for `key`: walking the flat
    /// spec array from the end, every spec whose regex matches `key` or
    /// could match a continuation of it, up to the first such spec
    /// whose context is `<<none>>`. A regex spec that cannot be matched
    /// ([`MatchError`]) ends the scan too, keeping what it found before,
    /// as 3.7's `lookup_all` leaves its loop when `compile_regex` fails.
    fn collect_flat_partial_match_specs(&self, key: &[u8]) -> Vec<DigestSpec<'_>> {
        let nodes = self.nodes_preorder();
        let mut out = Vec::new();
        for r in self.flat_spec_order().iter().rev() {
            let node = nodes[r.node];
            let (spec, matched) = if r.literal {
                let lit = &node.literal_specs[r.index];
                (
                    lit.digest_spec(),
                    lit.literal_match.as_bytes().starts_with(key),
                )
            } else {
                let rx = &node.regex_specs[r.index];
                match rx.could_match_prefix(key) {
                    Ok(matched) => (rx.digest_spec(), matched),
                    Err(_) => break,
                }
            };
            if !matched {
                continue;
            }
            if spec.2 == NONE_CONTEXT {
                break;
            }
            out.push(spec);
        }
        out
    }

    /// The tree's nodes in pre-order, children in their stored order.
    /// [`FlatSpecRef::node`] indexes this list.
    fn nodes_preorder(&self) -> Vec<&SpecNode> {
        let mut out = Vec::new();
        let mut stack = vec![&self.root];
        while let Some(node) = stack.pop() {
            out.push(node);
            stack.extend(node.children.iter().rev());
        }
        out
    }

    /// The nodes below the root that hold a spec without a 3.7 stem
    /// ([`stem_v3_7`]), as child indices from the root. 3.7 tries such a
    /// spec for every key, wherever rsguard placed it. Usually empty;
    /// computed once.
    fn stemless_nodes_v3_7(&self) -> &[Vec<usize>] {
        fn walk(node: &SpecNode, path: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
            for (i, child) in node.children.iter().enumerate() {
                path.push(i);
                let literals = child.literal_specs.iter().map(|s| &*s.regex_str);
                let regexes = child.regex_specs.iter().map(|s| &*s.regex_str);
                if literals.chain(regexes).any(|r| stem_v3_7(r).is_none()) {
                    out.push(path.clone());
                }
                walk(child, path, out);
                path.pop();
            }
        }
        self.stemless_nodes_v3_7.get_or_init(|| {
            let mut out = Vec::new();
            walk(&self.root, &mut Vec::new(), &mut out);
            out
        })
    }

    /// Every spec in the order of libselinux 3.7's spec array after
    /// `sort_specs`: the specs with a metacharacter
    /// ([`flat_has_meta_chars`]) in load order, then the others in load
    /// order. Load order is input number, then line number. Computed
    /// once; the tree does not change after loading.
    fn flat_spec_order(&self) -> &[FlatSpecRef] {
        self.flat_spec_order.get_or_init(|| {
            let mut keyed = Vec::with_capacity(self.num_specs);
            for (n, node) in self.nodes_preorder().into_iter().enumerate() {
                for (i, lit) in node.literal_specs.iter().enumerate() {
                    let exact = !flat_has_meta_chars(&lit.regex_str);
                    keyed.push((
                        (exact, lit.inputno, lit.lineno),
                        FlatSpecRef {
                            node: n,
                            literal: true,
                            index: i,
                        },
                    ));
                }
                for (i, rx) in node.regex_specs.iter().enumerate() {
                    let exact = !flat_has_meta_chars(&rx.regex_str);
                    keyed.push((
                        (exact, rx.inputno, rx.lineno),
                        FlatSpecRef {
                            node: n,
                            literal: false,
                            index: i,
                        },
                    ));
                }
            }
            keyed.sort_by_key(|k| k.0);
            keyed.into_iter().map(|k| k.1).collect()
        })
    }

    /// Compute the per-path partial-match digest the way libselinux's
    /// `hash_all_partial_matches` does: hash, for every spec its
    /// partial lookup of `key` returns, in that order, `regex_str +
    /// NUL`, the file kind, then `ctx_raw + NUL`. Which specs, their
    /// order and the file kind's encoding follow
    /// [`SehashInput`]: see `collect_partial_match_specs` and
    /// `collect_flat_partial_match_specs`.
    ///
    /// This is deliberately NOT the whole-`file_contexts` digest — that
    /// would yield the same value for every directory and defeat the
    /// per-directory `security.sehash` fast-path entirely. The second
    /// element is the newline-joined source path list (libselinux's
    /// `xattr_digest` slot is filled by the caller from the on-disk
    /// xattr, which `restorecon` does itself).
    ///
    /// Keyed by `partial_match(key)`: if no spec could match a
    /// continuation of `key`, both buffers come back empty so callers
    /// know there is nothing to compare against.
    pub fn get_digests_all_partial_matches(
        &self,
        key: impl AsRef<OsStr>,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let digest = self.partial_match_digest(key, SehashFormat::default())?;
        if digest.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        Ok((digest, self.digest.specfiles()))
    }

    /// The partial-match digest of
    /// [`get_digests_all_partial_matches`](Self::get_digests_all_partial_matches)
    /// for `format`: the input of a libselinux release, hashed with
    /// SHA-1 as upstream libselinux does or SHA-256 as Fedora's does.
    /// Empty when that release would give no digest: no spec could
    /// match a continuation of `key`, (3.8 to 3.10) a `<<none>>` spec
    /// could, or (3.8 to 3.10 and 3.12) a regex spec the lookup tries
    /// could not be matched (its DFA failed to build). For such a spec
    /// 3.0 to 3.7 hash what they found before it, and 3.11 only the
    /// specs of the child nodes; see `collect_flat_partial_match_specs`
    /// and `collect_partial_match_specs`.
    pub fn partial_match_digest(
        &self,
        key: impl AsRef<OsStr>,
        format: SehashFormat,
    ) -> Result<Vec<u8>> {
        let key = key.as_ref().as_bytes();
        if key.is_empty() {
            return Ok(Vec::new());
        }
        if format.input == SehashInput::V3_12 && self.substitution_affected(key) {
            return Ok(self.substitution_digest(format.algorithm).to_vec());
        }
        let key = self.prepare_key(key);
        let collected = match format.input {
            SehashInput::V3_0 | SehashInput::V3_0Mode16 => {
                Ok(Some(self.collect_flat_partial_match_specs(&key)))
            }
            input => self.collect_partial_match_specs(&key, input),
        };
        let Ok(Some(specs)) = collected else {
            return Ok(Vec::new());
        };
        if specs.is_empty() {
            return Ok(Vec::new());
        }
        Ok(match format.algorithm {
            SehashAlgorithm::Sha1 => hash_specs::<sha1::Sha1>(&specs, format.input),
            SehashAlgorithm::Sha256 => hash_specs::<sha2::Sha256>(&specs, format.input),
        })
    }
}

/// The context string of a spec that leaves its files unlabeled.
const NONE_CONTEXT: &str = "<<none>>";

/// A spec as the partial-match digest hashes it: `(regex_str,
/// file_kind, ctx_raw)`.
type DigestSpec<'a> = (&'a str, FileKind, &'a str);

/// Where a spec sits in the tree: the node's index in
/// [`LabelFile::nodes_preorder`], and its index in that node's literal
/// or regex list.
#[derive(Debug, Clone, Copy)]
struct FlatSpecRef {
    node: usize,
    literal: bool,
    index: usize,
}

impl LiteralSpec {
    fn digest_spec(&self) -> DigestSpec<'_> {
        (&self.regex_str, self.file_kind, &self.lookup_rec.ctx_raw)
    }
}

impl RegexSpec {
    fn digest_spec(&self) -> DigestSpec<'_> {
        (&self.regex_str, self.file_kind, &self.lookup_rec.ctx_raw)
    }
}

/// libselinux 3.7's `spec_hasMetaChars`: the byte offset of the first
/// of `. ^ $ ? * + | [ ( {` in `regex` outside a `\` escape, which 3.7
/// keeps as the spec's fixed prefix length; `None` when there is none.
/// Unlike [`regex_has_meta_chars`], a closing bracket is not a
/// metacharacter, any escaped character is skipped, and the escapes
/// count in the length.
fn flat_meta_prefix(regex: &str) -> Option<usize> {
    let mut bytes = regex.bytes().enumerate();
    while let Some((i, b)) = bytes.next() {
        match b {
            b'.' | b'^' | b'$' | b'?' | b'*' | b'+' | b'|' | b'[' | b'(' | b'{' => return Some(i),
            b'\\' => {
                bytes.next();
            }
            _ => {}
        }
    }
    None
}

/// Whether [`flat_meta_prefix`] finds a metacharacter.
fn flat_has_meta_chars(regex: &str) -> bool {
    flat_meta_prefix(regex).is_some()
}

/// libselinux 3.7's stem of a spec (`get_stem_from_spec`): `regex` up to
/// the first `/` after its first byte, if no byte before it is one of
/// `. ^ $ ? * + | [ ( {`. Escapes are not read: `/a\.b/` has no stem
/// and `/a\-b/` has the stem `/a\-b`.
fn stem_v3_7(regex: &str) -> Option<&[u8]> {
    let bytes = regex.as_bytes();
    let end = 1 + bytes.get(1..)?.iter().position(|&b| b == b'/')?;
    let stem = &bytes[..end];
    (!stem.iter().any(|b| b".^$?*+|[({".contains(b))).then_some(stem)
}

/// libselinux 3.7's stem of a key (`get_stem_from_file_name`): `key` up
/// to the first `/` after its first byte; none without one.
fn key_stem_v3_7(key: &[u8]) -> Option<&[u8]> {
    let end = 1 + key.get(1..)?.iter().position(|&b| b == b'/')?;
    Some(&key[..end])
}

/// `node`'s literal specs in the array order of `input`'s release
/// (`compare_literal_spec`): by literal, then later input first (3.9
/// and later, 98110193) or higher file kind first (3.8). Ties keep the
/// order they were added.
fn sorted_literals(node: &SpecNode, input: SehashInput) -> Vec<&LiteralSpec> {
    let mut v: Vec<&LiteralSpec> = node.literal_specs.iter().collect();
    v.sort_by(|a, b| {
        let tie = if input == SehashInput::V3_8 {
            u8::from(b.file_kind).cmp(&u8::from(a.file_kind))
        } else {
            b.inputno.cmp(&a.inputno)
        };
        a.literal_match.cmp(&b.literal_match).then(tie)
    });
    v
}

/// Hash specs as libselinux's `hash_all_partial_matches` does:
/// `regex_str` and its NUL, the file kind, `ctx_raw` and its NUL. The
/// kind is a byte from 3.8 on and a native-endian `mode_t` before, of
/// 32 or 16 bits ([`SehashInput::V3_0Mode16`]).
fn hash_specs<D: sha2::Digest>(specs: &[DigestSpec<'_>], input: SehashInput) -> Vec<u8> {
    let mut hasher = D::new();
    for &(regex_str, file_kind, ctx_raw) in specs {
        hasher.update(regex_str.as_bytes());
        hasher.update([0u8]);
        let mode = file_kind_mode(file_kind);
        match input {
            SehashInput::V3_0 => hasher.update(mode.to_ne_bytes()),
            // The S_IFMT bits fit in 16 bits.
            SehashInput::V3_0Mode16 => hasher.update((mode as u16).to_ne_bytes()),
            _ => hasher.update([u8::from(file_kind)]),
        }
        hasher.update(ctx_raw.as_bytes());
        hasher.update([0u8]);
    }
    hasher.finalize().to_vec()
}

/// libselinux 3.12's `hash_spec_tree`: `node`'s specs, then each child
/// in stem order, recursively, as the sorted tree holds them. A literal
/// spec gives its regex and its NUL, the file kind and the input number
/// as one byte each, and its context and NUL; a regex spec gives its
/// line number as a native-endian 32-bit value first. `<<none>>` specs
/// count.
///
/// Literal specs are in [`sorted_literals`] order. libselinux sorts them
/// with `qsort`, which need not keep two specs of the same literal and
/// input in the order they were added; rsguard keeps it (as glibc's
/// merge sort does). Regex specs are in the order they were added.
fn hash_spec_tree<D: sha2::Digest>(hasher: &mut D, node: &SpecNode) {
    for lit in sorted_literals(node, SehashInput::V3_12) {
        hasher.update(lit.regex_str.as_bytes());
        hasher.update([0u8]);
        hasher.update([u8::from(lit.file_kind), lit.inputno as u8]);
        hasher.update(lit.lookup_rec.ctx_raw.as_bytes());
        hasher.update([0u8]);
    }
    for rx in &node.regex_specs {
        hasher.update((rx.lineno as u32).to_ne_bytes());
        hasher.update(rx.regex_str.as_bytes());
        hasher.update([0u8]);
        hasher.update([u8::from(rx.file_kind), rx.inputno as u8]);
        hasher.update(rx.lookup_rec.ctx_raw.as_bytes());
        hasher.update([0u8]);
    }
    let mut children: Vec<&SpecNode> = node.children.iter().collect();
    children.sort_by(|a, b| a.stem.cmp(&b.stem));
    for child in children {
        hash_spec_tree(hasher, child);
    }
}

/// The `mode_t` libselinux 3.7's `string_to_mode` gives `kind`: the
/// `S_IFMT` bits, 0 for a spec without a kind.
fn file_kind_mode(kind: FileKind) -> u32 {
    use crate::stringrep::{S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFREG, S_IFSOCK};
    match kind {
        FileKind::All => 0,
        FileKind::Regular => S_IFREG,
        FileKind::Directory => S_IFDIR,
        FileKind::Socket => S_IFSOCK,
        FileKind::Symlink => S_IFLNK,
        FileKind::BlockDevice => S_IFBLK,
        FileKind::CharDevice => S_IFCHR,
        FileKind::Fifo => S_IFIFO,
    }
}

impl LabelFile {
    /// Return the first byte of the per-path partial-match digest — a
    /// cheap 8-bit invalidation token before comparing the full digest.
    pub fn hash_all_partial_matches(&self, key: impl AsRef<OsStr>) -> Result<u8> {
        let (digest, _) = self.get_digests_all_partial_matches(key)?;
        Ok(digest.first().copied().unwrap_or(0))
    }

    /// Mirror of libselinux's `lookup_best_match`: probe the canonical
    /// key and every alias in turn, returning the result whose matching
    /// spec has the longest fixed prefix. Literal (no-meta) matches
    /// short-circuit because no regex can be more specific than an
    /// exact match.
    pub fn lookup_best_match<A: AsRef<OsStr>>(
        &self,
        key: impl AsRef<OsStr>,
        aliases: &[A],
        mode: u32,
    ) -> Result<LookupRecord> {
        let key = key.as_ref();
        if aliases.is_empty() {
            return self.lookup(key, mode);
        }

        let mut best: Option<LookupRecord> = None;
        let mut first_err: Option<Error> = None;

        let keys = std::iter::once(key).chain(aliases.iter().map(AsRef::as_ref));
        for (i, k) in keys.enumerate() {
            match self.lookup(k, mode) {
                // Exact match — no regex on any alias can beat it.
                Ok(rec) if rec.is_literal => return Ok(rec),
                // The key's own result is taken as it is; an alias's only
                // with a longer fixed prefix than the best so far (0 when
                // the key found nothing), as libselinux does.
                Ok(rec) => {
                    let floor = best.as_ref().map_or(0, |b| b.prefix_len);
                    if i == 0 || rec.prefix_len > floor {
                        best = Some(rec);
                    }
                }
                // A lookup that failed for another reason than "no
                // match" (an empty key, a regex spec it could not match)
                // fails the whole call, as libselinux 3.12 does
                // (4ea9d8e1). AOSP's 3.7 passes over it, as Android does.
                Err(e)
                    if cfg!(not(target_os = "android"))
                        && e.errno().is_some_and(|n| n != rustix::io::Errno::NOENT) =>
                {
                    return Err(e);
                }
                // Only a "no match" is kept: when nothing answers,
                // libselinux ends with `ENOENT` whatever made the lookups
                // it passed over fail.
                Err(e) => {
                    if e.errno().is_none_or(|n| n == rustix::io::Errno::NOENT) {
                        first_err.get_or_insert(e);
                    }
                }
            }
        }

        match best {
            Some(rec) => Ok(rec),
            None => Err(first_err.unwrap_or_else(|| {
                Error::from_io_path(
                    "lookup_best_match",
                    Path::new(key),
                    std::io::Error::from(std::io::ErrorKind::NotFound),
                )
            })),
        }
    }
}

/// Set-comparison between two loaded label stores, libselinux's
/// `selabel_cmp`. The four `selabel_cmp` outcomes map losslessly onto a
/// partial order: `Equal` ⇒ same spec set, `Less` ⇒ proper subset,
/// `Greater` ⇒ proper superset, `None` ⇒ incomparable (neither contains
/// the other). This matches how the `selinux` crate exposes `selabel_cmp`
/// (`impl PartialOrd for Labeler`).
///
/// A spec is its pattern, file kind and context, the fields libselinux
/// 3.7 and earlier compare. The order of the specs and the file each
/// came from (base, `.homedirs`, `.local`) do not count. libselinux
/// takes regex specs in file order in every release, so two stores that
/// list them in another order are incomparable there and equal here.
/// From 3.8 (`92306daf`, still so on its main branch) libselinux leaves
/// the context out, so two stores whose specs differ only in context
/// are equal there and incomparable here.
impl PartialOrd for LabelFile {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        use std::cmp::Ordering;

        let lhs = self.collect_spec_set();
        let rhs = other.collect_spec_set();

        let lhs_subset = lhs.iter().all(|s| rhs.contains(s));
        let rhs_subset = rhs.iter().all(|s| lhs.contains(s));

        match (lhs_subset, rhs_subset) {
            (true, true) => Some(Ordering::Equal),
            (true, false) => Some(Ordering::Less), // lhs ⊂ rhs (subset)
            (false, true) => Some(Ordering::Greater), // lhs ⊃ rhs (superset)
            (false, false) => None,                // incomparable
        }
    }
}

impl PartialEq for LabelFile {
    /// Two stores are equal when they hold exactly the same spec set
    /// (`selabel_cmp` ⇒ `SELABEL_EQUAL`).
    fn eq(&self, other: &Self) -> bool {
        self.partial_cmp(other) == Some(std::cmp::Ordering::Equal)
    }
}

/// Identity of one spec for [`LabelFile`]'s `PartialOrd`: every field
/// that defines whether two specs are the same rule, nothing more. The
/// input number is left out, as libselinux leaves it out: where a spec
/// was loaded from is not part of the configuration's contents. Borrows
/// directly into the originating [`LabelFile`]'s spec tree, so set
/// assembly does not allocate per-spec strings.
#[derive(Debug, PartialEq, Eq, Hash)]
struct SpecKey<'a> {
    /// `true` for literal specs, `false` for regex specs. Discriminates
    /// the two spec families so a literal `/etc/foo` and a regex that
    /// happens to spell `/etc/foo` aren't conflated.
    is_literal: bool,
    regex_str: &'a str,
    ctx_raw: &'a str,
    file_kind: FileKind,
}

/// Snapshot of a [`LabelFile`]'s load state, returned by
/// [`LabelFile::stats`]. `Display` prints a compact one-line summary.
#[derive(Debug, Clone)]
pub struct LabelStats {
    /// See [`LabelFile::paths`].
    pub paths: Vec<PathBuf>,
    /// See [`LabelFile::num_specs`].
    pub num_specs: usize,
    /// Number of nodes directly below the spec tree's root: one per
    /// distinct leading path component (stem) that specs are grouped
    /// under.
    pub root_children: usize,
    /// Specs silently dropped at load time because the regex used a
    /// PCRE feature the pure-Rust backend cannot translate. Non-zero
    /// means some files may not be labeled by policy.
    pub dropped_specs: usize,
}

impl std::fmt::Display for LabelStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let paths = if self.paths.is_empty() {
            MEMORY_SOURCE.to_owned()
        } else {
            let shown: Vec<_> = self.paths.iter().map(|p| p.display().to_string()).collect();
            shown.join(",")
        };
        write!(
            f,
            "LabelFile path={} num_specs={} root_children={} dropped_specs={}",
            paths, self.num_specs, self.root_children, self.dropped_specs,
        )
    }
}

impl LabelFile {
    fn collect_spec_set(&self) -> std::collections::HashSet<SpecKey<'_>> {
        let mut acc = std::collections::HashSet::new();
        fn walk<'a>(node: &'a SpecNode, acc: &mut std::collections::HashSet<SpecKey<'a>>) {
            for lit in &node.literal_specs {
                acc.insert(SpecKey {
                    is_literal: true,
                    regex_str: &lit.regex_str,
                    ctx_raw: &lit.lookup_rec.ctx_raw,
                    file_kind: lit.file_kind,
                });
            }
            for spec in &node.regex_specs {
                acc.insert(SpecKey {
                    is_literal: false,
                    regex_str: &spec.regex_str,
                    ctx_raw: &spec.lookup_rec.ctx_raw,
                    file_kind: spec.file_kind,
                });
            }
            for child in &node.children {
                walk(child, acc);
            }
        }
        walk(&self.root, &mut acc);
        acc
    }
}

/// One entry of a `file_contexts.subs` / `file_contexts.subs_dist`
/// table, as libselinux 3.12's `struct selabel_sub`: a key starting
/// with `src` has that start replaced by `dst`. Paths are bytes.
///
/// A `*` in `src` is a whole path component and stands for one
/// non-empty component of the key (3340da21).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sub {
    src: Vec<u8>,
    dst: Vec<u8>,
    /// Length of the literal start of `src`, before its first `*`; all
    /// of `src` when it has none.
    plen: usize,
}

impl Sub {
    /// The entry `src dst`, or `None` when a `*` in `src` is only part
    /// of a component, which libselinux 3.12 rejects.
    #[cfg_attr(all(target_os = "android", not(test)), allow(dead_code))]
    fn new(src: &[u8], dst: &[u8]) -> Option<Sub> {
        let mut plen = src.len();
        for (j, &b) in src.iter().enumerate() {
            if b != b'*' {
                continue;
            }
            let starts = j == 0 || src[j - 1] == b'/';
            let ends = matches!(src.get(j + 1), None | Some(b'/'));
            if !(starts && ends) {
                return None;
            }
            plen = plen.min(j);
        }
        Some(Sub {
            src: src.to_vec(),
            dst: dst.to_vec(),
            plen,
        })
    }

    fn has_wild(&self) -> bool {
        self.plen < self.src.len()
    }

    /// How many leading bytes of `key` this entry replaces, or `None`
    /// when it does not apply: libselinux 3.12's prefix test in
    /// `selabel_apply_subs`, and `selabel_sub_match_wild` for an entry
    /// with a `*`.
    ///
    /// Without a `*`, `key` must be `src` or continue it with `/`. With
    /// one, each `*` consumes one non-empty component of `key`; a `src`
    /// ending in `*` applies only when `key` goes on with `/`, so
    /// `/var/lib/extensions/*` applies to `/var/lib/extensions/foo/usr`
    /// but not to `/var/lib/extensions/foo`.
    fn matched_len(&self, key: &[u8]) -> Option<usize> {
        if !key.starts_with(&self.src[..self.plen]) {
            return None;
        }
        if !self.has_wild() {
            return matches!(key.get(self.plen), None | Some(b'/')).then_some(self.plen);
        }
        let src = &self.src;
        let (mut p, mut i) = (self.plen, self.plen);
        let mut trailing_wild = false;
        while p < src.len() {
            let whole_component =
                (p == 0 || src[p - 1] == b'/') && matches!(src.get(p + 1), None | Some(b'/'));
            if src[p] == b'*' && whole_component {
                if matches!(key.get(i), None | Some(b'/')) {
                    return None;
                }
                while matches!(key.get(i), Some(&b) if b != b'/') {
                    i += 1;
                }
                trailing_wild = p + 1 == src.len();
                p += 1;
            } else if key.get(i) == Some(&src[p]) {
                trailing_wild = false;
                p += 1;
                i += 1;
            } else {
                return None;
            }
        }
        let applies = match key.get(i) {
            Some(b'/') => true,
            None => !trailing_wild,
            Some(_) => false,
        };
        applies.then_some(i)
    }

    /// `key` with its first `len` bytes replaced by `dst`; a `/`
    /// destination does not double the slash that follows.
    fn replace(&self, key: &[u8], len: usize) -> Vec<u8> {
        let mut rest = &key[len..];
        if self.dst == b"/" {
            rest = rest.strip_prefix(b"/").unwrap_or(rest);
        }
        let mut out = Vec::with_capacity(self.dst.len() + rest.len());
        out.extend_from_slice(&self.dst);
        out.extend_from_slice(rest);
        out
    }
}

/// A `file_contexts.subs` / `file_contexts.subs_dist` table, in the
/// order its entries are tried. Stored on [`LabelFile::dist_subs`] and
/// [`LabelFile::subs`].
type SubsTable = Vec<Sub>;

/// The inputs of a load, as [`resolve_default_paths_and_subs`] settles
/// them.
struct Inputs {
    /// The base files, at least one.
    paths: Vec<PathBuf>,
    /// The `.homedirs` and `.local` overlays, which may not exist.
    overlays: [PathBuf; 2],
    dist_subs: SubsTable,
    subs: SubsTable,
}

impl Inputs {
    /// Given base files: the overlays are the first one's siblings.
    fn of_paths(paths: Vec<PathBuf>, dist_subs: SubsTable, subs: SubsTable) -> Inputs {
        let overlays = [
            with_suffix(&paths[0], "homedirs"),
            with_suffix(&paths[0], "local"),
        ];
        Inputs {
            paths,
            overlays,
            dist_subs,
            subs,
        }
    }
}

/// Resolve the default `file_contexts` paths when none were supplied
/// and load the `*.subs_dist` / `*.subs` tables.
///
/// On Linux the default is the `file_contexts` of `policy_root` (the
/// system's when `None`) with its policy-wide subs tables. As in
/// libselinux 3.12 (27280a14, a4509834), the base, `.subs_dist`,
/// `.subs`, `.homedirs` and `.local` are each found on their own
/// through the configuration roots ([`PolicyRoot::resolve`]): the
/// `.homedirs` file is generated locally and `.subs_dist` ships with
/// the policy, so on a system that keeps its policy under
/// `/usr/lib/selinux` they need not share the base's directory. A base
/// or overlay root is chosen when the file or one of its compiled forms
/// (`.bin`, and rsguard's `.rctx` and `.bin.ra`) is readable; which form
/// is loaded is then decided within that directory, so a compiled file
/// in a later root never stands in for the text in an earlier one.
///
/// Given paths are not searched, and only the first one's sibling subs
/// tables are read, as in libselinux 3.12 (1550c8aa); up to 3.11
/// libselinux took one path, and rsguard read every path's tables, as
/// AOSP's libselinux does on non-Android builds. Neither needs SELinux
/// to be enabled, as in libselinux.
///
/// [`PolicyRoot::resolve`]: crate::PolicyRoot::resolve
#[cfg(not(target_os = "android"))]
fn resolve_default_paths_and_subs(
    paths: Vec<PathBuf>,
    policy_root: Option<&crate::PolicyRoot>,
    digest: &mut Digest,
) -> Result<Inputs> {
    /// The compiled forms that make a root hold a `file_contexts` input.
    const COMPILED: &[&str] = &[".bin", ".rctx", ".bin.ra"];
    let mut dist_subs = SubsTable::new();
    let mut subs = SubsTable::new();
    if paths.is_empty() {
        let root = policy_root.unwrap_or_else(|| crate::PolicyRoot::system());
        let config = root.paths();
        let base = config.file_context();
        subs_init(
            &root.resolve(config.file_context_subs_dist(), &[]),
            digest,
            &mut dist_subs,
        )?;
        subs_init(
            &root.resolve(config.file_context_subs(), &[]),
            digest,
            &mut subs,
        )?;
        let overlays = ["homedirs", "local"].map(|s| root.resolve(&with_suffix(base, s), COMPILED));
        return Ok(Inputs {
            paths: vec![root.resolve(base, COMPILED)],
            overlays,
            dist_subs,
            subs,
        });
    }
    // Only the first path's, as in libselinux 3.12 (1550c8aa).
    subs_init(&with_suffix(&paths[0], "subs_dist"), digest, &mut dist_subs)?;
    subs_init(&with_suffix(&paths[0], "subs"), digest, &mut subs)?;
    Ok(Inputs::of_paths(paths, dist_subs, subs))
}

/// On Android the default is one file per partition
/// ([`ContextKind::File`](crate::android_contexts::ContextKind::File));
/// AOSP's libselinux reads no subs tables there.
#[cfg(target_os = "android")]
fn resolve_default_paths_and_subs(
    paths: Vec<PathBuf>,
    _policy_root: Option<&crate::PolicyRoot>,
    _digest: &mut Digest,
) -> Result<Inputs> {
    let paths = if paths.is_empty() {
        crate::android_contexts::ContextKind::File.existing_files(Path::new("/"))
    } else {
        paths
    };
    if paths.is_empty() {
        return Err(Error::from_io_path(
            "LabelFile::open_default",
            Path::new("/system/etc/selinux/plat_file_contexts"),
            std::io::ErrorKind::NotFound.into(),
        ));
    }
    Ok(Inputs::of_paths(paths, SubsTable::new(), SubsTable::new()))
}

#[cfg(not(target_os = "android"))]
fn subs_init(path: &Path, digest: &mut Digest, subs: &mut SubsTable) -> Result<()> {
    let mut cfg = match File::open(path) {
        Ok(cfg) => cfg,
        Err(e) => {
            // If the file does not exist, it is not an error.
            if e.kind() == std::io::ErrorKind::NotFound {
                return Ok(());
            }
            return Err(Error::from_io_path("subs_init::File::open", path, e));
        }
    };

    let mut buffer = Vec::new();
    cfg.read_to_end(&mut buffer)
        .map_err(|e| Error::from_io_path("subs_init::cfg.read_to_end", path, e))?;

    parse_subs(&buffer, path, subs)?;
    digest.add_specific(&buffer, path);

    Ok(())
}

/// Append the aliases of one `.subs` file, as libselinux 3.12's
/// `selabel_subs_init` reads them: skip leading whitespace and lines
/// starting with `#`, take the first two tokens, ignore the rest, skip
/// a line with fewer than two. Paths are kept as bytes.
///
/// A source with a `*` that is not a whole path component fails the
/// file with `EINVAL`, and with it the load, as in 3.12 (3340da21); 3.11
/// compared `*` as a plain byte. Nothing of the file is added then.
///
/// The file's aliases are appended last line first, as libselinux
/// stores them ("LIFO order for backward compatibility"), so when two
/// lines share a source the later one is applied. libselinux 3.8 alone
/// kept file order (4d436e4b, undone in 3.9 by b1802386).
///
/// libselinux reads with a 1024-byte `fgets` buffer, so it splits a
/// longer line into several; rsguard reads each line whole.
#[cfg(not(target_os = "android"))]
fn parse_subs(buffer: &[u8], path: &Path, subs: &mut SubsTable) -> Result<()> {
    // C `isspace` in the C locale; `u8::is_ascii_whitespace` leaves
    // out `\v`.
    let is_space = |b: &u8| matches!(b, b' ' | b'\t'..=b'\r');
    let first = subs.len();
    for line in buffer.split(|&b| b == b'\n') {
        // C string functions stop at a NUL.
        let line = line.split(|&b| b == 0).next().unwrap_or_default();
        let mut tokens = line.split(is_space).filter(|t| !t.is_empty());
        let Some(src) = tokens.next() else { continue };
        if src[0] == b'#' {
            continue;
        }
        let Some(dst) = tokens.next() else { continue };
        let Some(sub) = Sub::new(src, dst) else {
            log::error!(
                "{}: '*' in substitution source '{}' is not a whole path component",
                path.display(),
                String::from_utf8_lossy(src)
            );
            subs.truncate(first);
            return Err(Error::from_io_path(
                "subs_init",
                path,
                std::io::Error::from_raw_os_error(rustix::io::Errno::INVAL.raw_os_error()),
            ));
        };
        subs.push(sub);
    }
    subs[first..].reverse();
    Ok(())
}

/// Which nodes of a `.bin.ra` archive a load with `prefix`
/// ([`LabelFileBuilder::subset`]) keeps. A node below the root whose
/// stem is not the prefix's component is left out with everything under
/// it, as [`LabelFile::insert_spec`] leaves out a text spec whose first
/// stem differs; the root's own specs are kept. Fails on a node whose
/// parent does not come before it.
fn subset_keep(
    nodes: &[crate::fcontext_bin_ra::RaNode],
    prefix: Option<&str>,
) -> Result<Vec<bool>> {
    let mut keep = Vec::with_capacity(nodes.len());
    for (i, node) in nodes.iter().enumerate() {
        let kept = match node.parent {
            // The root, or a node the writer never emits (a second node
            // without a parent), which the graft places below the root.
            None if i == 0 => true,
            None => prefix.is_none_or(|p| p[1..] == *node.stem),
            Some(p) => {
                let parent_kept = *keep
                    .get(p as usize)
                    .ok_or_else(|| Error::invalid_data("bin_ra: dangling parent"))?;
                let below_root = p == 0 && nodes[0].parent.is_none();
                parent_kept && (!below_root || prefix.is_none_or(|x| x[1..] == *node.stem))
            }
        };
        keep.push(kept);
    }
    Ok(keep)
}

/// Refuse a [`LabelFileBuilder::subset`] that is not `/` and one path
/// component, as a text load does.
fn check_subset(prefix: Option<&str>) -> Result<()> {
    if let Some(prefix) = prefix {
        if !prefix.starts_with('/') || prefix.len() < 2 || prefix[1..].contains('/') {
            log::error!("invalid file_contexts subset: {}", prefix);
            return Err(Error::invalid_data("process_text: invalid prefix."));
        }
    }
    Ok(())
}

/// The first three fields of a text `file_contexts` line, as
/// libselinux 3.12's `read_spec_entries` reads them; `Ok(None)` for a
/// blank line or a comment.
///
/// The line ends at its first NUL byte, since libselinux handles it as
/// a C string. Fields are split on C `isspace` bytes. A comment or
/// blank line is skipped before any field is checked, and only the
/// three fields read must be UTF-8 (bc9969fc): a comment, or a fourth
/// field, may hold any bytes.
fn spec_fields(line: &[u8]) -> std::result::Result<Option<Vec<&str>>, std::str::Utf8Error> {
    let line = line.split(|&b| b == 0).next().unwrap_or_default();
    let mut fields = crate::text::fields(line);
    let Some(first) = fields.next() else {
        return Ok(None);
    };
    if first.starts_with(b"#") {
        return Ok(None);
    }
    std::iter::once(first)
        .chain(fields)
        .take(3)
        .map(std::str::from_utf8)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map(Some)
}

/// `path` with `.<suffix>` appended, as libselinux's `rolling_append`
/// and `"%s.subs"` build sibling names. Unlike `Path::with_extension`,
/// an existing extension is kept: `x.fc` gives `x.fc.local`.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".");
    s.push(suffix);
    PathBuf::from(s)
}

/// The files [`open_file`] chooses among, in order: `path`, the
/// libselinux-compiled `path.bin`, and `path.rctx`.
///
/// `.rctx` is a name only rsguard looks for, kept from earlier rsguard
/// versions, which read it instead of `.bin`. Its content may be any
/// format the loader accepts (text, v5 or v6), told apart by magic like
/// the other two.
fn file_candidates(path: &Path) -> [PathBuf; 3] {
    [
        path.to_path_buf(),
        with_suffix(path, "bin"),
        with_suffix(path, "rctx"),
    ]
}

/// Open one of [`file_candidates`], picking the newest (or with
/// `open_oldest`, the oldest) by `st_mtime` in seconds, as libselinux's
/// `open_file` does for `path` and `path.bin`. libselinux keeps the
/// first candidate found and replaces it when
/// `open_oldest ^ (later_mtime >= kept_mtime)`, so on equal mtimes the
/// newest pick is the last candidate (`.rctx`, else `.bin`) and the
/// oldest pick is the text file. Without a `.rctx` the choice is
/// libselinux's.
///
/// As in libselinux 3.12 (a4509834), only candidates this process can
/// read take part, so a newer `.bin` it may not read does not hide the
/// text next to it. With none left, the error is `EACCES` if a
/// candidate was refused (by `stat` or by the read check), else
/// `ENOENT`.
fn open_file(path: &Path, open_oldest: bool) -> Result<(File, PathBuf)> {
    use crate::config::{read_access, ReadAccess};
    use std::os::unix::fs::MetadataExt;

    let mut found: Option<(PathBuf, Metadata)> = None;
    let mut refused = false;
    for candidate in file_candidates(path) {
        let meta = match metadata(&candidate) {
            Ok(meta) => meta,
            Err(e) => {
                refused |= e.raw_os_error() == Some(rustix::io::Errno::ACCESS.raw_os_error());
                continue;
            }
        };
        if read_access(&candidate) == ReadAccess::Refused {
            refused = true;
            continue;
        }
        let replace = match &found {
            None => true,
            Some((_, kept)) => open_oldest ^ (meta.mtime() >= kept.mtime()),
        };
        if replace {
            found = Some((candidate, meta));
        }
    }

    let Some((selected, _)) = found else {
        return Err(Error::from_io_path(
            "open_file",
            path,
            crate::config::not_found_in_roots(refused),
        ));
    };
    let file =
        File::open(&selected).map_err(|e| Error::from_io_path("File::open", &selected, e))?;
    Ok((file, selected))
}

/// The format of a `file_contexts` input, chosen from the byte order
/// of its magic word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputLayout {
    /// v6 (TREE_LAYOUT), written `htobe*`: big-endian.
    V6,
    /// v1–v5 (flat), written in the writer's native byte order. Read
    /// only on a little-endian host (every rsguard target).
    V5,
    /// Anything else, including input shorter than the magic.
    Text,
}

impl InputLayout {
    /// The magic (0xf97cff8a) is not a byte palindrome, so the BE and LE
    /// checks are mutually exclusive; a text file matches neither.
    fn of(first4: Option<[u8; 4]>) -> Self {
        match first4 {
            Some(b) if u32::from_be_bytes(b) == SELINUX_MAGIC_COMPILED_FCONTEXT => Self::V6,
            Some(b)
                if cfg!(target_endian = "little")
                    && u32::from_le_bytes(b) == SELINUX_MAGIC_COMPILED_FCONTEXT =>
            {
                Self::V5
            }
            _ => Self::Text,
        }
    }

    /// Read the magic at offset 0 of `file` without moving its position.
    /// libselinux's `fcontext_is_binary` peeks the same way (and seeks
    /// back to 0); its `process_file` then maps v6 with `load_mmap`,
    /// skips v5 as an old format, and reads anything else through stdio.
    fn of_file(file: &File, path: &Path) -> Result<Self> {
        use std::os::unix::fs::FileExt;

        let mut magic = [0u8; 4];
        match file.read_exact_at(&mut magic, 0) {
            Ok(()) => Ok(Self::of(Some(magic))),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(Self::Text),
            Err(e) => Err(Error::from_io_path("read", path, e)),
        }
    }
}

/// Read `file` from its current position: 0 for the `File` that
/// [`open_file`] returns, which [`InputLayout::of_file`] does not move.
fn read_all(file: &File, path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;

    let mut reader = file;
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| Error::from_io_path("read", path, e))?;
    Ok(buf)
}

/// Why [`build_byte_dfa`] failed.
#[derive(Debug)]
pub(crate) enum DfaBuildError {
    Syntax(Box<regex_syntax::Error>),
    Nfa(thompson::BuildError),
    Dfa(BuildError),
}

impl std::fmt::Display for DfaBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DfaBuildError::Syntax(e) => e.fmt(f),
            DfaBuildError::Nfa(e) => e.fmt(f),
            DfaBuildError::Dfa(e) => e.fmt(f),
        }
    }
}

/// Build a `regex-automata` dense DFA that matches `pattern` against a
/// whole key, on raw bytes (so `(?-u)` patterns and non-UTF-8 paths
/// work).
///
/// The parsed pattern is placed between a start and an end assertion,
/// as `^(?:pattern)$` would place it. This is libselinux 3.12's
/// anchoring (c42116d3, `PCRE2_EXTRA_MATCH_LINE`). Up to 3.11,
/// libselinux compiled the string `^pattern$`, so a top-level `|`
/// anchored only its first and last branches. The wrapping is done on
/// the parsed pattern, not on the string: a string wrap would make
/// `a)|(b` valid, and a `(?x)` comment would swallow the closing `)$`.
#[allow(clippy::result_large_err)]
fn build_byte_dfa(pattern: &str) -> std::result::Result<DFA<Vec<u32>>, DfaBuildError> {
    use regex_syntax::hir::{Hir, Look};

    let config = syntax::Config::new()
        .utf8(false)
        // libselinux compiles with PCRE2_DOTALL — `.` matches a '\n'
        // byte. Patterns from `compat_translate` already carry the
        // inline `(?s)` flag, but set the default here too so a raw
        // pattern built directly stays consistent.
        .dot_matches_new_line(true);
    let hir =
        syntax::parse_with(pattern, &config).map_err(|e| DfaBuildError::Syntax(Box::new(e)))?;
    let whole = Hir::concat(vec![Hir::look(Look::Start), hir, Hir::look(Look::End)]);
    let nfa = thompson::Compiler::new()
        .configure(thompson::Config::new().utf8(false))
        .build_from_hir(&whole)
        .map_err(DfaBuildError::Nfa)?;
    DenseBuilder::new()
        .build_from_nfa(&nfa)
        .map_err(DfaBuildError::Dfa)
}

/// Why [`scan_literal_prefix`] stopped before the end of a pattern —
/// surfaced so each caller can emit its own diagnostic.
enum MetaStop {
    /// A bare (unescaped) metacharacter: `.`, `*`, `[`, …
    Metachar,
    /// `c` followed a backslash but is not in the curated de-escape set.
    UnsupportedEscape(char),
    /// The pattern ended immediately after a backslash.
    DanglingEscape,
}

/// The de-escaped literal prefix of a file-context pattern, plus why the
/// scan stopped. `text`'s **byte** length is exactly libselinux
/// `regex_has_meta_chars`'s `plen`; `stop` is `None` iff the whole pattern
/// is a literal (then `text` is the complete de-escaped string).
struct LiteralPrefix {
    text: String,
    stop: Option<MetaStop>,
}

/// Single source of truth for "what counts as a metacharacter" and "which
/// `\`-escapes de-escape to a literal byte", shared by
/// [`regex_has_meta_chars`] (which wants the prefix length) and
/// [`regex_simplify`] (which wants the de-escaped literal). Keeping the
/// curated metacharacter/escape sets in one place stops the two callers
/// from silently drifting apart — they MUST match libselinux
/// `regex_has_meta_chars` byte-for-byte.
///
/// `text` is built by byte length, not `char` count, so it lines up with
/// `literal_match.len()` and with byte offsets into `regex_str`. Counting
/// `char`s would over/under-shoot on any non-ASCII path and break the
/// `prefix_len == literal_match.len()` invariant downstream.
fn scan_literal_prefix(regex: &str) -> LiteralPrefix {
    let mut text = String::with_capacity(regex.len());
    let mut chars = regex.chars();

    while let Some(c) = chars.next() {
        match c {
            '.' | '^' | '$' | '?' | '*' | '+' | '|' | '[' | '(' | '{' | ']' | ')' | '}' => {
                return LiteralPrefix {
                    text,
                    stop: Some(MetaStop::Metachar),
                };
            }
            '\\' => match chars.next() {
                // curated list of supported characters: push the
                // de-escaped `next`, not the backslash.
                Some(
                    next @ ('.' | '^' | '$' | '?' | '*' | '+' | '|' | '[' | '(' | '{' | ']' | ')'
                    | '}' | '-' | '_' | ','),
                ) => {
                    text.push(next);
                }
                Some(next) => {
                    return LiteralPrefix {
                        text,
                        stop: Some(MetaStop::UnsupportedEscape(next)),
                    };
                }
                None => {
                    return LiteralPrefix {
                        text,
                        stop: Some(MetaStop::DanglingEscape),
                    };
                }
            },
            _ => text.push(c),
        }
    }

    LiteralPrefix { text, stop: None }
}

fn regex_has_meta_chars(regex: &str, path: &Path, lineno: usize) -> (usize, bool) {
    let scan = scan_literal_prefix(regex);
    if let Some(MetaStop::UnsupportedEscape(next)) = scan.stop {
        log::info!("{}:  line {} has unsupported escaped character {} ({:#x}) for literal matching, continuing using regex",
            path.display(), lineno,
            if next.is_ascii() && !next.is_ascii_control() { next } else { '?' },
            next as u32);
    }
    (scan.text.len(), scan.stop.is_some())
}

fn regex_simplify(regex: &str, path: &Path, lineno: usize) -> Option<String> {
    let scan = scan_literal_prefix(regex);
    match scan.stop {
        // Fully literal — `text` is the complete de-escaped string.
        None => Some(scan.text),
        Some(MetaStop::DanglingEscape) => {
            log::warn!(
                "{}:  line {} has unsupported final escape character",
                path.display(),
                lineno
            );
            None
        }
        // Metachar / unsupported escape: `regex_has_meta_chars` already
        // reported the notable occurrences, so stay quiet here.
        Some(_) => None,
    }
}

#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "android"))]
mod tests {
    use super::*;

    fn init_logger() {
        // `env_logger` is a `cfg(target_os = "linux")` dev-dep; on
        // Android this is a no-op so the pure tests that call it still
        // compile and run.
        #[cfg(target_os = "linux")]
        {
            let _ = env_logger::builder()
                .is_test(true)
                .filter_level(log::LevelFilter::Debug)
                .try_init();
        }
    }

    #[test]
    fn test_label_file_new() {
        init_logger();
        if !std::path::Path::new("/etc/selinux/config").exists() {
            log::warn!("SELinux not installed on this host, skipping");
            return;
        }
        let label_file = LabelFile::open_default().unwrap();
        // Different distros set different SELINUXTYPE values (Fedora =
        // "targeted", refpolicy-based "default", etc.). Derive the
        // expected path from the live config rather than hardcoding.
        let Ok(selinux) = crate::init::Selinux::as_self() else {
            return;
        };
        let expected = selinux.policy_root().join("contexts/files/file_contexts");
        assert_eq!(label_file.paths(), [expected]);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_compare_with_libselinux_basic_paths() {
        init_logger();

        // Check if SELinux is available on this system
        if !std::path::Path::new("/etc/selinux/config").exists() {
            log::warn!("SELinux not available on this system, skipping comparison test");
            return;
        }

        // Initialize our implementation
        let label_file = match LabelFile::open_default() {
            Ok(lf) => lf,
            Err(e) => {
                log::warn!("Failed to create LabelFile: {}, skipping test", e);
                return;
            }
        };

        // Initialize libselinux with File backend
        let libselinux_handle =
            match selinux::label::Labeler::<selinux::label::back_end::File>::restorecon_default(
                false,
            ) {
                Ok(handle) => handle,
                Err(e) => {
                    log::warn!("Failed to create libselinux Labeler: {}, skipping test", e);
                    return;
                }
            };

        // Test common file paths
        let test_paths = vec![
            "/bin/bash",
            "/etc/passwd",
            "/home/user/file.txt",
            "/usr/bin/ls",
            "/var/log/messages",
            "/tmp/test.tmp",
            "/dev/null",
            "/proc/self/status",
        ];

        let mut matches = 0;
        let mut total_tests = 0;

        for path in test_paths {
            total_tests += 1;

            // Get result from libselinux
            let libselinux_result = libselinux_handle.look_up_by_path(path, None);

            match libselinux_result {
                Ok(libselinux_context) => {
                    match libselinux_context.to_c_string() {
                        Ok(Some(c_str)) => {
                            let context_str = c_str.to_string_lossy();
                            log::info!("Path: {}, libselinux context: {}", path, context_str);

                            // Cross-check our lookup against libselinux.
                            match label_file.lookup(path, 0) {
                                Ok(record) if record.raw() == context_str => matches += 1,
                                Ok(record) => log::warn!(
                                    "Mismatch for {}: ours={}, libselinux={}",
                                    path,
                                    record.raw(),
                                    context_str
                                ),
                                Err(e) => log::warn!("Our lookup failed for {}: {}", path, e),
                            }
                        }
                        Ok(None) => {
                            log::info!("Path: {}, libselinux context: (empty)", path);
                        }
                        Err(e) => {
                            log::warn!("Failed to convert context to string for {}: {}", path, e);
                        }
                    }
                }
                Err(e) => {
                    log::warn!("libselinux failed for {}: {}", path, e);
                }
            }
        }

        log::info!(
            "Comparison test completed. {}/{} paths matched libselinux",
            matches,
            total_tests
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_file_contexts_loading_comparison() {
        init_logger();

        // Check if SELinux is available on this system
        if !std::path::Path::new("/etc/selinux/config").exists() {
            log::warn!("SELinux not available on this system, skipping test");
            return;
        }

        // Test that our file_contexts loading produces reasonable results
        let label_file = match LabelFile::open_default() {
            Ok(lf) => lf,
            Err(e) => {
                log::warn!("Failed to create LabelFile: {}, skipping test", e);
                return;
            }
        };

        // Verify we loaded some specifications
        assert!(
            label_file.num_specs() > 0,
            "Should have loaded some specifications"
        );
        log::info!("Loaded {} specifications", label_file.num_specs());

        // Verify the root node has children (directory structure)
        assert!(
            !label_file.root.children.is_empty(),
            "Root should have child nodes"
        );
        log::info!("Root has {} child nodes", label_file.root.children.len());

        // Log some statistics about what we loaded
        let mut total_regex_specs = 0;
        let mut total_literal_specs = 0;

        fn count_specs(node: &SpecNode, regex_count: &mut usize, literal_count: &mut usize) {
            *regex_count += node.regex_specs.len();
            *literal_count += node.literal_specs.len();

            for child in &node.children {
                count_specs(child, regex_count, literal_count);
            }
        }

        count_specs(
            &label_file.root,
            &mut total_regex_specs,
            &mut total_literal_specs,
        );

        log::info!("Total regex specs: {}", total_regex_specs);
        log::info!("Total literal specs: {}", total_literal_specs);

        assert_eq!(
            total_regex_specs + total_literal_specs,
            label_file.num_specs(),
            "Spec counts should match"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_regex_compilation() {
        init_logger();

        // Test some common regex patterns that should compile successfully
        let test_patterns = vec![
            r"/bin/.*",
            r"/etc/passwd",
            r"/home/[^/]+/.*",
            r"/tmp/.*\.tmp",
            r"/dev/(null|zero|random)",
        ];

        for pattern in test_patterns {
            let regex_spec = RegexSpec {
                regex_str: std::borrow::Cow::Owned(pattern.to_string()),
                ..Default::default()
            };

            match regex_spec.regex() {
                Ok(_) => {
                    log::info!("✓ Successfully compiled regex: {}", pattern);
                }
                Err(e) => {
                    log::error!("✗ Failed to compile regex {}: {}", pattern, e);
                    panic!("Regex compilation should succeed for: {}", pattern);
                }
            }
        }
    }

    #[test]
    fn test_regex_has_meta_chars() {
        let test_cases = vec![
            ("/bin/bash", (9, false)),
            (r"/bin/.*", (5, true)),
            (r"/etc/pass\+wd", (12, false)), // \+ is escaped, so it's treated as literal +
            ("/home/user/file.txt", (15, true)), // Contains . which is a meta character
            ("/home/user/file_txt", (19, false)), // No meta characters
            (r"/tmp/[a-z]+\.tmp", (5, true)),
        ];

        for (regex, expected) in test_cases {
            let result = regex_has_meta_chars(regex, Path::new("test"), 1);
            assert_eq!(result, expected, "Failed for regex: {}", regex);
        }
    }

    /// An empty `LabelFile` that has not loaded anything, for tests that
    /// drive the `process_*` loaders directly.
    fn empty_label(validating: bool) -> LabelFile {
        LabelFile::empty(
            Vec::new(),
            SubsTable::new(),
            SubsTable::new(),
            validating.then_some(None),
        )
    }

    /// Load a text `file_contexts` buffer without touching the
    /// filesystem, so the test runs on hosts without `/etc/selinux`.
    fn label_from_text(buf: &str) -> LabelFile {
        LabelFile::from_bytes(buf.as_bytes()).expect("load synthetic buffer")
    }

    // ---- validate(true): compat_validate ---------------------------------

    /// One literal and one regex spec, both labeled `ctx`. The two
    /// branches of `insert_spec` call `compat_validate` separately.
    fn validate_fixture(ctx: &str) -> String {
        format!("/vtest/lit\t{ctx}\n/vtest/re(/.*)?\t{ctx}\n")
    }

    /// Without SELinux the kernel cannot check a context, so a validating
    /// load fails, as libselinux's does (`security_check_context` returns
    /// ENOENT). The error is the SELinux-unavailable one passed through,
    /// not a panic (the literal branch used to hit `unimplemented!`) and
    /// not an `InvalidSpecContext` blaming the spec.
    #[test]
    fn validate_without_selinux_passes_through_init_error() {
        if !crate::selinux_disabled_or_skip() {
            return;
        }
        for line in [
            "/vtest/lit\tsystem_u:object_r:etc_t:s0\n",
            "/vtest/re(/.*)?\tsystem_u:object_r:etc_t:s0\n",
        ] {
            let mut lf = empty_label(true);
            let err = lf
                .process_text(line.as_bytes(), None, Path::new("<memory>"), 0)
                .unwrap_err();
            assert!(
                !matches!(err, Error::InvalidSpecContext { .. }),
                "{line:?}: got {err:?}"
            );
            assert!(lf.validated_contexts.is_empty());
        }
    }

    /// `<<none>>` is never sent to the kernel, so a validating load of a
    /// `<<none>>`-only file succeeds with or without SELinux.
    #[test]
    fn validate_skips_none_context() {
        let mut lf = empty_label(true);
        lf.process_text(
            validate_fixture("<<none>>").as_bytes(),
            None,
            Path::new("<memory>"),
            0,
        )
        .expect("<<none>> needs no kernel check");
        assert_eq!(lf.num_specs(), 2);
        assert!(lf.validated_contexts.is_empty());
    }

    /// A non-validating load never consults the kernel, so a context no
    /// policy defines still loads.
    #[test]
    fn non_validating_load_does_not_check_context() {
        let mut lf = empty_label(false);
        lf.process_text(
            validate_fixture("system_u:object_r:rsguard_no_such_t:s0").as_bytes(),
            None,
            Path::new("<memory>"),
            0,
        )
        .expect("validate(false) must not check contexts");
        assert_eq!(lf.num_specs(), 2);
    }

    /// A context the policy rejects fails the load, reporting the file
    /// and 1-based line of the offending spec (comment lines count).
    #[test]
    fn validate_rejects_unknown_type_with_line() {
        if !crate::selinux_enabled_or_skip() {
            return;
        }
        let ctx = "system_u:object_r:rsguard_no_such_t:s0";
        for spec in ["/vtest/lit", "/vtest/re(/.*)?"] {
            let mut lf = empty_label(true);
            let buf = format!("# header\n{spec}\t{ctx}\n");
            let err = lf
                .process_text(buf.as_bytes(), None, Path::new("<memory>"), 0)
                .unwrap_err();
            match err {
                Error::InvalidSpecContext {
                    path,
                    lineno,
                    context,
                } => {
                    assert_eq!(path, Path::new("<memory>"));
                    assert_eq!(lineno, Some(2), "{spec}");
                    assert_eq!(context, ctx);
                }
                other => panic!("{spec}: expected InvalidSpecContext, got {other:?}"),
            }
        }
    }

    /// A kernel-issued context validates, and repeated use of one
    /// context costs a single kernel check.
    #[test]
    fn validate_accepts_current_context_once() {
        if !crate::selinux_enabled_or_skip() {
            return;
        }
        let Ok(me) = crate::SecurityContext::current() else {
            return;
        };
        let mut lf = empty_label(true);
        lf.process_text(
            validate_fixture(me.raw()).as_bytes(),
            None,
            Path::new("<memory>"),
            0,
        )
        .expect("kernel-issued context must validate");
        assert_eq!(lf.num_specs(), 2);
        assert_eq!(lf.validated_contexts.len(), 1);
    }

    /// v5 `.bin` specs go through `insert_spec`, so they are validated
    /// like text, with the 1-based spec index standing in for the line.
    /// The fixture's types (`reg_t`, `dir_t`, …) are made up, so the load
    /// fails on every host — for a different reason on each.
    #[test]
    fn validate_v5_bin_rejects_fixture() {
        let bin = include_bytes!("../tests/corpus/typed_kinds.v5.fc.bin");
        let mut lf = empty_label(true);
        let err = lf.process_binary_v5(bin, Path::new("<v5>"), 0).unwrap_err();
        if crate::Selinux::is_enabled() {
            assert!(
                matches!(
                    err,
                    Error::InvalidSpecContext {
                        lineno: Some(_),
                        ..
                    }
                ),
                "got {err:?}"
            );
        } else {
            assert!(
                !matches!(err, Error::InvalidSpecContext { .. }),
                "got {err:?}"
            );
        }
    }

    /// v6 `.bin` contexts are checked before the tree is grafted, so a
    /// rejected file adds no specs. Same made-up fixture types as the v5
    /// test; v6 reports no line number.
    #[test]
    fn validate_v6_bin_rejects_fixture_before_graft() {
        let bin = include_bytes!("../tests/corpus/typed_kinds.fc.bin");
        let mut lf = empty_label(true);
        let err = lf.process_binary(bin, Path::new("<v6>"), 0).unwrap_err();
        if crate::Selinux::is_enabled() {
            assert!(
                matches!(err, Error::InvalidSpecContext { lineno: None, .. }),
                "got {err:?}"
            );
        } else {
            assert!(
                !matches!(err, Error::InvalidSpecContext { .. }),
                "got {err:?}"
            );
        }
        assert_eq!(lf.num_specs(), 0, "rejected file must not be grafted");

        let mut lf = empty_label(false);
        lf.process_binary(bin, Path::new("<v6>"), 0)
            .expect("validate(false) must not check contexts");
        assert_eq!(lf.num_specs(), 8);
    }

    // ---- validate(true): duplicate specs ---------------------------------

    fn duplicate_of(buf: &str) -> Option<(String, FileKind, String, String)> {
        match label_from_text(buf).check_no_duplicate_specs(true, |_| Path::new("<memory>")) {
            Ok(()) => None,
            Err(Error::DuplicateSpec {
                spec,
                file_kind,
                first,
                second,
                ..
            }) => Some((spec, file_kind, first, second)),
            Err(other) => panic!("expected DuplicateSpec, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_literal_same_kind_is_rejected() {
        let dup = duplicate_of("/etc/a\t--\tu:r:a_t:s0\n/etc/a\t--\tu:r:b_t:s0\n");
        assert_eq!(
            dup,
            Some((
                "/etc/a".to_owned(),
                FileKind::Regular,
                "u:r:a_t:s0".to_owned(),
                "u:r:b_t:s0".to_owned()
            ))
        );
        // Same context twice is still a duplicate.
        assert!(duplicate_of("/etc/a\tu:r:a_t:s0\n/etc/a\tu:r:a_t:s0\n").is_some());
    }

    #[test]
    fn duplicate_literal_kind_overlap_rules() {
        // Distinct kinds do not overlap.
        assert_eq!(
            duplicate_of("/etc/a\t-d\tu:r:a_t:s0\n/etc/a\t--\tu:r:b_t:s0\n"),
            None
        );
        // An unrestricted spec overlaps every kind, in either order.
        assert!(duplicate_of("/etc/a\t-d\tu:r:a_t:s0\n/etc/a\tu:r:b_t:s0\n").is_some());
        assert!(duplicate_of("/etc/a\tu:r:b_t:s0\n/etc/a\t-d\tu:r:a_t:s0\n").is_some());
        // Different paths never collide.
        assert_eq!(
            duplicate_of("/etc/a\tu:r:a_t:s0\n/etc/b\tu:r:a_t:s0\n"),
            None
        );
    }

    #[test]
    fn duplicate_regex_rules() {
        assert!(duplicate_of("/var/a(/.*)?\tu:r:a_t:s0\n/var/a(/.*)?\tu:r:b_t:s0\n").is_some());
        assert_eq!(
            duplicate_of("/var/a(/.*)?\t-d\tu:r:a_t:s0\n/var/a(/.*)?\t--\tu:r:b_t:s0\n"),
            None
        );
        // Same match set, different spelling: libselinux compares the
        // pattern string, not its language.
        assert_eq!(
            duplicate_of("/var/a(/.*)?\tu:r:a_t:s0\n/var/a(/.+)?\tu:r:b_t:s0\n"),
            None
        );
    }

    /// `representative.fc` lists `/var/log/.*` once as `-l` and once
    /// unrestricted. libselinux 3.8 rejects that pair in a validating load
    /// ("Multiple same specifications for symlink /var/log/.*", EINVAL),
    /// so the corpus doubles as a regression fixture for the `All` rule.
    #[test]
    fn repository_corpora_duplicates() {
        let dup = duplicate_of(include_str!("../tests/corpus/representative.fc"));
        assert_eq!(
            dup.map(|(spec, kind, ..)| (spec, kind)),
            Some(("/var/log/.*".to_owned(), FileKind::Symlink))
        );
        assert_eq!(
            duplicate_of(include_str!("../tests/corpus/typed_kinds.fc")),
            None
        );
    }

    #[test]
    fn lookup_literal_match() {
        let lf = label_from_text(
            "/etc/passwd\tsystem_u:object_r:passwd_file_t:s0\n\
             /etc/shadow\tsystem_u:object_r:shadow_t:s0\n",
        );
        let rec = lf.lookup("/etc/passwd", 0).unwrap();
        assert_eq!(rec.raw(), "system_u:object_r:passwd_file_t:s0");
    }

    #[test]
    fn lookup_regex_match() {
        let lf = label_from_text(
            "/bin/.*\tsystem_u:object_r:bin_t:s0\n\
             /var/log/.*\tsystem_u:object_r:log_t:s0\n",
        );
        let rec = lf.lookup("/bin/bash", 0).unwrap();
        assert_eq!(rec.raw(), "system_u:object_r:bin_t:s0");
        let rec = lf.lookup("/var/log/messages", 0).unwrap();
        assert_eq!(rec.raw(), "system_u:object_r:log_t:s0");
    }

    #[test]
    fn lookup_longest_prefix_wins() {
        let lf = label_from_text(
            "/usr(/.*)?\tsystem_u:object_r:usr_t:s0\n\
             /usr/bin(/.*)?\tsystem_u:object_r:bin_t:s0\n",
        );
        let rec = lf.lookup("/usr/bin/ls", 0).unwrap();
        assert_eq!(rec.raw(), "system_u:object_r:bin_t:s0");
    }

    #[test]
    fn lookup_literal_beats_regex_at_same_prefix() {
        // The literal /etc/passwd should win over the broad /etc/.* even
        // though the regex's textual position is later.
        let lf = label_from_text(
            "/etc/.*\tsystem_u:object_r:etc_t:s0\n\
             /etc/passwd\tsystem_u:object_r:passwd_file_t:s0\n",
        );
        let rec = lf.lookup("/etc/passwd", 0).unwrap();
        assert_eq!(rec.raw(), "system_u:object_r:passwd_file_t:s0");
    }

    #[test]
    fn lookup_file_kind_filter() {
        // The directory-specific rule should win over the catch-all when
        // the caller's mode says we're labelling a directory.
        let lf = label_from_text(
            "/data(/.*)?\tsystem_u:object_r:data_t:s0\n\
             /data\t-d\tsystem_u:object_r:data_dir_t:s0\n",
        );
        // Use the crate's own portable `u32` `S_IFDIR` constant rather
        // than `libc::S_IFDIR`, whose width varies by target (`u16` on
        // 32-bit Android, `u32` elsewhere) and would force a cast.
        let rec = lf.lookup("/data", crate::stringrep::S_IFDIR).unwrap();
        assert_eq!(rec.raw(), "system_u:object_r:data_dir_t:s0");
    }

    #[test]
    fn lookup_none_returns_notfound() {
        let lf = label_from_text(
            "/never/.*\t<<none>>\n\
             /never\t<<none>>\n",
        );
        let err = lf.lookup("/never/foo", 0).err();
        assert!(err.is_some());
    }

    #[test]
    fn lookup_unmatched_path() {
        let lf = label_from_text("/bin/.*\tsystem_u:object_r:bin_t:s0\n");
        assert!(lf.lookup("/nothing/matches", 0).is_err());
    }

    #[test]
    fn partial_match_under_known_prefix() {
        let lf = label_from_text(
            "/var/log/messages\tsystem_u:object_r:log_t:s0\n\
             /var/log/.*\tsystem_u:object_r:log_t:s0\n",
        );
        assert!(lf.partial_match("/var/log").unwrap());
    }

    #[test]
    fn partial_match_unknown_prefix() {
        let lf = label_from_text("/bin/.*\tsystem_u:object_r:bin_t:s0\n");
        assert!(!lf.partial_match("/never/").unwrap());
    }

    #[test]
    fn partial_match_divergent_prefix_inside_known_root() {
        // A pattern under /var/log/ exists, but the queried prefix
        // diverges at the second segment. The byte-by-byte DFA walk
        // must reach a dead state and the tree descent must fail to
        // find a child, jointly producing false.
        let lf = label_from_text(
            "/var/log/messages\tsystem_u:object_r:log_t:s0\n\
             /var/log/.*\tsystem_u:object_r:log_t:s0\n",
        );
        assert!(!lf.partial_match("/var/spool").unwrap());
    }

    #[test]
    fn partial_match_regex_dfa_rejects_incompatible_continuation() {
        // Only literal-prefix-bound specs. Prefix "/usr/sbin/" cannot
        // extend any of them; both the literal startswith check and
        // the regex DFA walk should agree it's a miss.
        let lf = label_from_text(
            "/usr/bin/ls\tsystem_u:object_r:bin_t:s0\n\
             /usr/bin/.*\tsystem_u:object_r:bin_t:s0\n",
        );
        assert!(!lf.partial_match("/usr/sbin/").unwrap());
    }

    #[test]
    fn lookup_best_match_picks_longest_prefix_across_aliases() {
        // `/usr/local(/.*)?` and `/opt(/.*)?` both regex specs. The
        // alias on /usr/local should win over the canonical /opt
        // because its fixed prefix is longer — and crucially the
        // *line number* of /opt is greater, so a buggy implementation
        // using lineno as the tiebreak would silently pick /opt.
        let lf = label_from_text(
            "/usr/local(/.*)?\tsystem_u:object_r:usrlocal_t:s0\n\
             /opt(/.*)?\tsystem_u:object_r:opt_t:s0\n",
        );
        let rec = lf
            .lookup_best_match("/opt/x", &["/usr/local/x"], 0)
            .unwrap();
        assert_eq!(rec.raw(), "system_u:object_r:usrlocal_t:s0");
    }

    #[test]
    fn lookup_best_match_literal_short_circuits() {
        // A literal match on any alias must beat a regex on the
        // canonical key, regardless of prefix_len.
        let lf = label_from_text(
            "/usr/bin/ls\tsystem_u:object_r:bin_t:s0\n\
             /var(/.*)?\tsystem_u:object_r:var_t:s0\n",
        );
        let rec = lf
            .lookup_best_match("/var/anything", &["/usr/bin/ls"], 0)
            .unwrap();
        assert_eq!(rec.raw(), "system_u:object_r:bin_t:s0");
        assert!(rec.is_literal);
    }

    #[test]
    fn lookup_best_match_all_fail_returns_first_error() {
        let lf = label_from_text("/bin/.*\tsystem_u:object_r:bin_t:s0\n");
        let err = lf.lookup_best_match("/never", &["/also/never"], 0);
        assert!(err.is_err());
    }

    /// Hand-crafted v6 binary buffer matching the `fcontext_bin`
    /// test fixture. Two specs: literal `/etc/passwd` and regex `/bin/.*`.
    fn synth_v6_bin() -> Vec<u8> {
        synth_v6_bin_with_regex(b"/bin/.*\0")
    }

    /// [`synth_v6_bin`] with another NUL-terminated regex pattern.
    fn synth_v6_bin_with_regex(rg: &[u8]) -> Vec<u8> {
        const MAGIC: u32 = 0xf97c_ff8a;
        let mut buf = Vec::new();
        buf.extend_from_slice(&MAGIC.to_be_bytes());
        buf.extend_from_slice(&6u32.to_be_bytes()); // version
        let rv = b"10.42 2024-01-01";
        buf.extend_from_slice(&(rv.len() as u32).to_be_bytes());
        buf.extend_from_slice(rv);
        let ra = b"8-8-el";
        buf.extend_from_slice(&(ra.len() as u32).to_be_bytes());
        buf.extend_from_slice(ra);
        buf.extend_from_slice(&2u64.to_be_bytes()); // num_specs

        // sidtab: 2 contexts
        buf.extend_from_slice(&2u32.to_be_bytes());
        let c1 = b"system_u:object_r:passwd_file_t:s0";
        buf.extend_from_slice(&(c1.len() as u16).to_be_bytes());
        buf.extend_from_slice(c1);
        let c2 = b"system_u:object_r:bin_t:s0";
        buf.extend_from_slice(&(c2.len() as u16).to_be_bytes());
        buf.extend_from_slice(c2);
        // root spec_node
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.push(0);
        // 1 literal
        buf.extend_from_slice(&1u32.to_be_bytes());
        buf.extend_from_slice(&1u32.to_be_bytes()); // ctx_id
        let r1 = b"/etc/passwd\0";
        buf.extend_from_slice(&(r1.len() as u16).to_be_bytes());
        buf.extend_from_slice(r1);
        buf.extend_from_slice(&(r1.len() as u16).to_be_bytes());
        buf.extend_from_slice(r1);
        buf.push(0); // file_kind = All

        // 1 regex
        buf.extend_from_slice(&1u32.to_be_bytes());
        buf.extend_from_slice(&2u32.to_be_bytes()); // ctx_id
        buf.extend_from_slice(&42u32.to_be_bytes()); // lineno
        buf.extend_from_slice(&(rg.len() as u16).to_be_bytes());
        buf.extend_from_slice(rg);
        buf.extend_from_slice(&5u16.to_be_bytes()); // prefix_len
        buf.push(0); // file_kind
        buf.extend_from_slice(&0u32.to_be_bytes()); // pcre blob

        // 0 children
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf
    }

    #[test]
    fn binary_lookup_round_trip() {
        // Build a LabelFile in-memory by feeding a synthetic v6 buffer
        // through process_binary, then exercise lookup. This is the
        // end-to-end smoke test that proves the fcontext_bin → SpecNode
        // graft + DFA recompile path works.
        let mut lf = empty_label(false);
        let bin = synth_v6_bin();
        lf.process_binary(&bin, Path::new("<bin>"), 0)
            .expect("process_binary on synthetic v6 buffer");

        assert_eq!(lf.num_specs(), 2);

        let rec = lf.lookup("/etc/passwd", 0).expect("literal hit");
        assert_eq!(rec.raw(), "system_u:object_r:passwd_file_t:s0");
        assert!(rec.is_literal);

        let rec = lf.lookup("/bin/bash", 0).expect("regex hit");
        assert_eq!(rec.raw(), "system_u:object_r:bin_t:s0");
        assert!(!rec.is_literal);
    }

    /// A v6 regex that uses a PCRE2-only feature is dropped and counted
    /// as in a text load, rather than failing every lookup that reaches
    /// it with `EINVAL`; a validating load fails.
    #[test]
    fn binary_drops_a_pcre2_only_regex() {
        let bin = synth_v6_bin_with_regex(b"/bin/(?=b).*\0");
        let mut lf = empty_label(false);
        lf.process_binary(&bin, Path::new("<bin>"), 0)
            .expect("process_binary");
        assert_eq!(lf.num_specs(), 1);
        assert_eq!(lf.stats().dropped_specs, 1);
        let err = lf.lookup("/bin/bash", 0).expect_err("no spec left");
        assert_eq!(err.errno(), Some(rustix::io::Errno::NOENT));

        // Validating with a check that rejects every context: the load
        // fails on the PCRE2-only regex before any context is checked,
        // as a text load does.
        let reject_all = || {
            let check: Arc<ValidateFn> = Arc::new(|_| Ok(ContextValidation::Invalid));
            LabelFile::empty(
                Vec::new(),
                SubsTable::new(),
                SubsTable::new(),
                Some(Some(Validator(check))),
            )
        };
        let err = reject_all()
            .process_binary(&bin, Path::new("<bin>"), 0)
            .expect_err("validating load fails");
        assert!(matches!(err, Error::InvalidData { .. }), "{err:?}");

        // A regex that passes regex_compat but does not compile fails a
        // validating load, as in a text load, instead of failing lookups.
        let bin = synth_v6_bin_with_regex(b"/bin/\\Qx\\E.*\0");
        let accept_all: Arc<ValidateFn> = Arc::new(|_| Ok(ContextValidation::Valid));
        let mut lf = LabelFile::empty(
            Vec::new(),
            SubsTable::new(),
            SubsTable::new(),
            Some(Some(Validator(accept_all))),
        );
        let err = lf
            .process_binary(&bin, Path::new("<bin>"), 0)
            .expect_err("validating load compiles every regex");
        assert!(matches!(err, Error::InvalidData { .. }), "{err:?}");
    }

    #[test]
    fn binary_pre_v6_returns_error() {
        // process_file's fallback chain depends on process_binary
        // returning Err on unsupported versions so it can try the
        // sibling text file. Confirm that contract.
        const MAGIC: u32 = 0xf97c_ff8a;
        let mut buf = Vec::new();
        buf.extend_from_slice(&MAGIC.to_be_bytes());
        buf.extend_from_slice(&5u32.to_be_bytes());
        let mut lf = empty_label(false);
        assert!(lf.process_binary(&buf, Path::new("<bin>"), 0).is_err());
    }

    #[test]
    fn lookup_inputno_priority_local_over_base() {
        // Two specs with the same regex but different inputno values.
        // Higher inputno (e.g. local file) must win over base.
        let mut lf = label_from_text("/foo\tsystem_u:object_r:base_t:s0\n");
        // Manually append a second spec at inputno=2 (file_contexts.local)
        // simulating what process_file would do.
        lf.process_text(
            b"/foo\tsystem_u:object_r:local_t:s0\n",
            None,
            Path::new("<memory.local>"),
            2,
        )
        .unwrap();
        let rec = lf.lookup("/foo", 0).unwrap();
        assert_eq!(rec.raw(), "system_u:object_r:local_t:s0");
    }

    /// The subs entry `src dst`.
    fn sub(src: &str, dst: &str) -> Sub {
        Sub::new(src.as_bytes(), dst.as_bytes()).unwrap()
    }

    /// A `*` stands for one non-empty component, as libselinux 3.12's
    /// `selabel_sub_match_wild`; one that is not a whole component is
    /// refused (3340da21).
    #[test]
    fn subs_wildcards_match_one_component() {
        for bad in ["/foo*", "/*x", "/a/b*c/d", "*x"] {
            assert_eq!(Sub::new(bad.as_bytes(), b"/x"), None, "{bad}");
        }
        let apply = |src: &str, key: &str| {
            let s = sub(src, "/dst");
            s.matched_len(key.as_bytes())
                .map(|len| String::from_utf8(s.replace(key.as_bytes(), len)).unwrap())
        };
        let ext = "/var/lib/extensions/*";
        assert_eq!(sub(ext, "/").plen, ext.len() - 1);
        assert_eq!(
            apply(ext, "/var/lib/extensions/foo/usr/bin").as_deref(),
            Some("/dst/usr/bin")
        );
        // A trailing `*` needs the key to go on with `/`.
        assert_eq!(apply(ext, "/var/lib/extensions/foo"), None);
        assert_eq!(apply(ext, "/var/lib/extensions/"), None);
        assert_eq!(apply(ext, "/var/lib/extensions"), None);
        // A `*` inside the source.
        let mid = "/srv/*/www";
        assert_eq!(apply(mid, "/srv/a/www").as_deref(), Some("/dst"));
        assert_eq!(apply(mid, "/srv/a/www/x").as_deref(), Some("/dst/x"));
        assert_eq!(apply(mid, "/srv/a/b/www"), None);
        assert_eq!(apply(mid, "/srv//www"), None);
        assert_eq!(apply(mid, "/srv/a/wwwx"), None);
        // Two of them, and one at the start.
        assert_eq!(apply("/*/*", "/a/b/c").as_deref(), Some("/dst/c"));
        assert_eq!(apply("/*/*", "/a"), None);
        assert_eq!(apply("*", "/a"), None);
        // Without a `*`, the prefix test of 3.11.
        assert_eq!(apply("/a", "/a/b").as_deref(), Some("/dst/b"));
        assert_eq!(apply("/a", "/ab"), None);
    }

    /// A subs file with a `*` that is not a whole component fails the
    /// load, and adds nothing.
    #[cfg(not(target_os = "android"))]
    #[test]
    fn a_partial_wildcard_fails_the_subs_file() {
        let mut subs = vec![sub("/kept", "/x")];
        let err = parse_subs(b"/a /b\n/c* /d\n", Path::new("f.subs"), &mut subs).unwrap_err();
        assert_eq!(err.errno(), Some(rustix::io::Errno::INVAL), "{err}");
        assert_eq!(subs, [sub("/kept", "/x")]);
    }

    #[test]
    fn subs_alias_rewrites_path() {
        let mut lf = label_from_text("/var/log/.*\tsystem_u:object_r:log_t:s0\n");
        lf.subs.push(sub("/logs", "/var/log"));
        let rec = lf.lookup("/logs/messages", 0).unwrap();
        assert_eq!(rec.raw(), "system_u:object_r:log_t:s0");
    }

    /// `.subs` lines read as libselinux 3.11 reads them.
    #[cfg(not(target_os = "android"))]
    #[test]
    fn subs_lines_parse_like_libselinux() {
        let file = b"/a /b\n\
            \t /c\x0b/d trailing # words\n\
            # /commented /out\n\
            /lonely\n\
            /lonely-no-newline-before-nul\0 /x\n\
            \n\
            /l\xffgs /var/log\n\
            /last /e";
        let mut subs = Vec::new();
        parse_subs(file, Path::new("<memory>"), &mut subs).unwrap();
        let got: Vec<(&[u8], &[u8])> = subs
            .iter()
            .map(|s| (s.src.as_slice(), s.dst.as_slice()))
            .collect();
        // Last line first, as libselinux stores them.
        let want: [(&[u8], &[u8]); 4] = [
            (b"/last", b"/e"),
            (b"/l\xffgs", b"/var/log"),
            (b"/c", b"/d"),
            (b"/a", b"/b"),
        ];
        assert_eq!(got, want);
    }

    /// A regex matches the whole key, as `^(?:re)$` (libselinux 3.12):
    /// a top-level `|` does not leave a branch unanchored, an escaped
    /// `\$` still gets the end anchor, and a pattern that only parses
    /// once wrapped is rejected: PCRE2 parses it before wrapping it, and
    /// its compile fails, which fails a lookup that tries it.
    #[test]
    fn regex_matches_the_whole_key() {
        let lf = label_from_text(
            "/.*\tsystem_u:object_r:default_t:s0\n\
             /a|/b\tsystem_u:object_r:alt_t:s0\n\
             /foo.*\\$\tsystem_u:object_r:dollar_t:s0\n",
        );
        let raw = |key: &str| lf.lookup(key, 0).unwrap().raw().to_owned();
        assert_eq!(raw("/a"), "system_u:object_r:alt_t:s0");
        assert_eq!(raw("/b"), "system_u:object_r:alt_t:s0");
        assert_eq!(raw("/abc"), "system_u:object_r:default_t:s0");
        assert_eq!(raw("/x/b"), "system_u:object_r:default_t:s0");
        assert_eq!(raw("/fooX$"), "system_u:object_r:dollar_t:s0");
        assert_eq!(raw("/fooX$Y"), "system_u:object_r:default_t:s0");

        let lf = label_from_text(
            "/.*\tsystem_u:object_r:default_t:s0\n\
             /p)|(/q\tsystem_u:object_r:bad_t:s0\n",
        );
        for key in ["/p", "/q", "/p)|(/q"] {
            let err = lf.lookup(key, 0).expect_err("the lookup fails");
            assert_eq!(err.errno(), Some(rustix::io::Errno::INVAL), "{key}");
        }
    }

    /// `subs` then `subs_dist` on its result, and a `/` destination that
    /// does not double the slash, as libselinux's `selabel_sub_key`.
    #[test]
    fn subs_chain_and_root_destination() {
        let mut lf = label_from_text(
            "/.*\tsystem_u:object_r:default_t:s0\n\
             /etc/passwd\tsystem_u:object_r:passwd_t:s0\n\
             /var/log(/.*)?\tsystem_u:object_r:log_t:s0\n",
        );
        lf.subs.push(sub("/root", "/"));
        lf.subs.push(sub("/a", "/b"));
        lf.dist_subs.push(sub("/b", "/var/log"));
        let raw = |key: &str| lf.lookup(key, 0).unwrap().raw().to_owned();
        assert_eq!(raw("/root/etc/passwd"), "system_u:object_r:passwd_t:s0");
        assert_eq!(raw("/a/x"), "system_u:object_r:log_t:s0");
        assert_eq!(raw("/b/x"), "system_u:object_r:log_t:s0");
    }

    /// Keys are matched as bytes: a path that is not valid UTF-8 goes
    /// through tree descent, regex matching and partial matching like
    /// any other path, as it does in libselinux.
    #[test]
    fn non_utf8_key_is_matched_as_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let lf = label_from_text(
            "/data(/.*)?\tsystem_u:object_r:data_t:s0\n\
             /data/[^/]+/sub\tsystem_u:object_r:sub_t:s0\n",
        );
        let raw = |key: &[u8]| {
            let rec = lf.lookup(OsStr::from_bytes(key), 0).unwrap();
            rec.raw().to_owned()
        };
        assert_eq!(raw(b"/data/\xff\xfe"), "system_u:object_r:data_t:s0");
        assert_eq!(raw(b"/data/\xff/sub"), "system_u:object_r:sub_t:s0");
        assert!(lf.partial_match(OsStr::from_bytes(b"/data/\xff")).unwrap());
        assert!(!lf.partial_match(OsStr::from_bytes(b"/\xff")).unwrap());
        let (digest, _) = lf
            .get_digests_all_partial_matches(OsStr::from_bytes(b"/data/\xff"))
            .unwrap();
        assert_eq!(digest.len(), 20);
    }

    #[test]
    fn non_utf8_subs_entry_is_applied() {
        use std::os::unix::ffi::OsStrExt;
        let mut lf = label_from_text("/var/log/.*\tsystem_u:object_r:log_t:s0\n");
        lf.subs.push(Sub::new(b"/l\xffgs", b"/var/log").unwrap());
        let rec = lf.lookup(OsStr::from_bytes(b"/l\xffgs/x"), 0).unwrap();
        assert_eq!(rec.raw(), "system_u:object_r:log_t:s0");
    }

    #[test]
    fn normalize_key_works_on_bytes() {
        assert_eq!(
            LabelFile::normalize_key(b"/etc//pa\xffss/").as_ref(),
            b"/etc/pa\xffss"
        );
        assert!(matches!(
            LabelFile::normalize_key(b"/etc/passwd"),
            Cow::Borrowed(_)
        ));
        assert_eq!(LabelFile::normalize_key(b"/").as_ref(), b"/");
    }

    #[test]
    fn lookup_accepts_paths() {
        let lf = label_from_text("/etc/passwd\tsystem_u:object_r:passwd_t:s0\n");
        let p = Path::new("/etc/passwd");
        let want = "system_u:object_r:passwd_t:s0";
        assert_eq!(lf.lookup(p, 0).unwrap().raw(), want);
        let rec = lf.lookup_best_match(p, &[Path::new("/never")], 0).unwrap();
        assert_eq!(rec.raw(), want);
    }

    #[test]
    fn digest_for_known_input_matches_sha1() {
        let body = "/bin/.*\tsystem_u:object_r:bin_t:s0\n";
        let lf = label_from_text(body);
        let (digest, specfiles) = lf
            .get_digests_all_partial_matches("/bin/")
            .expect("digest for matchable prefix");
        assert_eq!(digest.len(), 20);
        assert_eq!(
            digest,
            lf.partial_match_digest("/bin/", SehashFormat::default())
                .unwrap()
        );
        // The per-path digest hashes, for every partially-matching spec,
        // `regex_str + NUL`, the `file_kind` byte, then `ctx_raw + NUL`
        // (libselinux's `hash_all_partial_matches`) — NOT the whole file.
        let expected = sha1_of_specs(&[(
            "/bin/.*",
            Kind::Byte(FileKind::All),
            "system_u:object_r:bin_t:s0",
        )]);
        assert_eq!(digest_of(&lf, "/bin/", SehashInput::V3_11), expected);
        // An in-memory load names no spec file.
        assert!(specfiles.is_empty());
    }

    // ---- sehash inputs of libselinux releases ----------------------------
    //
    // `diff_libselinux::partial_match_digests_match_libselinux` checks
    // the same inputs against libselinux 3.7, 3.8, 3.10 and 3.11; these
    // spell out the bytes each one hashes.

    /// How a release encodes a spec's file kind in the digest.
    enum Kind {
        Byte(FileKind),
        Mode(FileKind),
        Mode16(FileKind),
    }

    fn sha1_of_specs(specs: &[(&str, Kind, &str)]) -> Vec<u8> {
        use sha1::{Digest as _, Sha1};
        let mut h = Sha1::new();
        for (regex, kind, ctx) in specs {
            h.update(regex.as_bytes());
            h.update([0u8]);
            match kind {
                Kind::Byte(k) => h.update([u8::from(*k)]),
                Kind::Mode(k) => h.update(file_kind_mode(*k).to_ne_bytes()),
                Kind::Mode16(k) => h.update((file_kind_mode(*k) as u16).to_ne_bytes()),
            }
            h.update(ctx.as_bytes());
            h.update([0u8]);
        }
        h.finalize().to_vec()
    }

    fn digest_of(lf: &LabelFile, key: &str, input: SehashInput) -> Vec<u8> {
        lf.partial_match_digest(key, SehashFormat::new(input, SehashAlgorithm::Sha1))
            .unwrap()
    }

    /// 3.0 to 3.7 hash a `mode_t`, of 32 bits or (32-bit Android) 16.
    #[test]
    fn flat_input_hashes_a_mode_t() {
        let lf = label_from_text("/bin/.*\t--\tsystem_u:object_r:bin_t:s0\n");
        let spec = |kind| [("/bin/.*", kind, "system_u:object_r:bin_t:s0")];
        assert_eq!(
            digest_of(&lf, "/bin", SehashInput::V3_0),
            sha1_of_specs(&spec(Kind::Mode(FileKind::Regular)))
        );
        assert_eq!(
            digest_of(&lf, "/bin", SehashInput::V3_0Mode16),
            sha1_of_specs(&spec(Kind::Mode16(FileKind::Regular)))
        );
        assert_eq!(file_kind_mode(FileKind::Regular), 0o100000);
        assert_eq!(file_kind_mode(FileKind::Fifo), 0o010000);
        assert_eq!(file_kind_mode(FileKind::All), 0);
    }

    /// 3.7's array puts the specs with a metacharacter first and the
    /// others after, each in load order, and is scanned from the end; the
    /// scan stops at the first `<<none>>` spec.
    #[test]
    fn flat_input_scans_exact_specs_then_regexes_from_the_end() {
        let lf = label_from_text(
            "/d/.*\\.a\tsystem_u:object_r:a_t:s0\n\
             /d/e\tsystem_u:object_r:e_t:s0\n\
             /d/.*\\.b\tsystem_u:object_r:b_t:s0\n\
             /d/f}g\tsystem_u:object_r:g_t:s0\n",
        );
        let want = sha1_of_specs(&[
            (
                "/d/f}g",
                Kind::Mode(FileKind::All),
                "system_u:object_r:g_t:s0",
            ),
            (
                "/d/e",
                Kind::Mode(FileKind::All),
                "system_u:object_r:e_t:s0",
            ),
            (
                "/d/.*\\.b",
                Kind::Mode(FileKind::All),
                "system_u:object_r:b_t:s0",
            ),
            (
                "/d/.*\\.a",
                Kind::Mode(FileKind::All),
                "system_u:object_r:a_t:s0",
            ),
        ]);
        assert_eq!(digest_of(&lf, "/d", SehashInput::V3_0), want);

        let lf = label_from_text(
            "/d/.*\\.a\tsystem_u:object_r:a_t:s0\n\
             /d/n/.*\t<<none>>\n\
             /d/.*\\.b\tsystem_u:object_r:b_t:s0\n",
        );
        let want = sha1_of_specs(&[(
            "/d/.*\\.b",
            Kind::Mode(FileKind::All),
            "system_u:object_r:b_t:s0",
        )]);
        assert_eq!(digest_of(&lf, "/d", SehashInput::V3_0), want);
        // The `<<none>>` spec comes first from the end: no digest, though
        // the other spec matches too.
        let lf = label_from_text(
            "/d/.*\\.a\tsystem_u:object_r:a_t:s0\n\
             /d/n/.*\t<<none>>\n",
        );
        assert!(digest_of(&lf, "/d/n", SehashInput::V3_0).is_empty());
    }

    /// 3.8 to 3.10 give no digest when a `<<none>>` spec could match;
    /// 3.11 leaves it out.
    #[test]
    fn tree_inputs_differ_on_none_specs() {
        let lf = label_from_text(
            "/d/.*\\.a\tsystem_u:object_r:a_t:s0\n\
             /d/.*\t<<none>>\n",
        );
        assert!(digest_of(&lf, "/d", SehashInput::V3_8).is_empty());
        assert!(digest_of(&lf, "/d", SehashInput::V3_9).is_empty());
        let want = sha1_of_specs(&[(
            "/d/.*\\.a",
            Kind::Byte(FileKind::All),
            "system_u:object_r:a_t:s0",
        )]);
        assert_eq!(digest_of(&lf, "/d", SehashInput::V3_11), want);
    }

    /// 3.11 adds the subtrees of the child nodes that start with the
    /// key's last component; 3.8 to 3.10 leave them out.
    #[test]
    fn only_3_11_takes_child_nodes() {
        let lf = label_from_text("/a/b/c\tsystem_u:object_r:c_t:s0\n");
        let want = sha1_of_specs(&[(
            "/a/b/c",
            Kind::Byte(FileKind::All),
            "system_u:object_r:c_t:s0",
        )]);
        assert_eq!(digest_of(&lf, "/a", SehashInput::V3_11), want);
        assert!(digest_of(&lf, "/a", SehashInput::V3_8).is_empty());
        assert!(digest_of(&lf, "/a", SehashInput::V3_9).is_empty());
        let flat = sha1_of_specs(&[(
            "/a/b/c",
            Kind::Mode(FileKind::All),
            "system_u:object_r:c_t:s0",
        )]);
        assert_eq!(digest_of(&lf, "/a", SehashInput::V3_0), flat);
    }

    /// 3.8 orders equal literals by file kind, higher first; 3.9 by
    /// input, later first, keeping the load order within one input.
    #[test]
    fn equal_literals_are_ordered_by_release() {
        let lf = label_from_text(
            "/d/e\t-d\tsystem_u:object_r:dir_t:s0\n\
             /d/e\t--\tsystem_u:object_r:reg_t:s0\n",
        );
        let dir = ("/d/e", FileKind::Directory, "system_u:object_r:dir_t:s0");
        let reg = ("/d/e", FileKind::Regular, "system_u:object_r:reg_t:s0");
        let bytes = |specs: [(&'static str, FileKind, &'static str); 2]| {
            sha1_of_specs(&specs.map(|(r, k, c)| (r, Kind::Byte(k), c)))
        };
        assert_eq!(digest_of(&lf, "/d/e", SehashInput::V3_8), bytes([reg, dir]));
        assert_eq!(digest_of(&lf, "/d/e", SehashInput::V3_9), bytes([dir, reg]));
        assert_eq!(
            digest_of(&lf, "/d/e", SehashInput::V3_11),
            bytes([dir, reg])
        );
    }

    #[test]
    fn flat_meta_chars_follow_libselinux_3_7() {
        assert!(flat_has_meta_chars("/a/.*"));
        assert!(flat_has_meta_chars("/a(/b)?"));
        assert!(!flat_has_meta_chars("/a/b"));
        assert!(!flat_has_meta_chars("/a/b\\.c"));
        assert!(!flat_has_meta_chars("/a]b)c}"));
        assert!(!flat_has_meta_chars("/a\\"));
        assert_eq!(flat_meta_prefix("/a\\.b.*"), Some(5));
        assert_eq!(flat_meta_prefix("(/a)?"), Some(0));
    }

    #[test]
    fn releases_map_to_inputs() {
        use SehashInput::*;
        let of = SehashInput::for_release_str;
        assert_eq!(of("2.9"), None);
        assert_eq!(of("3.0"), Some(V3_0));
        assert_eq!(of("3.1"), Some(V3_0));
        assert_eq!(of("3.7"), Some(V3_0));
        assert_eq!(of("3.8.1"), Some(V3_8));
        assert_eq!(of("3.9"), Some(V3_9));
        assert_eq!(of("3.10"), Some(V3_9));
        assert_eq!(of("3.11\n"), Some(V3_11));
        assert_eq!(of("3.12"), Some(V3_12));
        assert_eq!(of("3.13"), None);
        assert_eq!(of("x"), None);
        if cfg!(target_os = "android") {
            assert!(matches!(SehashInput::default(), V3_0 | V3_0Mode16));
        } else {
            assert_eq!(SehashInput::default(), V3_12);
        }
    }

    /// `text` loaded, with the DFA of the regex spec `broken` replaced
    /// by a build failure.
    fn label_with_broken_regex(text: &str, broken: &str) -> LabelFile {
        fn find<'a>(node: &'a mut SpecNode, regex: &str) -> Option<&'a mut RegexSpec> {
            if let Some(i) = node.regex_specs.iter().position(|s| s.regex_str == regex) {
                return Some(&mut node.regex_specs[i]);
            }
            node.children.iter_mut().find_map(|c| find(c, regex))
        }
        let mut lf = label_from_text(text);
        let spec = find(&mut lf.root, broken).expect("the spec");
        let failed = build_byte_dfa("(").map(CompiledDfa::DenseOwned);
        assert!(failed.is_err());
        assert!(spec.regex.set(failed).is_ok());
        lf
    }

    /// A regex spec whose DFA fails to build, as libselinux treats one
    /// that does not compile: a lookup that reaches it fails with
    /// `EINVAL`, one answered before it does not, a partial match is
    /// assumed, and the digest is what each release gives.
    #[test]
    fn a_regex_that_cannot_be_matched_fails_the_lookups_that_reach_it() {
        let lf = label_with_broken_regex(
            "/.*\tu:r:default_t:s0\n\
             /a/b.*\tu:r:b_t:s0\n\
             /a/c\tu:r:c_t:s0\n\
             /a/z.*\tu:r:z_t:s0\n",
            "/a/b.*",
        );
        let raw = |key: &str| lf.lookup(key, 0).map(|r| r.raw().to_owned());
        // Reached before any match: EINVAL, as `compile_regex` leaves.
        for key in ["/a/b1", "/a/other"] {
            let err = raw(key).unwrap_err();
            assert_eq!(err.errno(), Some(rustix::io::Errno::INVAL), "{key}: {err}");
        }
        // A literal, or a later regex, wins first; a key whose walk never
        // reaches the spec's node does not meet it.
        assert_eq!(raw("/a/c").unwrap(), "u:r:c_t:s0");
        assert_eq!(raw("/a/z1").unwrap(), "u:r:z_t:s0");
        assert_eq!(raw("/x").unwrap(), "u:r:default_t:s0");
        // On Linux `lookup_best_match` fails as soon as one key fails so
        // (3.12); on Android it passes over it (AOSP's 3.7).
        let best = lf.lookup_best_match("/a/other", &["/a/c"], 0);
        let best = best.map(|r| r.raw().to_owned());
        if cfg!(target_os = "android") {
            assert_eq!(best.unwrap(), "u:r:c_t:s0");
        } else {
            let err = best.unwrap_err();
            assert_eq!(err.errno(), Some(rustix::io::Errno::INVAL), "{err}");
        }
        // When every lookup fails, Android (3.7) ends with ENOENT.
        let err = lf
            .lookup_best_match("/a/other", &["/a/b2"], 0)
            .err()
            .unwrap();
        if cfg!(target_os = "android") {
            assert_eq!(err.errno(), Some(rustix::io::Errno::NOENT), "{err}");
        } else {
            assert_eq!(err.errno(), Some(rustix::io::Errno::INVAL), "{err}");
        }
        // An empty key: ENOENT without specs, EINVAL with them.
        let empty = LabelFile::from_bytes(b"").unwrap();
        assert_eq!(
            empty.lookup("", 0).err().unwrap().errno(),
            Some(rustix::io::Errno::NOENT)
        );
        assert!(!empty.partial_match("").unwrap());
        let err = lf.lookup("", 0).err().unwrap();
        assert_eq!(err.errno(), Some(rustix::io::Errno::INVAL), "{err}");
        assert_eq!(
            lf.partial_match("").unwrap(),
            cfg!(not(target_os = "android"))
        );

        // A partial match that tries the spec is assumed. `/a/q` descends
        // into the node of `/a/b.*` and tries its regex; `/a` reaches that
        // node only as a child subtree (3.11 on), whose specs are taken
        // without a match.
        assert!(lf.partial_match("/a/q").unwrap());
        assert!(!digest_of(&lf, "/a", SehashInput::V3_12).is_empty());
        // 3.8 to 3.10 and 3.12 give no digest; 3.0 to 3.7 hash what they
        // found before the spec (here `/a/z.*`, tried first); 3.11 only
        // the child nodes' specs, of which `/a/z` has none.
        for input in [SehashInput::V3_9, SehashInput::V3_11, SehashInput::V3_12] {
            assert!(digest_of(&lf, "/a/z", input).is_empty(), "{input:?}");
        }
        let flat = digest_of(&lf, "/a/z", SehashInput::V3_0);
        let want = hash_specs::<sha1::Sha1>(
            &[("/a/z.*", FileKind::All, "u:r:z_t:s0")],
            SehashInput::V3_0,
        );
        assert_eq!(flat, want);
    }

    /// A lookup fails only if libselinux reaches the spec: walking from
    /// the deepest node up, a match in a shallower node does not hide a
    /// spec in a deeper one, and a node below the deepest is not tried.
    #[test]
    fn a_spec_that_cannot_be_matched_is_met_in_libselinux_order() {
        const INVAL: Option<rustix::io::Errno> = Some(rustix::io::Errno::INVAL);
        let tree = |lf: &LabelFile, key: &str| lf.lookup_as(key.as_bytes(), 0, LookupOrder::Tree);
        let array = |lf: &LabelFile, key: &str| lf.lookup_as(key.as_bytes(), 0, LookupOrder::Array);
        let errno = |r: Result<LookupRecord>| r.expect_err("the lookup fails").errno();

        // `/.*` (root, line 2) outranks the broken spec (node `d`, line
        // 1): 3.12 tries node `d` first, 3.7 the later line.
        let lf = label_with_broken_regex("/d/p.*\tu:r:p_t:s0\n/.*\tu:r:default_t:s0\n", "/d/p.*");
        assert_eq!(errno(tree(&lf, "/d/x")), INVAL);
        assert_eq!(array(&lf, "/d/x").unwrap().raw(), "u:r:default_t:s0");

        // The deepest node of `/d/b` is `d`, so 3.12 does not try node
        // `d/b`; 3.7 tries every spec of the stem `/d`.
        let lf =
            label_with_broken_regex("/.*\tu:r:default_t:s0\n/d/b/p.*\tu:r:p_t:s0\n", "/d/b/p.*");
        assert_eq!(tree(&lf, "/d/b").unwrap().raw(), "u:r:default_t:s0");
        assert_eq!(errno(array(&lf, "/d/b")), INVAL);
        assert_eq!(errno(tree(&lf, "/d/b/x")), INVAL);
        assert_eq!(errno(array(&lf, "/d/b/x")), INVAL);

        // A `<<none>>` match ends the 3.12 walk before the ancestor's
        // broken spec: no match (ENOENT). 3.7 tries the later line first.
        let lf = label_with_broken_regex("/d/x.*\t<<none>>\n/.*\tu:r:default_t:s0\n", "/.*");
        assert_eq!(errno(tree(&lf, "/d/xy")), Some(rustix::io::Errno::NOENT));
        assert_eq!(errno(array(&lf, "/d/xy")), INVAL);
    }

    /// The answers of libselinux 3.7's `lookup_all`, which AOSP keeps,
    /// where 3.12's tree walk differs, and the prefix and exactness 3.7
    /// gives `lookup_best_match`.
    #[test]
    fn the_array_lookup_answers_in_libselinux_3_7_order() {
        let label = |text: &str| label_from_text(text);
        let array = |lf: &LabelFile, key: &str| {
            let rec = lf.lookup_as(key.as_bytes(), 0, LookupOrder::Array);
            rec.ok().map(|r| r.raw().to_owned())
        };
        let tree = |lf: &LabelFile, key: &str| {
            let rec = lf.lookup_as(key.as_bytes(), 0, LookupOrder::Tree);
            rec.ok().map(|r| r.raw().to_owned())
        };

        // A later line wins over a deeper `<<none>>`, and a spec in a node
        // below the key's deepest one is tried, if it shares the key's
        // stem: a key of one component has none.
        let lf = label(
            "/.*\tu:r:default_t:s0\n\
             /a/n/.*\t<<none>>\n\
             /a/.*\tu:r:a_t:s0\n\
             /a/b/c|/a/b\tu:r:ab_t:s0\n\
             /b/x|/b\tu:r:bx_t:s0\n",
        );
        assert_eq!(array(&lf, "/a/n/x").as_deref(), Some("u:r:a_t:s0"));
        assert_eq!(tree(&lf, "/a/n/x"), None);
        assert_eq!(array(&lf, "/a/b").as_deref(), Some("u:r:ab_t:s0"));
        assert_eq!(tree(&lf, "/a/b").as_deref(), Some("u:r:a_t:s0"));
        assert_eq!(array(&lf, "/b").as_deref(), Some("u:r:default_t:s0"));

        // `\d` keeps the spec out of the literals, but 3.7 has no
        // metacharacter in it: it is tried with the exact specs, before
        // the later regex, and is exact to `lookup_best_match`, its fixed
        // prefix the whole raw pattern.
        let lf = label("/a/x\\d\tu:r:x_t:s0\n/a/.*\tu:r:a_t:s0\n");
        assert_eq!(array(&lf, "/a/x1").as_deref(), Some("u:r:x_t:s0"));
        assert_eq!(tree(&lf, "/a/x1").as_deref(), Some("u:r:a_t:s0"));
        let rec = lf.__lookup_v3_7("/a/x1", 0).unwrap();
        assert!(rec.is_literal);
        assert_eq!(rec.prefix_len, 6);
        // A regex's fixed prefix ends at its first metacharacter, escapes
        // counted.
        let rec = lf.__lookup_v3_7("/a/y", 0).unwrap();
        assert!(!rec.is_literal);
        assert_eq!(rec.prefix_len, 3);
        let lf = label("/a\\.b.*\tu:r:ab_t:s0\n");
        assert_eq!(lf.__lookup_v3_7("/a.bc", 0).unwrap().prefix_len, 5);
        assert_eq!(
            lf.lookup_as(b"/a.bc", 0, LookupOrder::Tree)
                .unwrap()
                .prefix_len,
            4
        );

        // 3.7 reads a spec's stem from the raw pattern: `/a\d` and `/a\-b`
        // are stems no key has, so those specs are never tried, wherever
        // rsguard placed them; a spec without a leading `/` neither.
        let lf = label(
            "/.*\tu:r:default_t:s0\n\
             /a\\d/b\tu:r:ab_t:s0\n\
             /a\\-b/c\tu:r:dash_t:s0\n\
             a/p\tu:r:rel_t:s0\n",
        );
        assert_eq!(array(&lf, "/a1/b").as_deref(), Some("u:r:default_t:s0"));
        assert_eq!(array(&lf, "/a-b/c").as_deref(), Some("u:r:default_t:s0"));
        assert_eq!(tree(&lf, "/a-b/c").as_deref(), Some("u:r:dash_t:s0"));
        // `/a\.b/` has no 3.7 stem, so its spec is tried for every key,
        // though rsguard placed it in node `a.b`.
        let lf = label_with_broken_regex(
            "/.*\tu:r:default_t:s0\n/a\\.b/p.*\tu:r:p_t:s0\n",
            "/a\\.b/p.*",
        );
        assert_eq!(lf.stemless_nodes_v3_7(), [vec![0]]);
        let err = lf
            .lookup_as(b"/etc/x", 0, LookupOrder::Array)
            .err()
            .unwrap();
        assert_eq!(err.errno(), Some(rustix::io::Errno::INVAL), "{err}");
        assert_eq!(tree(&lf, "/etc/x").as_deref(), Some("u:r:default_t:s0"));
    }

    /// `text` loaded, and a function that answers a key and mode with
    /// `lookup_tree`'s context: `None` for no answer.
    fn tree_lookup(text: &str) -> impl Fn(&str, u32) -> Option<String> {
        let lf = label_from_text(text);
        move |key, mode| {
            let hit = lf.lookup_tree(key.as_bytes(), FileKind::from_mode(mode));
            hit.unwrap().map(|h| h.lookup_rec().ctx_raw.to_string())
        }
    }

    /// The answers of libselinux 3.12's `lookup_check_node` where the
    /// best spec over every node visited would differ.
    #[test]
    fn the_tree_lookup_answers_in_libselinux_3_12_order() {
        // A later match in an ancestor replaces a deeper one, an earlier
        // one does not; a deeper `<<none>>` ends the lookup before the
        // ancestor's later spec (line 3) is tried.
        let lookup = tree_lookup(
            "/a/b/.*\tu:r:b_t:s0\n\
             /a/n/.*\t<<none>>\n\
             /a/.*\tu:r:a_t:s0\n\
             /a/c/.*\tu:r:c_t:s0\n",
        );
        assert_eq!(lookup("/a/b/x", 0).as_deref(), Some("u:r:a_t:s0"));
        assert_eq!(lookup("/a/c/x", 0).as_deref(), Some("u:r:c_t:s0"));
        assert_eq!(lookup("/a/n/x", 0), None);

        // `/a/b/c|/a/b` sits in node `a/b`, below the deepest node of
        // `/a/b`, so it does not answer that key.
        let lookup = tree_lookup("/.*\tu:r:default_t:s0\n/a/b/c|/a/b\tu:r:ab_t:s0\n");
        assert_eq!(lookup("/a/b", 0).as_deref(), Some("u:r:default_t:s0"));
        assert_eq!(lookup("/a/b/c", 0).as_deref(), Some("u:r:ab_t:s0"));

        // Two literals of one key and input: the first loaded whose kind
        // fits. A literal answers before any regex, and a `<<none>>`
        // literal ends the lookup.
        let lookup = tree_lookup(
            "/l\t--\tu:r:reg_t:s0\n\
             /l\tu:r:any_t:s0\n\
             /.*\tu:r:default_t:s0\n\
             /n\t<<none>>\n",
        );
        assert_eq!(lookup("/l", 0).as_deref(), Some("u:r:reg_t:s0"));
        assert_eq!(lookup("/l", 0o100644).as_deref(), Some("u:r:reg_t:s0"));
        assert_eq!(lookup("/l", 0o040755).as_deref(), Some("u:r:any_t:s0"));
        assert_eq!(lookup("/n", 0), None);

        // A node's regex specs are tried from the last one added, whatever
        // their line numbers, as libselinux does with a compiled `.bin`
        // whose specs are not in line order.
        let mut lf = label_from_text("/.*\tu:r:default_t:s0\n/a.*\tu:r:a_t:s0\n");
        let tree = |lf: &LabelFile, key: &str| {
            let hit = lf.lookup_tree(key.as_bytes(), FileKind::All).unwrap();
            hit.map(|h| h.lookup_rec().ctx_raw.to_string())
        };
        assert_eq!(tree(&lf, "/ab").as_deref(), Some("u:r:a_t:s0"));
        lf.root.regex_specs.reverse();
        assert_eq!(tree(&lf, "/ab").as_deref(), Some("u:r:default_t:s0"));
    }

    /// The keys libselinux 3.12's `substitution_affected` names: equal
    /// to, an ancestor of, or below an entry's literal start, and any key
    /// with `//` once an entry is loaded.
    #[test]
    fn substitution_affected_keys() {
        let mut lf = label_from_text("/.*\tsystem_u:object_r:default_t:s0\n");
        assert!(!lf.substitution_affected(b"/a//b"));
        lf.subs.push(sub("/srv/*/www", "/var/www"));
        lf.dist_subs.push(sub("/home2", "/home"));
        let affected = |key: &str| lf.substitution_affected(key.as_bytes());
        // The literal start of the wildcard entry is `/srv/`.
        for key in [
            "/",
            "/srv",
            "/srv/",
            "/srv/a",
            "/srv/a/www/x",
            "/home2",
            "/home2/u",
        ] {
            assert!(affected(key), "{key}");
        }
        for key in ["/sr", "/srvx", "/home", "/home22", "/etc", ""] {
            assert!(!affected(key), "{key}");
        }
        assert!(affected("/etc//passwd"));

        // A partial match at an affected key is assumed, where no spec
        // could match; an unaffected key is still looked up.
        let mut lf = label_from_text("/a\tsystem_u:object_r:a_t:s0\n");
        assert!(!lf.partial_match("/srv/nothing-labels-this").unwrap());
        lf.subs.push(sub("/srv/*/www", "/var/www"));
        assert!(lf.partial_match("/srv/nothing-labels-this").unwrap());
        assert!(!lf.partial_match("/etc").unwrap());

        // An empty literal start (`*` first) covers every key.
        let mut lf = label_from_text("/a\tsystem_u:object_r:a_t:s0\n");
        lf.subs.push(sub("*", "/x"));
        assert!(lf.substitution_affected(b"/anything"));
    }

    /// `V3_12` gives an affected key the substitution digest, built as
    /// `gen_substitution_digest` builds it, and every other key the 3.11
    /// value. Without subs entries, and with every regex matchable, it is
    /// 3.11 throughout.
    #[test]
    fn v3_12_hashes_the_tree_and_the_substitutions_for_affected_keys() {
        use sha1::{Digest as _, Sha1};
        let text = "/b(/.*)?\tsystem_u:object_r:b_t:s0\n\
                    /a\t--\tsystem_u:object_r:a_t:s0\n\
                    /a/x\t<<none>>\n";
        let plain = label_from_text(text);
        for key in ["/a", "/b", "/b/c"] {
            assert_eq!(
                digest_of(&plain, key, SehashInput::V3_12),
                digest_of(&plain, key, SehashInput::V3_11),
                "{key}"
            );
        }

        let mut lf = label_from_text(text);
        lf.subs.push(sub("/old", "/b"));
        lf.dist_subs.push(sub("/dist", "/a"));
        // The tree's bytes are `hash_spec_tree`'s, checked on their own
        // by `hash_spec_tree_bytes`; this checks what frames them.
        let mut h = Sha1::new();
        h.update(b"selabel-substitution-inputs-v1\0");
        hash_spec_tree(&mut h, &lf.root);
        h.update(b"/old\0/b\0");
        h.update(b"distribution substitutions\0");
        h.update(b"/dist\0/a\0");
        let want = h.finalize().to_vec();
        assert_eq!(digest_of(&lf, "/old", SehashInput::V3_12), want);
        assert_eq!(digest_of(&lf, "/dist/y", SehashInput::V3_12), want);
        assert_eq!(digest_of(&lf, "/", SehashInput::V3_12), want);
        // An unaffected key keeps the 3.11 value, and 3.11 ignores subs.
        assert_eq!(
            digest_of(&lf, "/b", SehashInput::V3_12),
            digest_of(&lf, "/b", SehashInput::V3_11)
        );
        assert_ne!(digest_of(&lf, "/old", SehashInput::V3_11), want);
    }

    /// The spec bytes `hash_spec_tree` feeds, on a tree of one literal
    /// and one regex spec in the root node.
    #[test]
    fn hash_spec_tree_bytes() {
        use sha1::{Digest as _, Sha1};
        let lf = label_from_text("/r.*\tu:r:r_t:s0\n/l\t-d\tu:r:l_t:s0\n");
        let root = &lf.root;
        let shape = (
            root.literal_specs.len(),
            root.regex_specs.len(),
            root.children.len(),
        );
        assert_eq!(shape, (1, 1, 0));
        let mut got = Sha1::new();
        hash_spec_tree(&mut got, root);
        let mut want = Sha1::new();
        // The literal first: regex, kind, input, context.
        want.update(b"/l\0");
        want.update([u8::from(FileKind::Directory), 0]);
        want.update(b"u:r:l_t:s0\0");
        // Then the regex, with its line number first.
        want.update(1u32.to_ne_bytes());
        want.update(b"/r.*\0");
        want.update([u8::from(FileKind::All), 0]);
        want.update(b"u:r:r_t:s0\0");
        assert_eq!(got.finalize(), want.finalize());
    }

    #[test]
    fn digest_for_nonmatch_is_empty() {
        let lf = label_from_text("/bin/.*\tsystem_u:object_r:bin_t:s0\n");
        let (digest, specfiles) = lf
            .get_digests_all_partial_matches("/never/matches")
            .unwrap();
        assert!(digest.is_empty());
        assert!(specfiles.is_empty());
    }

    // ---- winner order ----------------------------------------------------

    /// The last matching regex wins even when an earlier one has a longer
    /// fixed prefix; libselinux keeps scanning parent-node regexes after
    /// a child-node match. `diff_libselinux::winner_order_matches_libselinux`
    /// checks the same against libselinux itself.
    #[test]
    fn last_matching_regex_wins_over_a_longer_prefix() {
        let raw = |fc: &str, key: &str| {
            let lf = label_from_text(fc);
            lf.lookup(key, 0).unwrap().raw().to_owned()
        };
        let (bin, usr) = ("system_u:object_r:bin_t:s0", "system_u:object_r:usr_t:s0");
        let narrow_first = format!("/usr/bin(/.*)?\t{bin}\n/usr/.*\t{usr}\n");
        assert_eq!(raw(&narrow_first, "/usr/bin/ls"), usr);
        let narrow_last = format!("/usr/.*\t{usr}\n/usr/bin(/.*)?\t{bin}\n");
        assert_eq!(raw(&narrow_last, "/usr/bin/ls"), bin);
    }

    #[test]
    fn a_literal_beats_a_later_regex() {
        let (lit, re) = ("system_u:object_r:lit_t:s0", "system_u:object_r:regex_t:s0");
        let lf = label_from_text(&format!("/opt/x\t{lit}\n/opt/x(/.*)?\t{re}\n"));
        assert_eq!(lf.lookup("/opt/x", 0).unwrap().raw(), lit);
        assert_eq!(lf.lookup("/opt/x/y", 0).unwrap().raw(), re);
    }

    // ---- from_bytes ------------------------------------------------------

    #[test]
    fn from_bytes_empty_input_loads_no_specs() {
        let lf = LabelFile::from_bytes(b"").unwrap();
        assert_eq!(lf.num_specs(), 0);
        assert!(lf.paths().is_empty());
        assert!(lf.lookup("/etc/passwd", 0).is_err());
        assert!(lf.stats().to_string().contains("path=<memory>"));
    }

    #[test]
    fn from_bytes_digest_is_sha1_of_input() {
        use sha1::{Digest as _, Sha1};
        let body = b"/bin/.*\tsystem_u:object_r:bin_t:s0\n";
        let lf = LabelFile::from_bytes(body).unwrap();
        assert_eq!(lf.digest_bytes(), Sha1::digest(body).as_slice());
        assert!(lf.digest_specfile_list().is_empty());
    }

    #[test]
    fn from_bytes_applies_subset() {
        let body = b"/etc/passwd\tsystem_u:object_r:passwd_t:s0\n\
                     /bin/.*\tsystem_u:object_r:bin_t:s0\n";
        let lf = LabelFile::builder()
            .subset("/etc")
            .build_from_bytes(body)
            .unwrap();
        assert_eq!(lf.num_specs(), 1);
        assert!(lf.lookup("/etc/passwd", 0).is_ok());
        assert!(lf.lookup("/bin/sh", 0).is_err());
    }

    /// libselinux's `read_spec_entry` rejects a field of `UINT16_MAX`
    /// bytes or more; `insert_spec` relies on that to keep `prefix_len`
    /// and stem lengths in `u16`.
    #[test]
    fn overlong_spec_entry_is_rejected_not_panicking() {
        let long = "a".repeat(u16::MAX as usize);
        for body in [
            format!("/{long}\tsystem_u:object_r:etc_t:s0\n"),
            format!("/x/{long}/.*\tsystem_u:object_r:etc_t:s0\n"),
            format!("/x\tsystem_u:object_r:{long}:s0\n"),
        ] {
            let Err(err) = LabelFile::from_bytes(body.as_bytes()) else {
                panic!("an entry of {} bytes must be rejected", u16::MAX);
            };
            assert!(err.to_string().contains("too long"), "got {err}");
        }
        // One byte under the limit still loads.
        let ok = format!("/{}\tsystem_u:object_r:etc_t:s0\n", &long[2..]);
        assert_eq!(LabelFile::from_bytes(ok.as_bytes()).unwrap().num_specs(), 1);
    }

    /// Lines are read as libselinux 3.12's `read_spec_entries` reads
    /// them (bc9969fc): only the three fields read must be UTF-8, fields
    /// are split on C `isspace` bytes, and a NUL ends the line.
    #[test]
    fn spec_fields_are_read_as_libselinux_3_12_does() {
        const CTX: &str = "system_u:object_r:etc_t:s0";
        let load = |body: &[u8]| LabelFile::from_bytes(body);
        let load_err = |body: &[u8], why: &str| match load(body) {
            Ok(_) => panic!("{why}: {:?} loaded", String::from_utf8_lossy(body)),
            Err(e) => e.to_string(),
        };

        // A comment, a blank line and a fourth field may hold any bytes.
        let lf = load(b"# \xff\xfe\n \t\n/a -- system_u:object_r:etc_t:s0 \xff\n").unwrap();
        assert_eq!(lf.num_specs(), 1);
        assert_eq!(lf.lookup("/a", 0).unwrap().raw(), CTX);

        // Bytes that are not UTF-8 in one of the three fields fail the
        // load, in whichever field they are.
        for body in [
            &b"/\xff system_u:object_r:etc_t:s0\n"[..],
            b"/a -\xff system_u:object_r:etc_t:s0\n",
            b"/a system_u:object_r:etc_\xc0\xaf:s0\n",
            b"/a system_u:object_r:etc_\xed\xa0\x80:s0\n",
        ] {
            let err = load_err(body, "invalid UTF-8 in a field");
            assert!(err.contains("UTF-8"), "got {err}");
        }

        // UTF-8 in a field is kept, and U+3000 (Unicode whitespace, not
        // C `isspace`) stays inside it.
        let lf = load("/opt/a\u{3000}b system_u:object_r:etc_t:s0\n".as_bytes()).unwrap();
        assert_eq!(lf.lookup("/opt/a\u{3000}b", 0).unwrap().raw(), CTX);

        // `\v` and `\f` separate fields; `\r` before the newline is space.
        let lf = load(b"/a\x0b--\x0csystem_u:object_r:etc_t:s0\r\n").unwrap();
        let rec = lf.lookup("/a", crate::stringrep::S_IFREG).unwrap();
        assert_eq!(rec.raw(), CTX);

        // A NUL ends the line: what follows it is not read.
        let lf = load(b"/a system_u:object_r:etc_t:s0\0 \xff junk\n").unwrap();
        assert_eq!(lf.lookup("/a", 0).unwrap().raw(), CTX);
        let err = load_err(b"/a\0 system_u:object_r:etc_t:s0\n", "one field left");
        assert!(err.contains("not enough entries"), "got {err}");
    }

    /// A file kind that libselinux's `string_to_file_kind` does not know
    /// fails the whole load, as its `process_line` does; the marker must
    /// be exactly two bytes.
    #[test]
    fn an_invalid_file_kind_fails_the_load() {
        assert_eq!(FileKind::from_mode_str("-d"), Some(FileKind::Directory));
        assert_eq!(FileKind::from_mode_str("--"), Some(FileKind::Regular));
        for bad in ["-dx", "-x", "d", "-", "", "-é"] {
            assert_eq!(FileKind::from_mode_str(bad), None, "{bad:?}");
        }
        for body in [
            "/a system_u:object_r:etc_t:s0\n/b -x system_u:object_r:etc_t:s0\n",
            "/a -dx system_u:object_r:etc_t:s0\n",
        ] {
            match LabelFile::from_bytes(body.as_bytes()) {
                Ok(_) => panic!("{body:?} loaded"),
                Err(e) => assert!(e.to_string().contains("file kind"), "got {e}"),
            }
        }
    }

    #[test]
    fn from_bytes_dispatches_on_magic() {
        // A v6 magic with a bad version reaches the v6 reader, and a v5
        // magic reaches the v5 reader; neither falls back to text.
        let magic = SELINUX_MAGIC_COMPILED_FCONTEXT;
        let mut v6 = magic.to_be_bytes().to_vec();
        v6.extend_from_slice(&99u32.to_be_bytes());
        let mut v5 = magic.to_le_bytes().to_vec();
        v5.extend_from_slice(&99u32.to_le_bytes());
        for (buf, reader) in [(v6, "fcontext_bin: "), (v5, "fcontext_bin_v5: ")] {
            let Err(err) = LabelFile::from_bytes(&buf) else {
                panic!("{reader}bad version must be rejected");
            };
            assert!(
                err.to_string().contains(reader),
                "expected an error from {reader}got {err}"
            );
        }
    }

    #[test]
    fn non_ascii_literal_path_does_not_panic() {
        // A literal (no-meta) path containing a multi-byte UTF-8 char
        // used to panic in release builds: `regex_has_meta_chars` counted
        // `char`s while the `assert!` compared against the *byte* length
        // of the de-escaped literal. Now both are byte counts.
        let lf = label_from_text("/caf\u{e9}/bin\tsystem_u:object_r:bin_t:s0\n");
        assert!(lf.lookup("/caf\u{e9}/bin", 0).is_ok());
    }

    #[test]
    fn non_ascii_meta_pattern_does_not_panic() {
        // A meta pattern whose stem walk would slice `regex_str[1..]` on a
        // non-char-boundary used to panic. The leading-'/' guard plus
        // byte-safe walk must load (or cleanly drop) it without crashing.
        let _ = label_from_text("/caf\u{e9}/.*\tsystem_u:object_r:bin_t:s0\n");
        // A pattern that does not start with '/' must hit the guard and
        // not slice into a multi-byte char either.
        let _ = label_from_text("caf\u{e9}.*\tsystem_u:object_r:bin_t:s0\n");
    }

    #[test]
    fn regex_has_meta_chars_counts_bytes() {
        let p = Path::new("<test>");
        // De-escaped literal "/café" is 6 bytes (é = 2), not 5 chars.
        assert_eq!(regex_has_meta_chars("/caf\u{e9}", p, 0), (6, false));
        // Escapes count the de-escaped char's byte length: "\." -> "." = 1.
        assert_eq!(regex_has_meta_chars(r"/a\.", p, 0), (3, false));
        // A meta char stops the scan and reports has_meta = true.
        assert!(regex_has_meta_chars("/a.*", p, 0).1);
    }

    #[test]
    fn file_kind_byte_matches_libselinux_and_roundtrips() {
        // libselinux `LABEL_FILE_KIND_*` numbering (label_file.h), stored
        // verbatim in the v6 file_contexts.bin format. One pair of impls
        // serves both directions and both binary formats, so to/from
        // can no longer drift apart.
        let cases = [
            (FileKind::All, 0u8),
            (FileKind::Directory, 1),
            (FileKind::CharDevice, 2),
            (FileKind::BlockDevice, 3),
            (FileKind::Socket, 4),
            (FileKind::Fifo, 5),
            (FileKind::Symlink, 6),
            (FileKind::Regular, 7),
        ];
        for (kind, byte) in cases {
            assert_eq!(u8::from(kind), byte, "{kind:?} -> byte");
            assert_eq!(
                FileKind::try_from(byte).unwrap(),
                kind,
                "byte {byte} -> kind"
            );
        }
        // libselinux 3.11 rejects any other byte.
        assert!(FileKind::try_from(8u8).is_err());
        assert!(FileKind::try_from(255u8).is_err());
    }

    /// A `.bin.ra` load answers regex lookups with the archive's DFAs,
    /// dense and sparse, not with a text compile. The fallback to the
    /// text gives the same answers, so lookups alone would not show it.
    #[test]
    fn archive_dfas_are_used_for_lookups() {
        const FC: &str = "/bin(/.*)?\tu:object_r:bin_t:s0\n\
                          /usr/lib/[^/]+\\.so.*\tu:object_r:lib_t:s0\n\
                          /var/(log|spool)(/.*)?\tu:object_r:var_t:s0\n";
        fn walk(node: &SpecNode, seen: &mut Vec<bool>, want_sparse: bool) {
            for rx in &node.regex_specs {
                assert!(
                    rx.dfa_bytes.is_some(),
                    "{} has no archived DFA",
                    rx.regex_str
                );
                let from_archive = match rx.regex() {
                    Ok(CompiledDfa::DenseBorrowed(_)) => !want_sparse,
                    Ok(CompiledDfa::SparseBorrowed(_)) => want_sparse,
                    _ => false,
                };
                seen.push(from_archive);
            }
            for child in &node.children {
                walk(child, seen, want_sparse);
            }
        }
        let dir = std::env::temp_dir().join(format!("rsguard-binra-dfa-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fc = dir.join("file_contexts");
        std::fs::write(&fc, FC).unwrap();
        for encoding in [BinRaEncoding::Dense, BinRaEncoding::Sparse] {
            let text = LabelFile::open(&fc).unwrap();
            let archive = text.to_bin_ra_with(FC.as_bytes(), encoding).unwrap();
            std::fs::write(crate::fcontext_bin_ra::candidate_path(&fc), archive).unwrap();
            let loaded = LabelFile::builder()
                .path(&fc)
                .base_only(true)
                .build()
                .unwrap();
            assert_eq!(
                loaded.lookup("/var/log/x", 0).unwrap().raw(),
                "u:object_r:var_t:s0"
            );
            let mut seen = Vec::new();
            walk(&loaded.root, &mut seen, encoding == BinRaEncoding::Sparse);
            assert_eq!(seen, [true; 3], "{encoding:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn compare_self_is_equal() {
        let lf = label_from_text("/bin/.*\tsystem_u:object_r:bin_t:s0\n");
        let other = label_from_text("/bin/.*\tsystem_u:object_r:bin_t:s0\n");
        assert_eq!(lf.partial_cmp(&other), Some(std::cmp::Ordering::Equal));
        assert!(lf == other);
    }

    #[test]
    fn compare_disjoint_is_incomparable() {
        let lf = label_from_text("/bin/.*\tsystem_u:object_r:bin_t:s0\n");
        let other = label_from_text("/etc/passwd\tsystem_u:object_r:etc_t:s0\n");
        assert_eq!(lf.partial_cmp(&other), None);
        assert!(lf != other);
    }

    #[test]
    fn compare_subset_superset() {
        // `sub` holds one spec; `sup` holds that spec plus another, so
        // sub ⊂ sup ⇒ Less, and the reverse ⇒ Greater.
        let sub = label_from_text("/bin/.*\tsystem_u:object_r:bin_t:s0\n");
        let sup = label_from_text(
            "/bin/.*\tsystem_u:object_r:bin_t:s0\n\
             /etc/passwd\tsystem_u:object_r:etc_t:s0\n",
        );
        assert_eq!(sub.partial_cmp(&sup), Some(std::cmp::Ordering::Less));
        assert_eq!(sup.partial_cmp(&sub), Some(std::cmp::Ordering::Greater));
        assert!(sub != sup);
    }

    /// A spec is its pattern, file kind and context: a different context
    /// makes the stores incomparable, as in libselinux 3.7 (3.8 and later
    /// leave the context out), while the order of the specs and the file
    /// each came from do not count.
    #[test]
    fn compare_takes_the_context_but_not_order_or_input() {
        let a = label_from_text("/bin/.*\tsystem_u:object_r:bin_t:s0\n");
        let b = label_from_text("/bin/.*\tsystem_u:object_r:etc_t:s0\n");
        assert_eq!(a.partial_cmp(&b), None);
        let a = label_from_text("/bin/.*\tsystem_u:object_r:bin_t:s0\n/etc/.*\tu:r:etc_t:s0\n");
        let b = label_from_text("/etc/.*\tu:r:etc_t:s0\n/bin/.*\tsystem_u:object_r:bin_t:s0\n");
        assert_eq!(a.partial_cmp(&b), Some(std::cmp::Ordering::Equal));
        let kinds = label_from_text("/dev/x\t-c\tu:r:dev_t:s0\n");
        let other_kind = label_from_text("/dev/x\t-b\tu:r:dev_t:s0\n");
        assert_eq!(kinds.partial_cmp(&other_kind), None);

        // The same spec as the second input of a two-file load.
        let dir = std::env::temp_dir().join(format!("rsguard-cmp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty");
        let spec = dir.join("spec");
        std::fs::write(&empty, "").unwrap();
        std::fs::write(&spec, "/x\tu:r:x_t:s0\n").unwrap();
        let load = |paths: &[&Path]| {
            LabelFile::builder()
                .paths(paths)
                .base_only(true)
                .build()
                .unwrap()
        };
        let first = load(&[&spec]);
        let second = load(&[&empty, &spec]);
        assert_eq!(first.partial_cmp(&second), Some(std::cmp::Ordering::Equal));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A graft that fails partway (a later spec's file kind is out of
    /// range, which `read_mmap` does not check) leaves none of the
    /// archive's specs behind: the load falls back to the text alone,
    /// and a validating load does not take the archive's specs for
    /// duplicates of the text's.
    #[test]
    fn failed_graft_leaves_only_the_text() {
        let dir =
            std::env::temp_dir().join(format!("rsguard-partial-graft-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fc = dir.join("file_contexts");
        let text = "/a/x\t<<none>>\n/b/y\t<<none>>\n/c/z(/.*)?\t<<none>>\n";
        std::fs::write(&fc, text).unwrap();
        let load = |validate: bool| {
            LabelFile::builder()
                .path(&fc)
                .base_only(true)
                .validate(validate)
                .build()
        };
        let reference = load(false).unwrap();

        let bytes = reference.to_bin_ra(text.as_bytes()).unwrap();
        let mut ra = fc.as_os_str().to_os_string();
        ra.push(".bin.ra");
        let ra = PathBuf::from(ra);

        // Intact, the archive is grafted and is a digest source.
        std::fs::write(&ra, &bytes).unwrap();
        let grafted = load(false).unwrap();
        assert_eq!(grafted.grafted_archives(), 1);
        assert!(grafted.digest_specfile_list().contains(&ra));

        let mut archive = crate::fcontext_bin_ra::read(&bytes, None).unwrap();
        let with_specs = |n: &crate::fcontext_bin_ra::RaNode| {
            !n.literal_specs.is_empty() || !n.regex_specs.is_empty()
        };
        assert!(
            archive.nodes.iter().filter(|n| with_specs(n)).count() >= 2,
            "specs before the damaged one"
        );
        let last = archive
            .nodes
            .iter_mut()
            .rev()
            .find(|n| with_specs(n))
            .unwrap();
        match last.regex_specs.last_mut() {
            Some(rx) => rx.file_kind = u8::MAX,
            None => last.literal_specs.last_mut().unwrap().file_kind = u8::MAX,
        }
        let written = crate::fcontext_bin_ra::write(&archive).unwrap();
        // The damage passes the reader and the stamp check, so it is the
        // graft that fails.
        let stamp = crate::fcontext_bin_ra::sha256_of(text.as_bytes());
        crate::fcontext_bin_ra::read(&written, Some(&stamp)).expect("reader accepts it");
        std::fs::write(&ra, written).unwrap();

        for validate in [false, true] {
            let label = load(validate).unwrap_or_else(|e| panic!("validate={validate}: {e}"));
            assert_eq!(label.grafted_archives(), 0, "validate={validate}");
            assert!(label.mmap_regions.is_empty(), "validate={validate}");
            assert_eq!(
                label.digest_specfile_list(),
                reference.digest_specfile_list(),
                "validate={validate}: the dropped archive is not a digest source"
            );
            assert_eq!(label.digest_bytes(), reference.digest_bytes());
            assert_eq!(
                label.num_specs(),
                reference.num_specs(),
                "validate={validate}"
            );
            assert_eq!(
                label.stats().root_children,
                reference.stats().root_children,
                "validate={validate}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `InputLayout::of_file` takes only a compiled magic for compiled
    /// input; the rest, empty and shorter-than-magic files included, is
    /// text. The peek does not move the position, so `read_all` still
    /// reads the whole file.
    #[test]
    fn input_layout_peeks_magic_without_moving_position() {
        let dir = std::env::temp_dir().join(format!("rsguard-layout-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let magic = SELINUX_MAGIC_COMPILED_FCONTEXT;
        let cases: [(&str, Vec<u8>, InputLayout); 5] = [
            ("empty", Vec::new(), InputLayout::Text),
            (
                "short",
                magic.to_be_bytes()[..3].to_vec(),
                InputLayout::Text,
            ),
            ("text", b"/x\tu:r:x_t:s0\n".to_vec(), InputLayout::Text),
            ("v6", magic.to_be_bytes().to_vec(), InputLayout::V6),
            (
                "v5",
                magic.to_le_bytes().to_vec(),
                if cfg!(target_endian = "little") {
                    InputLayout::V5
                } else {
                    InputLayout::Text
                },
            ),
        ];
        for (name, bytes, want) in cases {
            let path = dir.join(name);
            std::fs::write(&path, &bytes).unwrap();
            let file = File::open(&path).unwrap();
            assert_eq!(InputLayout::of_file(&file, &path).unwrap(), want, "{name}");
            assert_eq!(read_all(&file, &path).unwrap(), bytes, "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_regex_simplify() {
        let test_cases = vec![
            ("/bin/bash", Some("/bin/bash".to_string())),
            (r"/bin/\+plus", Some("/bin/+plus".to_string())),
            (r"/etc/\-dash", Some("/etc/-dash".to_string())),
            (r"/bin/.*", None),     // Contains meta chars
            (r"/tmp/[a-z]+", None), // Contains meta chars
        ];

        for (regex, expected) in test_cases {
            let result = regex_simplify(regex, Path::new("test"), 1);
            assert_eq!(result, expected, "Failed for regex: {}", regex);
        }
    }
}
