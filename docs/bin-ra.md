# The `.bin.ra` archive

`.bin.ra` is rsguard's compiled form of a `file_contexts` file. `ra`
stands for regex-automata, the crate whose DFAs it holds. Only rsguard
reads it: libselinux and AOSP's libselinux never open it, and its
layout has nothing in common with libselinux's `file_contexts.bin` (v5
or v6) beyond holding the same specs.

## Why it exists

A `file_contexts.bin` (v5 or v6) written by a libselinux built with
PCRE2, its default, stores each regex as a pattern compiled and
serialized by PCRE2 (`pcre2_serialize_encode`). Only the PCRE2 C
library can load it, and only a build of the same version, pointer and
`PCRE2_SIZE` width, and byte order; the file records the version and
those three, and libselinux compiles the pattern text instead when
they differ. No Rust regex crate reads that format (the `pcre2` crate
binds the C library, which rsguard does not depend on), so rsguard
skips each blob and reads the pattern text beside it. A text or `.bin`
load in rsguard keeps each
regex as its pattern and builds its DFA the first time a lookup reaches
it (a validating load builds them all at load). An archive stores each
regex's DFA already built, so the first lookup that reaches it checks
and maps the stored DFA instead of building one.

## Making one

`rsfcontext_compile <file_contexts>` writes `<file_contexts>.bin.ra`
next to the input (see [tools.md](tools.md#rsfcontext_compile)). The
archive is stamped with the SHA-256 of the text it was compiled from.
Compiling fails when a regex of the text uses a feature only PCRE2 has,
which a text load drops, or cannot be built as a DFA, so an archive
always holds every spec of its text.

Each overlay needs its own run: `rsfcontext_compile
file_contexts.local` writes the `file_contexts.local.bin.ra` that the
load of that overlay looks for, and the same goes for
`file_contexts.homedirs`. The `.subs` and `.subs_dist` tables are never
compiled; they are read as text.

`LabelFile::to_bin_ra` and `LabelFile::to_bin_ra_with` give the same
bytes to a program that builds images itself, provided the store holds
exactly one text's specs, as `rsfcontext_compile` loads it
(`LabelFileBuilder::build_from_bytes`). They fail for a store loaded
from more than one file or with a dropped spec.

## How a load uses it

For each input file, `LabelFile` first looks for `<path>.bin.ra`:

1. No archive: the load goes on as without rsguard's format, with the
   newer of `<path>` and `<path>.bin` (see
   [differences.md](differences.md#file_contexts-loading)).
2. An archive that can be used: its specs are used for that input.
   `<path>` is read to check the stamp but not parsed, and `<path>.bin`
   is not read.
3. An archive that cannot be used: a line is logged at info level
   (`RUST_LOG=info` shows it for the tools), and the load goes on as
   in 1.

An archive cannot be used when

- it cannot be opened, or is empty;
- its magic or format version (5) is not the one this rsguard writes;
- it was written for another `regex-automata` release line than the
  one this rsguard is built with (0.4), since regex-automata guarantees
  that serialized DFAs deserialize only within one line;
- the SHA-256 of `<path>` differs from the archive's stamp, so a text
  edited after compiling is never answered from the old archive;
- it is truncated, malformed, or names a file kind that does not exist.

A damaged DFA is not noticed at load: the first lookup that reaches it
logs a warning and builds that regex from its pattern.

If `<path>` cannot be read, because it does not exist or for any other
reason, the stamp is not checked and the archive is the input. An image
can ship the archive without the text when it names the file
explicitly (`LabelFileBuilder::path`) or uses the Linux default
`file_contexts`. Android's default search looks for each partition's
text file and skips a partition that has only the archive. A `.bin` is
never checked against the stamp, so an image that ships `.bin` and an
archive but no text keeps using the archive when only the `.bin` is
updated.

A validating load
(`LabelFileBuilder::validate_with`) checks the archive's contexts as it
checks the text's, and a context it rejects fails the load, since the
text it stands for would fail it too. The messages name the archive but
no line.

## Keeping it current

- Compile again whenever the text changes. A stale archive is not used,
  but every load then reads it, fails the stamp check, and parses the
  text.
- Compile again after upgrading rsguard to a release whose archive
  format or `regex-automata` line differs; the CHANGELOG says when.
- Replace an archive by rename, as `rsfcontext_compile` does. A process
  that loaded the archive keeps it mapped and reads its DFAs from the
  mapping. Changing the file in place changes DFAs that were checked
  when first used, which regex-automata leaves undefined, and
  truncating it (`cp` over it, a `>` redirect) makes that process raise
  `SIGBUS` when a lookup reaches a page past the new end.
- Deleting an archive makes the load read the text or `.bin` again. If
  the archive is the only form of a base file, the load then fails; an
  overlay that only had the archive is left out without an error.

## Dense or sparse

`rsfcontext_compile --sparse` (or `BinRaEncoding::Sparse`) stores
sparse DFAs, which are smaller on disk and in memory but slower to
match, because each step searches a packed transition list. The default
is dense. Use sparse where image size matters more than lookup time.

## Differences from a text load

A lookup answers from the archive as from the text it was compiled from
(`tests/bin_ra_roundtrip.rs` compares the two), and the archive keeps
each spec's line number, so `security.sehash` digests and
`LookupRecord::lineno` are the text's too. The digest of the loaded
files (`LabelFile::digest`, when the load asks for it with
`LabelFileBuilder::digest`) covers the archive's bytes and lists the
archive's path, as libselinux's covers `file_contexts.bin`'s when it
loads that. Without it the mapped archive is read only where lookups
touch it.

The byte layout is described in `src/fcontext_bin_ra.rs`. It is not a
stable interface: any rsguard release may change it, together with the
format version that makes older archives unusable.
