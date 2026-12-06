# The `.bin.ra` archive

`.bin.ra` is rsguard's compiled form of a `file_contexts` file. `ra`
stands for regex-automata, the crate whose DFAs it holds. Only rsguard
reads it: libselinux and AOSP's libselinux never open it, and its
layout has nothing in common with libselinux's `file_contexts.bin` (v5
or v6) beyond holding the same specs.

## Why it exists

libselinux's `file_contexts.bin` stores each regex as a PCRE2 blob,
which only PCRE2 can use. rsguard reads such a file for its specs and
builds a DFA for every regex again, as it does for the text. A
`.bin.ra` archive stores each regex as a serialized DFA instead, so a
load maps the file and reads the DFAs from the mapping without building
any.

## Making one

`rsfcontext_compile <file_contexts>` writes `<file_contexts>.bin.ra`
next to the input (see [tools.md](tools.md#rsfcontext_compile)).
`LabelFile::to_bin_ra` and `LabelFile::to_bin_ra_with` give the same
bytes to a program that builds images itself. The archive is stamped
with the SHA-256 of the text it was compiled from. Compiling fails if
any regex of the text cannot be built as a DFA; the text itself still
loads, and a lookup that reaches that regex fails as described in
[differences.md](differences.md#file_contexts-lookups).

Overlays get their own archive: `file_contexts.local.bin.ra` and
`file_contexts.homedirs.bin.ra` are compiled from `file_contexts.local`
and `file_contexts.homedirs`. The `.subs` tables are never compiled;
they are read as text.

## How a load uses it

For each input file, `LabelFile` first looks for `<path>.bin.ra`:

1. No archive: the load goes on as libselinux's would, with the newer of
   `<path>` and `<path>.bin`.
2. An archive that can be used: its specs are the input's, and neither
   `<path>` nor `<path>.bin` is read.
3. An archive that cannot be used: an info line is logged, and the load
   goes on as in 1.

An archive cannot be used when

- its magic or format version is not the one this rsguard writes;
- it was written for another `regex-automata` release line than the
  one this rsguard is built with (0.4), because serialized DFAs do not
  carry over between them;
- the SHA-256 of `<path>` differs from the archive's stamp, so a text
  edited after compiling is never answered from the old archive;
- it is truncated or otherwise malformed.

If `<path>` does not exist, the stamp is not checked and the archive is
the input, so an image can ship the archive without the text.

A validating load (`LabelFileBuilder::validate_with`) checks the
archive's contexts as it checks the text's. The archive keeps no line
numbers, so its messages name the archive but no line.

## Keeping it current

- Compile again whenever the text changes. A stale archive is not used,
  but every load then reads it, fails the stamp check, and parses the
  text.
- Compile again after upgrading rsguard to a release whose archive
  format or `regex-automata` line differs; the CHANGELOG says when.
- Replace an archive by rename, as `rsfcontext_compile` does. A process
  that loaded the archive keeps it mapped and reads its DFAs on every
  lookup, so changing the file in place changes those bytes under it,
  and truncating it (`cp` over it, a `>` redirect) makes that process's
  next lookup raise `SIGBUS`.
- Deleting an archive is safe: loads go back to the text or `.bin`.

## Dense or sparse

`rsfcontext_compile --sparse` (or `BinRaEncoding::Sparse`) stores
sparse DFAs, which are smaller on disk and in memory but slower to
match, because each step searches a packed transition list. The default
is dense. Use sparse where image size matters more than lookup time.

## Differences from a text load

A lookup answers from the archive as from the text it was compiled from
(`tests/bin_ra_roundtrip.rs` compares the two), with one exception on
Android: the archive keeps no line
number for literal specs, so a literal and a regex that AOSP's
libselinux orders by line can be ordered differently (see
[differences.md](differences.md#file_contexts-lookups)). The digest of
the loaded files (`LabelFile::digest`) covers the archive's bytes, as
libselinux's covers `file_contexts.bin`'s when it loads that.

The byte layout is described in `src/fcontext_bin_ra.rs`. It is not a
stable interface: any rsguard release may change it, together with the
format version that makes older archives unusable.
