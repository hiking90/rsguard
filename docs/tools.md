# Tools

`cargo install rsguard` installs three binaries. They log to stderr
through `RUST_LOG` (a level, or `target=level` items separated by
commas).

## rsrestorecon

A `restorecon(8)`-like front end: `-R`, `-n`, `-v`, `-F`, `-U`, `-l`,
`-I`, `-e`, `-T <threads>`, `-p`, `-m`, …; `--hardlinks` and `-E` as in
setfiles; `-j` to leave files with several hard links alone, as
libselinux 3.11's `SKIP_MULTILINK`.

- `-F` means what the platform's restorecon means by it: the whole spec
  context on Linux, ignoring `security.sehash` on Android.
- Unlike restorecon(8), which uses `security.sehash` only with `-D` or
  `-I`, it reads and writes it by default; `-X` (or `-I`) ignores it and
  `-W` leaves it unwritten.
- `--sehash-libselinux X.Y` picks the libselinux release whose hashed
  input is written and compared (3.0 to 3.12; 3.12 by default, or
  init's on Android), and `--sehash-sha256` writes SHA-256, as Fedora's
  libselinux does. A stored value is read as SHA-1 or SHA-256 by its
  length. Pass the values of the system's libselinux to share
  `security.sehash` with it.
- On Linux, `-P <dir>` takes the policy from another policy root, as
  `matchpathcon -P` does, and `--root <sysroot>` relabels the tree under
  a sysroot with the policy its `etc/selinux/config` names.

## rsrestorecon_xattr

Lists and removes `security.sehash` with the options and output of
`restorecon_xattr(8)`.

## rsfcontext_compile

Writes the [`.bin.ra` archive](bin-ra.md) that `LabelFile` loads
before the text or `.bin` form. Only rsguard reads this format, so
image builds that want it run this tool.

```text
rsfcontext_compile [--sparse | --dense] [-o <out>] [--] <file_contexts>
```

- The output is `<file_contexts>.bin.ra` unless `-o` names another
  path.
- `--sparse` stores sparse DFAs, smaller but slower to match; `--dense`,
  the default, stores dense ones.
- An existing archive is replaced by rename, as `sefcontext_compile`
  does, because a loaded `LabelFile` keeps reading the archive it
  mapped. An output that is a symlink is resolved and the file it ends
  at is replaced; an output that is not a regular file is refused.
