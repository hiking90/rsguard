# Tools

`cargo install rsguard` installs three binaries. They log to stderr
through `RUST_LOG`, a comma-separated list whose items are each a level
(`info`), which applies to every target, or `target=level`.

## rsrestorecon

A `restorecon(8)`-like front end. `rsrestorecon --help` lists every
option.

```text
rsrestorecon [-RvnFUlXIWpmjE] [-e <path>]... [-f <file_contexts>] [-T <n>] <path>...
```

- `-R`, `-v`, `-n`, `-F`, `-U`, `-l`, `-I`, `-e`, `-p` and `-m` are
  restorecon's. `-F` means what the platform's restorecon means by it:
  the whole spec context on Linux, ignoring `security.sehash` on
  Android.
- Some letters differ from restorecon(8): `-f` names another
  `file_contexts` (restorecon's `-f` reads a list of paths), `-W` leaves
  `security.sehash` unwritten (restorecon's prints `selabel_stats`
  warnings), `-x` is spelled `--xdev`, and restorecon's `-r`, `-i`, `-D`,
  `-0` and `-o` are not taken.
- Unlike restorecon(8), which uses `security.sehash` only with `-D` or
  `-I`, it reads and writes it by default; `-X` (or `-I`) ignores it and
  `-W` leaves it unwritten.
- `--sehash-libselinux X.Y` picks the libselinux release whose hashed
  input is written and compared (3.0 to 3.12; 3.12 by default, or
  init's on Android), and `--sehash-sha256` writes SHA-256, as Fedora's
  libselinux does. A stored value is read as SHA-1 or SHA-256 by its
  length. Pass the values of the system's libselinux to share
  `security.sehash` with it.
- `-T <n>` walks with `n` threads, `0` meaning one per CPU.
- `--hardlinks` labels each inode from the first path that reaches it,
  keyed by `(st_dev, st_ino)` over all the paths of the run, and `-E`
  also fails on conflicting specs, as setfiles' hard-link check does.
- `-j` leaves files with several hard links alone, as libselinux 3.11's
  `SKIP_MULTILINK`. The directories above such a file still get their
  `security.sehash`, so a later run without `-j` skips them unless
  given `-X`.
- On Linux, `-P <dir>` takes the policy from another policy root, as
  `matchpathcon -P` does, and `--root <sysroot>` relabels the tree under
  a sysroot with the policy its `etc/selinux/config` names. With
  `--root`, the paths given are inside the sysroot: `--root /mnt/image /`
  relabels `/mnt/image`.

## rsrestorecon_xattr

Lists and removes `security.sehash` with the options and output of
`restorecon_xattr(8)`:

```text
rsrestorecon_xattr [-nrmdD] [-e <dir>]... [-f <file_contexts>] [--sehash-libselinux X.Y] <path>
```

- `-v`, which prints the digest of the spec files, is not taken.
- A value is reported as `Match` when it equals the digest of the
  release `--sehash-libselinux X.Y` names: 3.12 by default, or init's on
  Android. Values that libselinux 3.0 to 3.11 wrote are digests of
  another input, so on such a system pass its release, or `-d` removes
  every value it wrote.

## rsfcontext_compile

Writes the [`.bin.ra` archive](bin-ra.md) that `LabelFile` loads
before the text or `.bin` form. Only rsguard reads this format, so
image builds that want it run this tool, once for each file:
`file_contexts`, and its `.local` and `.homedirs` overlays if they are
to be compiled too.

```text
rsfcontext_compile [--sparse | --dense] [-o <out> | --output <out>] [--] <file_contexts>
```

- The output is `<file_contexts>.bin.ra` unless `-o` names another
  path. A load looks only for `<path>.bin.ra`, so an archive written
  elsewhere is used once it is moved there.
- The output gets the input's mode.
- `--sparse` stores sparse DFAs, smaller but slower to match; `--dense`,
  the default, stores dense ones.
- Compiling fails when a regex of the input uses a feature only PCRE2
  has or cannot be built as a DFA.
- An existing archive is replaced by rename, as `sefcontext_compile`
  does, because a loaded `LabelFile` keeps reading the archive it
  mapped. Unlike `sefcontext_compile`, which replaces a symlink output
  itself, an output that is a symlink is resolved and the regular file
  it ends at is replaced. An output that is not a regular file at the
  end of its symlinks, including a dangling symlink, is refused.
