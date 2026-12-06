# rsguard

A pure-Rust reimplementation of the parts of libselinux that applications
and system tools use: security contexts and permission checks, the access
vector cache, booleans, enforcing mode and policy loading, `file_contexts`
labeling and restorecon, Android's context files, and the policy
configuration files. It needs neither libselinux nor PCRE2: regexes go
through `regex-automata` and syscalls through `rustix`, while the system
C library still provides `fnmatch`, the user and group lookups, `syslog`
and, on Android, the system properties. It follows
libselinux 3.12; on Android it keeps the behavior of AOSP's libselinux
(based on 3.7) in the places that
[Deliberate differences](#deliberate-differences-from-libselinux) names.

- Platforms: Linux and Android only (any other target is a compile error).
- MSRV: Rust 1.85.
- No Cargo features; everything is built in.

For what the coverage table below does not list, use the
[`selinux`](https://crates.io/crates/selinux) crate, which binds the C
library.

## Coverage

| rsguard | libselinux counterpart |
|---|---|
| `Selinux` (`init`) | `is_selinux_enabled`, selinuxfs discovery, `security_compute_av_flags`, `security_compute_create`, `security_compute_create_name`, `security_getenforce`, `security_setenforce`, `security_load_policy`, `selinux_mkload_policy` |
| `init_load_policy` | `selinux_init_load_policy` |
| `SecurityContext` | `getcon`, `context_new` with `context_*_get` / `context_*_set`, `selinux_check_access` (with `auditdata`), `get_ordered_context_list` / `get_default_context` and their `_with_level` / `_with_role` / `_with_rolelevel` forms (with the `failsafe_context` fallback), `security_compute_av_flags`, `security_compute_create_name` |
| `Avc` | `avc.c` (cache, `avc_has_perm` with `auditdata`, `avc_has_perm_noaudit` and `avc_audit`, audit decisions, callbacks, `avc_open`'s `AVC_OPT_SETENFORCE` as `Avc::set_mode`, `avc_compute_create` with its cached SID, `avc_compute_member`); `NetlinkListener` for `SETENFORCE` / `POLICYLOAD` |
| `Status` | `selinux_status_*` (kernel status page) |
| `LabelFile` | `selabel_open(SELABEL_CTX_FILE)`, `selabel_lookup`, `selabel_lookup_best_match`, `selabel_partial_match`, digests; `SELINUX_CB_VALIDATE` as `LabelFileBuilder::validate_with`, with setfiles' canonicalizing check as `canonicalize_spec_context` |
| `restorecon` | `selinux_restorecon`, `selinux_restorecon_parallel` (with hard-link tracking, progress, and skipping filesystems without `seclabel`), `selinux_restorecon_xattr` |
| `android_contexts` | AOSP's per-partition context handles: service, hwservice, vndservice, tee_service and keystore2_key contexts; `property_contexts` as `init` resolves it |
| `object_contexts` | `selabel_open(SELABEL_CTX_X)` (`x_contexts`) and `selabel_open(SELABEL_CTX_DB)` (`sepgsql_contexts`) with `selabel_lookup_raw` |
| `xattr` | `getfilecon` / `lgetfilecon` / `fgetfilecon` and the `set*` variants |
| `procattr` | `ProcAttr::get`/`set` for the `get*con`/`set*con` family (exec, fscreate, keycreate, sockcreate, …), `getpidcon`, `getprevcon`, `getpidprevcon`, `setexecfilecon` |
| `getpeercon` | `getpeercon` |
| `check` | `security_check_context`, `security_canonicalize_context` |
| `booleans` | `security_get_boolean_*`, `security_set_boolean*`, `security_commit_booleans`, `selinux_boolean_sub` |
| `stringrep` | `string_to_security_class`, `security_av_string` and friends |
| `trans` | `setrans_client.c` (`mcstransd` translation and colors) |
| `seusers` | `getseuserbyname` (with `%group` lines and `REQUIRESEUSERS`), `getseuser` |
| `policy_files` | `is_context_customizable`, `selinux_check_securetty_context`, `get_default_type`, `matchmediacon` |
| `PolicyRoot`, `SelinuxPaths` | `selinux_policy_root`, `selinux_getpolicytype`, the `selinux_*_path` family, `selinux_policy_open` as `PolicyRoot::open`; `PolicyRoot::at` builds the root `selinux_set_policy_root` sets, as a value |

`LabelFile` reads text `file_contexts` with its `.local` / `.homedirs`
overlays and `.subs` tables, compiled `file_contexts.bin` (v5 and v6;
the embedded PCRE2 blobs are skipped and the regexes recompiled), and
rsguard's own `.bin.ra` archive. Several files can be loaded in order,
as Android does with one file per partition and libselinux 3.12 does
with several `SELABEL_OPT_PATH`.

## Examples

Look up the label the policy prescribes for a path:

```rust,no_run
use rsguard::LabelFile;

let label = LabelFile::open_default()?;
let rec = label.lookup("/etc/passwd", 0)?;
println!("policy says /etc/passwd should be {}", rec.raw());
# Ok::<(), rsguard::Error>(())
```

Check a permission:

```rust,no_run
use rsguard::SecurityContext;

let me = SecurityContext::current()?;
let allowed = me.check_access(&me, "process", "ptrace")?;
# Ok::<(), rsguard::Error>(())
```

Relabel a tree, dry run, with one worker per CPU:

```rust,no_run
use rsguard::LabelFile;

let label = LabelFile::open_default()?;
let stats = label.restorecon(["/etc"]).dry_run(true).threads(0).run()?;
println!("{stats:?}");
# Ok::<(), rsguard::Error>(())
```

On Android, look up a binder service and a property:

```rust,no_run
use rsguard::android_contexts::{ContextKind, PropertyContexts, ServiceContexts};

let services = ServiceContexts::open_default(ContextKind::Service)?;
let props = PropertyContexts::open_default()?;
println!("{:?}", services.lookup("activity"));
println!("{:?}", props.lookup("ro.build.fingerprint"));
# Ok::<(), rsguard::Error>(())
```

## Tools

`cargo install rsguard` installs three binaries:

- `rsrestorecon`, a `restorecon(8)`-like front end (`-R`, `-n`, `-v`,
  `-F`, `-U`, `-l`, `-I`, `-e`, `-T <threads>`, `-p`, `-m`, …;
  `--hardlinks` and `-E` as in setfiles; `-j` to leave files with
  several hard links alone, as libselinux 3.11's `SKIP_MULTILINK`;
  `--sehash-libselinux X.Y` and `--sehash-sha256` to share
  `security.sehash` with the system's libselinux). `-F` means what the
  platform's restorecon means by it: the whole spec context on Linux,
  ignoring `security.sehash` on Android. Unlike restorecon(8), which
  uses `security.sehash` only with `-D` or `-I`, it reads and writes it
  by default; `-X` (or `-I`) ignores it and `-W` leaves it unwritten.
  On Linux, `-P <dir>` takes the policy from another policy root, as
  `matchpathcon -P` does, and `--root <sysroot>` relabels the tree
  under a sysroot with the policy its `etc/selinux/config` names;
- `rsrestorecon_xattr`, which lists and removes `security.sehash`
  with the options and output of `restorecon_xattr(8)`;
- `rsfcontext_compile`, which writes the `.bin.ra` archive that
  `LabelFile` loads before the text or `.bin` form. Only rsguard reads
  this format, so image builds that want it run this tool. It replaces
  an existing archive by rename, as `sefcontext_compile` does, because
  a loaded `LabelFile` keeps reading the archive it mapped.

They log to stderr through `RUST_LOG` (a level, or `target=level`
items separated by commas).

## Deliberate differences from libselinux

- restorecon walks by file descriptor (`O_PATH | O_NOFOLLOW` relative to
  the parent) and never follows symlinks. A starting path is opened one
  component at a time, so a symlink among its directories fails it, as
  in libselinux 3.11 (earlier releases let the kernel follow it);
  `RestoreconRun::realpath`, which `rsrestorecon` turns on as
  restorecon(8) does, resolves such a path first.
- A parallel restorecon writes a directory's `security.sehash` only after
  every entry under it has been relabeled; libselinux writes it when
  `readdir` ends.
- restorecon recognises a filesystem without `seclabel` by the
  `st_dev` of each entry, against `/proc/self/mountinfo` read on every
  run. libselinux excludes mount point paths read once per process, so
  it also skips a labeled filesystem mounted below an unlabeled one.
- Hard-link tracking keys inodes by `(st_dev, st_ino)` over all the
  paths of one run; libselinux uses `st_ino` per starting path.
- `security.sehash` is read whether it holds a SHA-1 (upstream
  libselinux, 20 bytes) or a SHA-256 (Fedora's libselinux, 32 bytes);
  each libselinux build reads only its own length. The hashed input
  differs between libselinux releases (3.0 to 3.7, 3.8, 3.9 and 3.10,
  3.11, 3.12), so a value matches only the digest of the release that
  wrote it. restorecon computes and writes the input of one release
  (`SehashFormat`, `rsrestorecon --sehash-libselinux X.Y`): 3.12 on
  Linux, and on Android the one the device's init uses (AOSP's 3.7).
  Whether Fedora's SHA-256 patch also covers the substitution digest
  that 3.12 added is not yet known; rsguard hashes it with the
  algorithm it uses for the others.
- On Android, restorecon writes the whole spec context to a file whose
  label differs (`RestoreconRun::set_specfile_ctx` defaults to on), as
  `selinux_android_restorecon` does; libselinux elsewhere resets only
  the type.
- On Android, restorecon leaves app data to `installd`
  (`RestoreconRun::skip_app_data` defaults to on), with the paths of
  the device's release. `selinux_android_restorecon` labels a package
  path (`/data/data/<pkg>`, `/data/user/<N>/<pkg>`, …) from
  `seapp_contexts`; rsguard reads neither `seapp_contexts` nor
  `packages.list`, so it does not read or write such a path, counts it
  as skipped where AOSP counts a package missing from `packages.list` as
  an error, and has no counterpart to toybox `restorecon -D`. A
  directory of package directories (`/data/user/0`) gets its
  `file_contexts` label without the `security.sehash` AOSP writes on
  it.
- A file on a read-only filesystem is skipped with an info line, as in
  libselinux 3.11, on Android too.
- A policy root other than the system's is a value (`PolicyRoot::at`,
  `PolicyRoot::under`) passed to `LabelFileBuilder::policy_root`,
  `RestoreconRun::policy_root` and `XContexts`/`DbContexts::open_in`,
  or asked directly: `PolicyRoot` has the context list, seusers,
  `customizable_types`, `securetty_types`, media, default type and
  boolean subs lookups, reading its own files. libselinux's
  `selinux_set_policy_root` and `selinux_reset_config` change the root
  of the whole process, and are not provided. `PolicyRoot::at` takes the
  type from the last component as libselinux does, but reads no config,
  so `REQUIRESEUSERS` is off; libselinux keeps the value of the config
  it read before. `selinux_*_path` and the default `file_contexts` do
  not need SELinux to be enabled, as in libselinux.
- A validating load's check is given to one load
  (`LabelFileBuilder::validate_with`); libselinux's `SELINUX_CB_VALIDATE`
  callback applies to every handle of the process. It is asked once per
  distinct context of the load, where libselinux's text path asks once
  per spec line.
- `LabelFile`'s `PartialOrd` (`selabel_cmp`) compares the sets of
  specs, each its pattern, file kind and context, the fields libselinux
  3.7 and earlier compare. libselinux takes regex specs in file order,
  so two stores that list them in another order are incomparable there
  and equal here. From 3.8 libselinux leaves the context out, so stores
  that differ only in contexts are equal there and incomparable here.
- `Avc::compute_create` keeps its answer in the AVC entry, as
  `avc_compute_create` does, but not an answer computed under a policy
  that a load has replaced since; libselinux keeps that one too.
- `Avc::set_mode` fixes the AVC's decisions as enforcing or permissive,
  as `avc_open`'s `AVC_OPT_SETENFORCE` does, and can be changed at any
  time. While the mode is fixed, a kernel `setenforce` is reported once
  as `AvcEvent::SetEnforcing`; libselinux reports it again on every
  later status page change. libselinux's `selinux_check_access` calls
  `avc_open` without options the first time it runs, which clears the
  option; `check_access` leaves the mode as it is.
- restorecon's log lines name the path the policy is asked about; with
  `alternative_root`, libselinux names the path with the root in front.
- When the newest of `file_contexts` / `file_contexts.bin` fails to parse
  and the other one loads, the failed attempt's specs are dropped;
  libselinux keeps them.
- Behavior that libselinux 3.11 changed follows 3.11 on every target:
  `REQUIRESEUSERS=true` turns the setting on and `false` turns it off
  (3.10 and earlier read the two words the other way round; `0` and
  `1` read the same everywhere), and a compiled `file_contexts.bin`
  whose file kind byte is above 7 fails to load.
- A `.subs` line is read whole; libselinux reads it in 1024-byte
  pieces, so it splits a longer line into several.
- The other policy text files (`seusers`, `logins/`, `default_type`,
  `media`, `customizable_types`, `securetty_types`, the context lists,
  `booleans.subs_dist`) are read as bytes split on C `isspace`, as
  libselinux reads them, with two differences:
  - a field a lookup returns (a seuser, level, type or context) that is
    not UTF-8 is an error, where libselinux returns its bytes;
    `boolean_sub`, which cannot fail, gives the name back;
  - a line is read whole. libselinux reads `customizable_types`,
    `default_type` and `media` lines into fixed buffers (a page, 250
    bytes, `PATH_MAX`), splitting a longer line, and its `matchmediacon`
    drops the last character of a last line without a newline.
- Behavior that libselinux 3.12 changed follows 3.12 (on every target
  unless noted):
  - on Linux, the configuration roots `/etc/selinux` and then
    `/usr/lib/selinux` are searched: the config, every policy file a
    `PolicyRoot` lookup reads (`PolicyRoot::open`, the counterpart of
    `selinux_policy_open`), the binary policy (for each version, every
    root before the next lower version), and each default
    `file_contexts` input, base, overlays and subs files, on its own. A
    missing or unreadable (`EACCES`) file passes to the next root.
    `PolicyRoot::at`, like `selinux_set_policy_root`, searches nothing
    else. Android keeps one root, as AOSP's libselinux does;
  - of `file_contexts` and `file_contexts.bin`, only one this process can
    read is chosen, so an unreadable newer `.bin` does not hide the text;
  - selinuxfs is looked for, and mounted by `init_load_policy`, at
    `/sys/fs/selinux` only;
  - a `*` in a `file_contexts.subs` source is one whole path component
    and stands for one component of the path; a `*` inside a component
    fails the load;
  - on Linux, with several `file_contexts` paths, only the first one's
    subs files are read, and a validating load rejects a spec repeated
    within one file but not one a later file restates. Android keeps
    AOSP's behavior, which rejects both;
  - `security.sehash` for a directory a subs entry could rewrite, one
    below it or an ancestor of it (so `/` whenever an entry is loaded),
    and any path with `//`, is one digest of the whole policy and the
    subs entries (`SehashInput::V3_12`), and `partial_match` is true
    there;
  - a lookup that reaches a regex spec whose pattern does not compile
    fails with `EINVAL`, as `compile_regex` leaves it (3.12 fails with
    `EIO` on a match error, where Android, as 3.7, finds no match), and
    on Linux `lookup_best_match` with it; a
    partial match is assumed, and the `security.sehash` digest is what
    each release gives. Earlier rsguard took the spec as matching
    nothing;
  - a `file_contexts` regex matches the whole path as `^(?:re)$`
    (3.11 and earlier compiled `^re$`, so `/a|/b` also matched `/abc`
    and `/x/b`);
  - the first three fields of a `file_contexts` line may hold UTF-8
    (3.11 and earlier accepted only ASCII); a comment or a later field
    may hold any bytes, and fields are split on C `isspace` bytes, so
    a Unicode space stays inside a field;
  - up to 254 input files may be loaded, as 3.12 takes them (3.11 and
    earlier failed past eight when a digest was requested; rsguard
    always keeps one);
  - `getseuser` skips the `logins/` file for a user name that starts
    with `.` or contains `/`;
  - restorecon leaves a directory alone with a warning when it meets it
    again below itself (a bind mount of an ancestor); 3.11 and earlier
    stop the whole walk with `ELOOP`;
  - a starting path with a symlinked directory fails with `ELOOP`
    rather than 3.11's `ENOTDIR`;
  - `check_access` fails when selinuxfs is mounted but the AVC cannot
    be set up, instead of allowing;
  - with a requested level, `default_for_se_user_with_role_level`,
    `default_for_se_user_with_level` and
    `ordered_contexts_for_se_user_with_level` apply it to the failsafe
    context too.
- `Selinux::is_enabled` means that `Selinux::as_self` succeeds, which
  also needs the status page; libselinux's `is_selinux_enabled` looks
  only at the selinuxfs mount and `/etc/selinux/config`.
- `Selinux::load_policy_file` and `init_load_policy` (not on Android,
  which libselinux also leaves them out of) never convert a policy to
  an older version. libselinux does, through libsepol, when the
  installed `policy.<N>` is newer than the kernel takes, as on a system
  whose libsepol is newer than its kernel; rsguard instead loads the
  newest file at or below the kernel's version, and fails, naming the
  newer file, when there is none. `policy-version` in `semanage.conf`
  has semanage write a version the kernel takes.
- `init_load_policy` leaves what `PolicyRoot::system` and
  `Selinux::as_self` have already cached as it is; libselinux's
  `selinux_init_load_policy` rereads the config and sets the selinuxfs
  mount point for the whole process. An init calls `init_load_policy`
  before either.
- `ordered_contexts_for_se_user` also skips the per-user file for a
  user name that starts with `.` or contains `/`, which libselinux
  does not.
- `set_class_mapping` fails for a class with more than 32 permissions;
  libselinux 3.12 drops the extra ones, and earlier releases write
  past the end of their table.
- A thread answers `check_access` cache hits from its own copies of the
  AVC's decisions and SIDs (up to 512 decisions and 1024 SIDs per
  thread) and of the class names, reading only a shared generation
  number, so threads do not wait on each other. libselinux has one
  shared cache behind the caller's lock. A permissive denial still
  updates the shared entry, so it is reported once per process.
- The audit data given to `check_access_with_audit` or
  `has_perm_with_audit` is a `Display` value rendered into the AVC line,
  where libselinux takes a pointer that its `SELINUX_CB_AUDIT` callback
  renders. The line is not cut at libselinux's 1024-byte buffer.
- `file_contexts.rctx`, a name earlier rsguard versions read, is a third
  candidate beside `file_contexts` and `file_contexts.bin`.
- `PropertyContexts` follows `init`'s property_info rules (`exact` entries
  match whole names only) rather than libselinux's prefix-only property
  backend.
- `XContexts::open` and `DbContexts::open` read the path given and do
  not search the configuration roots. libselinux 3.12 also searches for
  a `SELABEL_OPT_PATH` below the policy root; these take no
  `PolicyRoot`, and searching the system's would read a file the caller
  did not name. `open_in` and `open_default` search.
- A `file_contexts` lookup answers as one libselinux does: on Linux
  3.12, which tries a literal equal to the key and then the regex specs
  from the key's deepest node up; on Android AOSP's 3.7, which tries
  the specs without a metacharacter and then the others, each from the
  last one loaded, among those whose stem (first component) is none or
  the key's. The two differ in a few cases, such as a `<<none>>` spec
  in a deeper node under a later spec in an ancestor (no label in 3.12,
  the ancestor's in 3.7), so a Linux answer can differ from that of a
  system with libselinux 3.7 or earlier. libselinux 3.8 alone also
  ranks literals of one key by file kind instead of input.
- On Android a lookup tries the specs of the key's stem only in the
  nodes on the key's path; libselinux 3.7 tries every one. A spec
  elsewhere begins with a fixed prefix the key does not have, so it
  answers only through a regex that leaves that prefix (an alternation
  such as `/a/b/x|/a/c`), or fails the lookup in 3.7 if it does not
  compile and comes later.
- A `.bin.ra` archive keeps no line number for literal specs. An
  Android lookup in one therefore puts a literal below a regex of the
  same input that 3.7 counts as having no metacharacter (`/a/x\d`),
  where 3.7 orders the two by line.
- A `file_contexts` regex that uses a feature only PCRE2 has
  (lookaround, a backreference, a possessive quantifier, a conditional
  group) is dropped at load with a warning and counted in
  `LabelFile::stats`; libselinux compiles it and matches it. Lookups it
  would answer go to another spec, and since the substitution digest of
  `SehashInput::V3_12` hashes every spec, that digest differs from
  libselinux's whenever a spec is dropped.
- libselinux 3.12 fails a lookup with `EIO` when PCRE2 hits its match
  limit on a pathological pattern and path. rsguard's DFAs do not
  backtrack and give the answer PCRE2 would give with no limit.
- Of two literal specs of the same pattern and input, a Linux lookup
  takes the first loaded whose file kind fits, and the substitution
  digest of `SehashInput::V3_12` hashes them in load order. libselinux
  sorts them with `qsort`. glibc's is a merge sort that keeps that
  order, falling back to an unstable sort only when it cannot allocate
  its buffer (2.38 and earlier also for an array over a quarter of
  physical memory); musl's smoothsort need not keep it.
- An `XContexts` or `DbContexts` line whose context is not UTF-8 is
  skipped; libselinux returns its bytes. Patterns are matched by the C
  library's `fnmatch`, as libselinux does, so they match as they do for
  libselinux on the same system.
- A request to `mcstransd` gives up when one send or receive attempt
  waits 500 ms, where libselinux waits without limit; the translations
  then return their input, as on any failed request. An attempt
  interrupted by a signal is retried with a new 500 ms, as libselinux
  retries it.
- The `android_contexts` and `object_contexts` handles return raw
  contexts. They neither translate them through mcstrans nor check them
  against the policy as `selabel_lookup` with `SELABEL_OPT_VALIDATE`
  does; use `raw_to_trans_context` and `check_context_raw` on the
  result.

## Testing

- `cargo test` runs everywhere; tests that need SELinux print `SKIP` on
  a host without it.
- `scripts/fedora-vm/test.sh` runs the whole suite in a Fedora guest with
  SELinux enforcing, where the tests that compare against libselinux run,
  then reruns the `_as_root` tests with sudo.
- `tests/diff_libselinux.rs` compares `security.sehash` digests with the
  installed libselinux, or with another release built from source and
  loaded through `LD_LIBRARY_PATH`, named in
  `RSGUARD_LIBSELINUX_VERSION`.
- `scripts/android/test.sh` runs it on an Android emulator or device
  through a cargo target runner, built for API level 21. There
  `tests/android_device.rs` checks property contexts against
  `getprop -Z`, file contexts against the device's `restorecon`, and
  `security.sehash` values against those init wrote.
- In CI, `selinux-vm.yml` runs the Fedora script and
  `android-emulator.yml` runs the Android one on API 34 x86_64 and
  API 29 x86 emulators, for pull requests that touch the code, nightly
  and on demand.
- `fuzz/` holds cargo-fuzz targets for the text, v5, v6 and `.bin.ra`
  readers; see `fuzz/README.md`.

## License

Apache-2.0. See `LICENSE-APACHE`.

Parts of `src/errors.rs` come from the
[`selinux`](https://crates.io/crates/selinux) crate (Koutheir Attouchi,
MIT); the file carries that notice and is `Apache-2.0 AND MIT`. The
behavior reimplemented here follows libselinux, which is public domain.
`tests/corpus/README.md` lists where the test fixtures come from.
