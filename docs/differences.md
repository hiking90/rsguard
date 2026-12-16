# Differences from libselinux

rsguard follows libselinux 3.12. Where an item below says so, Android
keeps the behavior of AOSP's libselinux, which is based on 3.7. This
page lists every place where rsguard deliberately behaves differently
from libselinux. It also lists the libselinux 3.11 and 3.12 changes
rsguard follows, which a system with an older libselinux lacks. Every
item applies on every target, Android included, unless it names one.

- [`file_contexts` loading](#file_contexts-loading)
- [`file_contexts` lookups](#file_contexts-lookups)
- [Comparing label stores](#comparing-label-stores)
- [`security.sehash`](#securitysehash)
- [restorecon](#restorecon)
- [Policy root and configuration files](#policy-root-and-configuration-files)
- [SELinux state and policy loading](#selinux-state-and-policy-loading)
- [AVC and access checks](#avc-and-access-checks)
- [Translation and other context handles](#translation-and-other-context-handles)

## `file_contexts` loading

- For each input, rsguard first tries its own compiled form,
  `<path>.bin.ra`, which libselinux never reads; see
  [bin-ra.md](bin-ra.md). Without a usable one it chooses between
  `<path>` and `<path>.bin` as libselinux does: the newer, and the
  older if the newer fails to parse.
- Only the candidates this process can read take part in that choice,
  so an unreadable newer `.bin` does not hide the text, as in 3.12.
- When the newer candidate fails to parse and the older one loads, the
  failed attempt's specs are dropped; libselinux keeps them.
- A compiled `file_contexts.bin` whose file kind byte is above 7 fails
  to load, as in 3.11.
- The first three fields of a `file_contexts` line may hold UTF-8, as in
  3.12 (3.11 and earlier accepted only ASCII); a comment or a later field
  may hold any bytes, and fields are split on C `isspace` bytes, so a
  Unicode space stays inside a field.
- With several `file_contexts` paths (`LabelFileBuilder::paths`), Linux
  reads only the first one's subs files, and a validating load rejects a
  spec repeated within one file but not one a later file restates, as in
  3.12. Android reads no subs files, and its validating load rejects
  both, as AOSP's does.
- Up to 254 paths may be loaded, besides the two overlays, as 3.12
  takes them; 3.11 and earlier failed past eight files when a digest was
  requested (`LabelFileBuilder::digest`, `SELABEL_OPT_DIGEST`). 3.12
  also counts other options, such as validate and subset, toward its
  limit; rsguard counts only paths and has no subset option.
- On Linux, a `*` in a `file_contexts.subs` source is one whole path
  component and stands for one component of the path; a `*` inside a
  component fails the load, as in 3.12.
- On Linux, a `.subs` line is read whole; libselinux reads it in
  1024-byte pieces, so it splits a longer line into several.
- There is no counterpart of `SELABEL_OPT_SUBSET`
  (`matchpathcon_init_prefix`), which libselinux has deprecated since
  2.5: every load reads the whole file. libselinux's releases also
  disagree on it. 3.7, and AOSP, keep every spec whose first component
  is a prefix of the subset (`strncmp`, as matchpathcon(3) describes
  it). 3.8 to 3.12 do so for a literal pattern but keep a regex only
  when its first component equals the subset's.
- The check of a validating load is given to that load alone
  (`LabelFileBuilder::validate_with`); libselinux's
  `SELINUX_CB_VALIDATE` callback applies to every handle of the
  process. The check, or the kernel's (`LabelFileBuilder::validate`),
  is asked once per distinct context of the load, where libselinux's
  text path asks once per spec line.
- A regex that uses a feature only PCRE2 has (lookaround, a
  backreference, a possessive quantifier, an atomic or conditional
  group) is dropped with a warning when a text, v5 or v6 `.bin` file is
  loaded, and counted in `LabelFile::stats`; a validating load fails
  instead. libselinux compiles it and matches it. Lookups it would
  answer go to another spec, and every `security.sehash` digest that
  would have hashed it differs from libselinux's. Other PCRE2 syntax
  that rsguard does not recognize (`\g{1}`, `\k<name>`, `(?|`) is kept,
  and fails the lookups that reach it as a pattern that does not
  compile does (see [lookups](#file_contexts-lookups)).

## `file_contexts` lookups

- A lookup answers as one libselinux does: on Linux 3.12, which tries a
  literal equal to the key and then the regex specs from the key's
  deepest node up; on Android AOSP's 3.7, which tries the specs without
  a metacharacter and then the others, each from the last one loaded,
  among those whose stem (first component) is none or the key's. The two
  differ in a few cases, such as a `<<none>>` spec in a deeper node under
  a later spec in an ancestor (no label in 3.12, the ancestor's in 3.7),
  so a Linux answer can differ from that of a system with libselinux 3.7
  or earlier. libselinux 3.8 alone also ranks literals of one key by
  file kind instead of input.
- On Android a lookup tries the specs of the key's stem only in the
  nodes on the key's path; libselinux 3.7 tries every one. A spec
  elsewhere begins with a fixed prefix the key does not have, so it
  answers only through a regex that leaves that prefix (an alternation
  such as `/a/b/x|/a/c`), or fails the lookup in 3.7 if it does not
  compile and comes later.
- Of two literal specs of the same pattern and input, a Linux lookup
  takes the first loaded whose file kind fits, and the substitution
  digest of `SehashInput::V3_12` hashes them in load order. libselinux
  sorts them with `qsort`. glibc's is a merge sort that keeps that order,
  falling back to an unstable sort only when it cannot allocate its
  buffer (2.38 and earlier also for an array over a quarter of physical
  memory); musl's smoothsort need not keep it.
- A regex matches the whole path as `^(?:re)$`, as in 3.12 (3.11 and
  earlier compiled `^re$`, so `/a|/b` also matched `/abc` and `/x/b`).
- A lookup that reaches a regex spec whose pattern does not compile
  fails with `EINVAL`, as 3.12's `compile_regex` leaves it; earlier
  rsguard took the spec as matching nothing. On Linux,
  `lookup_best_match` then fails as a whole, while on Android it skips
  that key. `partial_match` takes such a spec as a possible match. The
  `security.sehash` digest of a directory it could match follows each
  release: 3.8 to 3.10 and 3.12 give none, 3.0 to 3.7 hash the specs
  found before it, and 3.11 hashes only the specs of child nodes.
- libselinux 3.12 fails a lookup with `EIO` when PCRE2 gives up on a
  match, such as at its match limit on a pathological pattern and path;
  on Android, as in 3.7, the spec does not match. rsguard's DFAs do not
  backtrack and give the answer PCRE2 would give with no limit.
- A pattern whose NFA or DFA would need more than 10 MiB, such as `.*>`
  followed by fourteen `.`, does not compile in rsguard: lookups that
  reach it fail as above, and a validating load fails. PCRE2 compiles
  such a pattern into a backtracking program, so libselinux matches it.
  The largest automaton of the Fedora and AOSP policies tested is
  63 KB.

## Comparing label stores

- `LabelFile`'s `PartialOrd` (`selabel_cmp`) compares the sets of specs
  by pattern, file kind and context, the fields libselinux 3.7 and
  earlier compare. libselinux takes regex specs in file order, so two
  stores that list them in another order are incomparable there and
  equal here. From 3.8 libselinux leaves the context out, so stores that
  differ only in contexts are equal there and incomparable here.

## `security.sehash`

- `security.sehash` is read whether it holds a SHA-1 (upstream
  libselinux, 20 bytes) or a SHA-256 (Fedora's libselinux, 32 bytes);
  each libselinux build reads only its own length. The hashed input
  differs between libselinux releases (3.0 to 3.7, 3.8, 3.9 and 3.10,
  3.11, 3.12), so a value matches only the digest of the release that
  wrote it. restorecon writes the digest of one release's input
  (`SehashFormat`, `rsrestorecon --sehash-libselinux X.Y`): 3.12 on
  Linux, and on Android the one the device's init uses (AOSP's 3.7),
  with SHA-1 unless told SHA-256 (`SehashAlgorithm`,
  `rsrestorecon --sehash-sha256`). Whether Fedora's SHA-256 patch also
  covers the substitution digest that 3.12 added is not yet known;
  rsguard hashes it with the algorithm it uses for the others.
- Once a subs entry is loaded, `security.sehash` for a directory a subs
  entry could rewrite, one below it or an ancestor of it (so `/`), and
  for any path with `//`, is one digest of every loaded spec and the
  subs entries (`SehashInput::V3_12`), and `partial_match` is true
  there, as in 3.12.
- The 3.0 to 3.7 input orders specs by line. A v6 `file_contexts.bin`
  records no line numbers for literal specs, so a digest computed from
  one can differ from the one its text gives.

## restorecon

- restorecon walks by file descriptor (`O_PATH | O_NOFOLLOW` relative to
  the parent) and never follows symlinks, as libselinux does since 3.11
  (67bc978b); earlier releases resolve each entry's full path for every
  call, so a symlink swapped in between can redirect a label write. A
  starting path is opened one component at a time, so a symlink among
  its directories fails it (since libselinux 3.11; earlier releases let
  the kernel follow it), with `ELOOP` as in 3.12 where 3.11 gives
  `ENOTDIR`.
  `RestoreconRun::realpath`, which `rsrestorecon` turns on as
  restorecon(8) does, resolves such a path first.
- A directory met again below itself (a bind mount of an ancestor) is
  left alone with a warning, as in 3.12; 3.11 and earlier stop the whole
  walk with `ELOOP`.
- A parallel restorecon writes a directory's `security.sehash` only after
  every entry under it has been relabeled; libselinux writes it when
  `readdir` ends.
- A filesystem without `seclabel` is recognized by the `st_dev` of each
  entry, against `/proc/self/mountinfo` read on every run. libselinux
  reads `/proc/mounts` once per process and excludes the mount points it
  lists, so it also skips a labeled filesystem mounted below an
  unlabeled one.
- A non-directory entry is not `fstat`-ed, as in libselinux since 3.11
  (05e969c2, d5593544): its type comes from `d_type` and, for the check
  above, its device from its directory. Both keep the `fstat` under
  `xdev`, hard-link tracking and `skip_multilink`; rsguard also keeps it
  when an unlabeled filesystem is mounted on a non-directory, which
  gives that entry a device of its own.
- Hard-link tracking keys inodes by `(st_dev, st_ino)` over all the
  paths of one run; libselinux uses `st_ino` per starting path.
- A file on a read-only filesystem is skipped with an info line, as in
  libselinux 3.11.
- Log lines name the path the policy is asked about; with
  `alternative_root`, libselinux names the path with the root in front.
- On Android, restorecon writes the whole spec context to a file whose
  label differs (`RestoreconRun::set_specfile_ctx` defaults to on), as
  `selinux_android_restorecon` does; libselinux elsewhere resets only
  the type.
- On Android, restorecon leaves app data to `installd`
  (`RestoreconRun::skip_app_data` defaults to on), with the paths of the
  device's release. `selinux_android_restorecon` labels a package path
  (`/data/data/<pkg>`, `/data/user/<N>/<pkg>`, …) from `seapp_contexts`;
  rsguard reads neither `seapp_contexts` nor `packages.list`, so it does
  not read or write such a path, counts it as skipped where AOSP counts
  a package missing from `packages.list` as an error, and has no
  counterpart to toybox `restorecon -D`. A directory of package
  directories (`/data/user/0`) gets its `file_contexts` label without
  the `security.sehash` AOSP writes on it.

## Policy root and configuration files

- On Linux, the configuration roots `/etc/selinux` and then
  `/usr/lib/selinux` are searched, as in 3.12, for the config, for
  every policy file a `PolicyRoot` lookup reads (`PolicyRoot::open`, the
  counterpart of `selinux_policy_open`), for the binary policy (for each
  version, every root before the next lower version), and for each
  default `file_contexts` input on its own: the base, each overlay and
  each subs file. A missing or unreadable (`EACCES`) file passes to the
  next root. `PolicyRoot::at`, like `selinux_set_policy_root`, searches
  nothing else. Android keeps one root, as AOSP's libselinux does.
- A policy root other than the system's is a value (`PolicyRoot::at`,
  `PolicyRoot::under`). It is passed to `RestoreconRun::policy_root`,
  `XContexts`/`DbContexts::open_in` and, on Linux,
  `LabelFileBuilder::policy_root`, and its own lookups read its files:
  the context lists, seusers, `customizable_types`, `securetty_types`,
  media, default type and boolean subs. libselinux's
  `selinux_set_policy_root` and `selinux_reset_config` change the root
  of the whole process, and are not provided. `PolicyRoot::at` takes the
  type from the last component as libselinux does, but reads no config,
  so `REQUIRESEUSERS` is off; libselinux keeps the value of the config
  it read before. `selinux_*_path` and the default `file_contexts` do
  not need SELinux to be enabled, as in libselinux.
- `REQUIRESEUSERS=true` turns the setting on and `false` turns it off,
  as in 3.11 (3.10 and earlier read the two words the other way round;
  `0` and `1` read the same everywhere).
- The other policy text files (`seusers`, `logins/`, `default_type`,
  `media`, `customizable_types`, `securetty_types`, the context lists,
  `booleans.subs_dist`) are read as bytes, with fields split as
  libselinux splits them, with two differences:
  - a field a lookup returns (a seuser, level, type or context) that is
    not UTF-8 is an error, where libselinux returns its bytes;
    `boolean_sub`, which cannot fail, gives the name back;
  - a line is read whole. libselinux reads `customizable_types`,
    `default_type` and `media` lines into fixed buffers (a page, 250
    bytes, `PATH_MAX`), splitting a longer line, and (as of 3.10) its
    readers of these three files drop the last byte of a last line
    without a newline.
- `getseuser` skips the `logins/` file for a user name that starts with
  `.` or contains `/`, as in 3.12. `ordered_contexts_for_se_user` also
  skips the per-user file for such a name, which libselinux does not.
- With a requested level, `default_for_se_user_with_role_level`,
  `default_for_se_user_with_level` and
  `ordered_contexts_for_se_user_with_level` apply it to the failsafe
  context too, as in 3.12.
- `XContexts::open` and `DbContexts::open` read the path given and do
  not search the configuration roots. libselinux 3.12 also searches for
  a `SELABEL_OPT_PATH` below the policy root; these take no
  `PolicyRoot`, and searching the system's would read a file the caller
  did not name. `open_in` and `open_default` search.

## SELinux state and policy loading

- selinuxfs is looked for, and mounted by `init_load_policy`, at
  `/sys/fs/selinux` only, as in 3.12.
- `Selinux::is_enabled` means that `Selinux::as_self` succeeds, which
  also needs the status page. libselinux's `is_selinux_enabled` looks
  only at the selinuxfs mount and, except on Android, at whether
  `/etc/selinux/config` exists. So without a config file
  `selinux_check_access` allows everything, while
  `SecurityContext::check_access` asks the policy.
- `Selinux::load_policy_file` and `init_load_policy` (not on Android,
  which libselinux also leaves them out of) never convert a policy to an
  older version. libselinux does, through libsepol, when the installed
  `policy.<N>` is newer than the kernel takes, as on a system whose
  libsepol is newer than its kernel; rsguard instead loads the newest
  file at or below the kernel's version, and fails, naming the newer
  file, when there is none. `policy-version` in `semanage.conf` has
  semanage write a version the kernel takes.
- `init_load_policy` reads the config afresh, as libselinux's
  `selinux_init_load_policy` does, but leaves what `PolicyRoot::system`
  and `Selinux::as_self` have already cached as it is; libselinux also
  replaces the process-wide config and selinuxfs mount point. An init
  calls `init_load_policy` before either.

## AVC and access checks

- `SecurityContext::check_access` fails when selinuxfs is mounted but
  the AVC cannot be set up, as in 3.12; 3.11 stops on an assertion
  there.
- A thread answers `check_access` cache hits from its own copies of the
  AVC's decisions and SIDs (up to 512 decisions and 1024 SIDs per
  thread) and of the class names, reading only a shared generation
  number, so threads do not wait on each other. libselinux has one
  shared cache behind the caller's lock. A permissive denial still
  updates the shared entry, so it is reported once per process.
- `Avc::set_mode` fixes the AVC's decisions as enforcing or permissive,
  as `avc_open`'s `AVC_OPT_SETENFORCE` does, and can be changed at any
  time. While the mode is fixed, a kernel `setenforce` is reported once
  as `AvcEvent::SetEnforcing`; libselinux reports it again on every
  later status page change. libselinux's `selinux_check_access` calls
  `avc_open` without options the first time it runs, which clears the
  option; `check_access` leaves the mode as it is.
- `Avc::compute_create` keeps its answer in the AVC entry, as
  `avc_compute_create` does, but not an answer computed under a policy
  that a load has replaced since; libselinux keeps that one too.
- The audit data given to `SecurityContext::check_access_with_audit` or
  `Avc::has_perm_with_audit` is a `Display` value rendered into the AVC
  line, where libselinux takes a pointer that its `SELINUX_CB_AUDIT`
  callback renders. The line is not cut at libselinux's 1024-byte
  buffer.
- `set_class_mapping` fails for a class with more than 32 permissions;
  libselinux 3.12 drops the extra ones, and earlier releases write past
  the end of their table.

## Translation and other context handles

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
- An `XContexts` or `DbContexts` line whose context is not UTF-8 is
  skipped; libselinux returns its bytes. Patterns are matched by the C
  library's `fnmatch`, as libselinux does, so they match as they do for
  libselinux on the same system.
- `PropertyContexts` follows `init`'s property_info rules (`exact`
  entries match whole names only) rather than libselinux's prefix-only
  property backend. A line that is not UTF-8 is logged and skipped,
  where `init` reads its bytes.
