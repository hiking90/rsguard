# rsguard

A pure-Rust reimplementation of the parts of libselinux that applications
and system tools use: security contexts and permission checks, the access
vector cache, booleans, enforcing mode and policy loading, `file_contexts`
labeling and restorecon, Android's context files, and the policy
configuration files. It needs neither libselinux nor PCRE2: regexes go
through `regex-automata` and syscalls through `rustix`, while the system
C library still provides `fnmatch`, the user and group lookups, `syslog`
and, on Android, the system properties.

- Platforms: Linux and Android only (any other target is a compile error).
- MSRV: Rust 1.85.
- No Cargo features; everything is built in.

It follows libselinux 3.12; on Android it keeps the behavior of AOSP's
libselinux (based on 3.7) where
[Differences from libselinux](docs/differences.md) says so. For what the
coverage table below does not list, use the
[`selinux`](https://crates.io/crates/selinux) crate, which binds the C
library.

## Coverage

| rsguard | libselinux counterpart |
|---|---|
| `Selinux` | `is_selinux_enabled`, enforcing mode, policy loading, `security_compute_*` |
| `init_load_policy` (Linux) | `selinux_init_load_policy` |
| `SecurityContext` | `getcon`, `context_new` and `context_*`, `selinux_check_access`, `get_ordered_context_list` and `get_default_context` |
| `Avc`, `NetlinkListener` | `avc.c`, the netlink `SETENFORCE` / `POLICYLOAD` notifications |
| `Status` | `selinux_status_*` |
| `LabelFile` | `selabel_*` for `file_contexts`: lookup, best match, partial match, digests, validation |
| `restorecon` | `selinux_restorecon`, `selinux_restorecon_parallel`, `selinux_restorecon_xattr` |
| `android_contexts` | AOSP's property, service, hwservice, vndservice, tee_service and keystore2_key contexts |
| `object_contexts` | `selabel_*` for `x_contexts` and `sepgsql_contexts` |
| `xattr` | `getfilecon` / `setfilecon` and their variants |
| `procattr` | `get*con` / `set*con`, `getpidcon`, `getprevcon`, `setexecfilecon` |
| `getpeercon` | `getpeercon` |
| `check` | `security_check_context`, `security_canonicalize_context` |
| `booleans` | `security_*_boolean*`, `selinux_boolean_sub` |
| `stringrep` | `string_to_security_class`, `security_av_string` and friends |
| `trans` | `mcstransd` translation and colors |
| `seusers` | `getseuserbyname`, `getseuser` |
| `policy_files` | `is_context_customizable`, `get_default_type`, `matchmediacon`, `selinux_check_securetty_context` |
| `PolicyRoot`, `SelinuxPaths` | `selinux_policy_root`, `selinux_*_path`, `selinux_policy_open` |

`LabelFile` reads text `file_contexts` with its `.local` / `.homedirs`
overlays and `.subs` tables, compiled `file_contexts.bin` (v5 and v6),
and rsguard's own `.bin.ra` archive, from one or several files. The
archive holds each regex's regex-automata DFA already built, where the
other forms build it on first use; [docs/bin-ra.md](docs/bin-ra.md)
describes when it is used and how to keep it current.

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

`cargo install rsguard` installs three binaries, described in
[docs/tools.md](docs/tools.md):

- `rsrestorecon`, a `restorecon(8)`-like front end;
- `rsrestorecon_xattr`, which lists and removes `security.sehash` as
  `restorecon_xattr(8)` does;
- `rsfcontext_compile`, which writes the
  [`.bin.ra` archive](docs/bin-ra.md) that `LabelFile` loads first.

## Differences from libselinux

[docs/differences.md](docs/differences.md) lists every place where
rsguard deliberately behaves differently from libselinux. Among them:

- A `file_contexts` regex that uses a feature only PCRE2 has
  (lookaround, a backreference, …) is dropped at load with a warning.
- A policy root other than the system's is a `PolicyRoot` value passed
  to the calls that use it; nothing changes the root of the whole
  process.
- restorecon's walk never follows symlinks, and on Android it leaves
  app data to `installd` by default.

## Testing

`cargo test` runs everywhere; tests that need SELinux print `SKIP` on a
host without it. [docs/testing.md](docs/testing.md) describes the
Fedora VM, Android emulator and libselinux comparison runs, CI and the
fuzz targets.

## License

Apache-2.0. See [LICENSE-APACHE](LICENSE-APACHE).

Parts of [`src/errors.rs`](src/errors.rs) come from the
[`selinux`](https://crates.io/crates/selinux) crate (Koutheir Attouchi,
MIT); the file carries that notice and is `Apache-2.0 AND MIT`. The
behavior reimplemented here follows libselinux, which is public domain.
[`tests/corpus/README.md`](tests/corpus/README.md) lists where the test
fixtures come from.
