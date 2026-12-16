# Changelog

Changes that a user of a previous release can observe are listed here:
the public API, results that differ from before, input that is newly
refused, and defaults. Each release says what to change when upgrading.

## Unreleased

- A `file_contexts` regex whose NFA or DFA would need more than 10 MiB
  no longer compiles, where 0.1.0 kept building it until the process
  ran out of memory: a 72-byte pattern took over 2 GB. A lookup that
  reaches it fails with `EINVAL`, and a validating load fails. Policy
  patterns need far less (63 KB at most in the Fedora and AOSP
  policies tested), so nothing changes for them.

## 0.1.0

The first release on crates.io.

rsguard is a pure-Rust SELinux user-space library for Linux and
Android that needs neither libselinux nor PCRE2. It follows libselinux
3.12; on Android it keeps the behavior of AOSP's libselinux (based on
3.7) in some places. The README lists the libselinux counterpart of
each part, and [docs/differences.md](docs/differences.md) every
deliberate difference.

- Security contexts, access checks, the AVC with the kernel's netlink
  notifications and status page, booleans, enforcing mode and policy
  loading (on Linux also `selinux_mkload_policy` and
  `selinux_init_load_policy`).
- `file_contexts` labeling from text, compiled `file_contexts.bin` (v5
  and v6) and rsguard's own `.bin.ra` archive: lookups, best match,
  partial match and `security.sehash` digests for every released
  libselinux input (`SehashInput`). The digest of the loaded files is
  kept only when the load asks for it with `LabelFileBuilder::digest`
  (`SELABEL_OPT_DIGEST`); otherwise `LabelFile::digest` fails with
  `EINVAL`, as `selabel_digest` does.
- `restorecon`, single-threaded or parallel, and `restorecon_xattr`.
- Android's per-partition context files: property, service, hwservice,
  vndservice, tee_service and keystore2_key contexts.
- `x_contexts`, `sepgsql_contexts`, seusers, `mcstransd` translation,
  and the policy configuration files under one or more configuration
  roots.
- The `rsrestorecon`, `rsrestorecon_xattr` and `rsfcontext_compile`
  binaries.

The minimum supported Rust version is 1.85. `rustix` 1 is part of the
public API: `IoSource::Errno` and `Error::errno` carry its `Errno`, so
a rustix major release would be a breaking rsguard release.
