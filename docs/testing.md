# Testing

- `cargo test` runs on any Linux or Android host; tests that need
  SELinux print `SKIP` on a host without it.
- `scripts/fedora-vm/setup.sh` builds a Fedora guest image once, and
  `scripts/fedora-vm/test.sh` then runs the whole suite in that guest
  with SELinux enforcing, where the tests that compare against
  libselinux run, and reruns the `_as_root` tests with sudo. A mismatch
  against libselinux fails the run unless `RSGUARD_DIFF_STRICT=0`.
- `tests/diff_libselinux.rs` compares rsguard with the installed
  libselinux, or with another release built from source and loaded
  through `LD_LIBRARY_PATH`, named in `RSGUARD_LIBSELINUX_VERSION`:
  `file_contexts` lookups (in 3.7's order for releases before 3.8),
  validation, `security.sehash` digests, access checks and audit lines,
  seusers, computed decisions and contexts, context lists, restorecon
  flags and hard-link conflicts, and, as root, policy loading.
- `scripts/android/test.sh` runs the suite on an Android emulator or
  device through a cargo target runner, built for API level 21. There
  `tests/android_device.rs` checks property contexts against
  `getprop -Z`, file contexts against the device's `restorecon`, and
  `security.sehash` values against those init wrote.
- In CI, `ci.yml` runs fmt, clippy, rustdoc and the tests on Linux and
  builds the Android targets, for every pull request.
  `selinux-vm.yml` runs the Fedora scripts and `android-emulator.yml`
  runs the Android one on API 34 x86_64 and API 29 x86 emulators, for
  pull requests that touch the code, nightly and on demand.
- `fuzz/` holds cargo-fuzz targets for the text, v5, v6 and `.bin.ra`
  readers, which `fuzz.yml` runs daily and on demand; see
  `fuzz/README.md`.
