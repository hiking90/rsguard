# Testing

- `cargo test` runs everywhere; tests that need SELinux print `SKIP` on
  a host without it.
- `scripts/fedora-vm/test.sh` runs the whole suite in a Fedora guest with
  SELinux enforcing, where the tests that compare against libselinux run,
  then reruns the `_as_root` tests with sudo.
- `tests/diff_libselinux.rs` compares `security.sehash` digests with the
  installed libselinux, or with another release built from source and
  loaded through `LD_LIBRARY_PATH`, named in
  `RSGUARD_LIBSELINUX_VERSION`.
- `scripts/android/test.sh` runs the suite on an Android emulator or device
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
