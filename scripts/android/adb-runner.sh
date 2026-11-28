#!/usr/bin/env bash
# Copyright 2026 Jeff Kim <hiking90@gmail.com>
# SPDX-License-Identifier: Apache-2.0
#
# cargo target runner: run one test binary on the device adb talks to.
#
# test.sh sets target.<triple>.runner to this script, so cargo
# calls it as `adb-runner.sh <host exe> <test args...>`. The binary is
# pushed next to the corpus test.sh copied over, and CARGO_MANIFEST_DIR
# / CARGO_TARGET_TMPDIR point there at run time (tests/support/mod.rs
# reads them). adb returns the remote exit status.

set -euo pipefail

exe=$1
shift
dir=${RSGUARD_DEVICE_DIR:-/data/local/tmp/rsguard}
name=$(basename "$exe")

adb push -q "$exe" "$dir/bin/$name" >/dev/null

args=""
for a in "$@"; do
    args+=" $(printf '%q' "$a")"
done

envs="CARGO_MANIFEST_DIR=$dir CARGO_TARGET_TMPDIR=$dir/tmp RUST_BACKTRACE=${RUST_BACKTRACE:-1}"
if [[ -n "${RUST_LOG:-}" ]]; then
    envs+=" RUST_LOG=$(printf '%q' "$RUST_LOG")"
fi

exec adb shell "cd $dir && $envs ./bin/$name$args"
