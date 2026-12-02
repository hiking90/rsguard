#!/usr/bin/env bash
# Copyright 2026 Jeff Kim <hiking90@gmail.com>
# SPDX-License-Identifier: Apache-2.0
#
# Run rsguard's tests on an Android emulator or device.
#
# Uses the device adb already sees (ANDROID_SERIAL picks one of
# several); if there is none, boots the AVD named by $AVD headless and
# leaves it running. Restarts adbd as root (userdebug/eng builds), copies
# tests/corpus to the device, and runs `cargo ndk test` with
# adb-runner.sh as the target runner, so every test binary runs there.
#
# Usage:
#   ./test.sh                      # x86_64, API level 21, as root
#   ./test.sh -- restorecon        # extra args go to cargo test
#   TARGET=i686-linux-android      # Rust target; must match the device ABI
#   API=24                         # NDK API level to build for
#   AVD=rsguard_x86_32             # AVD to boot when no device is attached
#   ANDROID_ROOT=0                 # run as the shell user instead of root
#
# Returns cargo's exit status.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

TARGET="${TARGET:-x86_64-linux-android}"
# The NDK's lowest level. Building for it catches symbols bionic added
# later (getgrnam_r is API 24), which `cargo check` does not.
API="${API:-21}"
AVD="${AVD:-rsguard-x86_64}"
ANDROID_ROOT="${ANDROID_ROOT:-1}"
BOOT_WAIT="${BOOT_WAIT:-300}"
DEVICE_DIR="${RSGUARD_DEVICE_DIR:-/data/local/tmp/rsguard}"
EMULATOR="${EMULATOR:-${ANDROID_HOME:-/opt/android-sdk}/emulator/emulator}"
EMULATOR_LOG="${EMULATOR_LOG:-$PROJECT_ROOT/target/android-emulator.log}"

log() { printf '[android] %s\n' "$*"; }
die() { printf '[android] error: %s\n' "$*" >&2; exit 1; }

case "$TARGET" in
    x86_64-linux-android) ABI=x86_64 ;;
    i686-linux-android) ABI=x86 ;;
    aarch64-linux-android) ABI=arm64-v8a ;;
    armv7-linux-androideabi) ABI=armeabi-v7a ;;
    *) die "unknown Android target $TARGET" ;;
esac

EXTRA_ARGS=()
if [[ "${1:-}" == "--" ]]; then
    shift
    EXTRA_ARGS=("$@")
fi

# --- step 1: a booted device ---------------------------------------------------
if [[ "$(adb get-state 2>/dev/null)" != device ]]; then
    [[ -x "$EMULATOR" ]] || die "no device attached and no emulator at $EMULATOR"
    log "no device attached — booting AVD $AVD (log: $EMULATOR_LOG)"
    mkdir -p "$(dirname "$EMULATOR_LOG")"
    nohup "$EMULATOR" -avd "$AVD" -no-window -no-audio -no-boot-anim \
        -no-snapshot >"$EMULATOR_LOG" 2>&1 &
fi

log "waiting for boot to complete (timeout ${BOOT_WAIT} s)..."
SECONDS=0
until [[ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == 1 ]]; do
    (( SECONDS < BOOT_WAIT )) || die "device did not finish booting"
    sleep 2
done
sdk=$(adb shell getprop ro.build.version.sdk | tr -d '\r')
abis=$(adb shell getprop ro.product.cpu.abilist | tr -d '\r')
log "device up: API level $sdk, ABIs $abis, SELinux $(adb shell getenforce | tr -d '\r')"
[[ ",$abis," == *",$ABI,"* ]] || die "device does not run $ABI binaries ($TARGET)"
(( sdk >= API )) || die "device API level $sdk is below the build level $API"

# --- step 2: root ----------------------------------------------------------------
if [[ "$ANDROID_ROOT" != 0 ]]; then
    # Right after boot, adbd can close the connection that `adb root`
    # opens ("unable to connect for root: closed"), so ask again until
    # the shell runs as root. Once adbd runs as root, `adb root` does
    # not restart it.
    SECONDS=0
    until [[ "$(adb shell id -u 2>/dev/null | tr -d '\r')" == 0 ]]; do
        (( SECONDS < 30 )) || die "adbd did not restart as root (a user build?); try ANDROID_ROOT=0"
        adb root >/dev/null 2>&1 || true
        adb wait-for-device
        sleep 1
    done
fi
log "running as $(adb shell id | tr -d '\r')"

# --- step 3: corpus ------------------------------------------------------------
adb shell "rm -rf $DEVICE_DIR && mkdir -p $DEVICE_DIR/bin $DEVICE_DIR/tmp $DEVICE_DIR/tests"
adb push -q "$PROJECT_ROOT/tests/corpus" "$DEVICE_DIR/tests/" >/dev/null

# --- step 4: cargo ---------------------------------------------------------------
# The runner goes in as --config, which outranks the environment:
# cargo-ndk 4 sets CARGO_TARGET_<TRIPLE>_RUNNER to its own
# cargo-ndk-runner, which does not point the tests at the corpus.
export RSGUARD_DEVICE_DIR="$DEVICE_DIR"

# All test targets unless the extra args pick some (`--test x`, `--lib`).
CARGO_ARGS=(test --no-fail-fast --config "target.$TARGET.runner='$SCRIPT_DIR/adb-runner.sh'")
selects=0
for a in "${EXTRA_ARGS[@]}"; do
    [[ "$a" == -- ]] && break
    [[ "$a" =~ ^--(lib|bins?|tests?)$ ]] && selects=1
done
(( selects )) || CARGO_ARGS+=(--lib --bins --tests)
CARGO_ARGS+=("${EXTRA_ARGS[@]}")
log "running: cargo ndk -t $TARGET --platform $API ${CARGO_ARGS[*]}"
status=0
(cd "$PROJECT_ROOT" && cargo ndk -t "$TARGET" --platform "$API" "${CARGO_ARGS[@]}") \
    || status=$?

adb shell "rm -rf $DEVICE_DIR"
exit "$status"
