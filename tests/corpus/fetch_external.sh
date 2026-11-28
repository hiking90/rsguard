#!/usr/bin/env bash
# Copyright 2026 Jeff Kim <hiking90@gmail.com>
# SPDX-License-Identifier: Apache-2.0
#
# Fetch real-world corpora used by tests/external_corpus.rs and
# tests/android_contexts.rs.
#
# Network access is required. The downloaded fixtures live under
# tests/corpus/external/ and are git-ignored (see external/.gitignore).
#
# Usage:
#   ./tests/corpus/fetch_external.sh            # fetch all sources
#   ./tests/corpus/fetch_external.sh aosp       # fetch only AOSP file_contexts
#   ./tests/corpus/fetch_external.sh aosp_props # fetch only AOSP property_contexts
#   ./tests/corpus/fetch_external.sh host       # snapshot host SELinux policy

set -euo pipefail

DEST="$(cd "$(dirname "$0")" && pwd)/external"
mkdir -p "$DEST"

fetch_aosp() {
    local url="https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/file_contexts?format=TEXT"
    local out="$DEST/aosp_private.fc"
    echo "[fetch] AOSP private/file_contexts -> $out"
    curl -sSL --fail --max-time 60 "$url" | base64 -d > "$out"
    wc -l "$out"
}

fetch_aosp_props() {
    local url="https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/property_contexts?format=TEXT"
    local out="$DEST/aosp_property_contexts"
    echo "[fetch] AOSP private/property_contexts -> $out"
    curl -sSL --fail --max-time 60 "$url" | base64 -d > "$out"
    wc -l "$out"
}

fetch_aosp_vendor() {
    local url="https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/vendor/file_contexts?format=TEXT"
    local out="$DEST/aosp_vendor.fc"
    echo "[fetch] AOSP vendor/file_contexts -> $out"
    # The raw source contains m4 conditional macros like
    #   starting_at_board_api(202504, `
    #       /vendor/bin/x  u:object_r:foo:s0
    #   ')
    # which is not yet expanded. Strip the macro wrapper lines but
    # keep the body so we still exercise the body's patterns.
    curl -sSL --fail --max-time 60 "$url" \
        | base64 -d \
        | awk '
            /^[a-zA-Z_][a-zA-Z0-9_]*\(.*[[:space:]]+`[[:space:]]*$/ { next }
            /^[[:space:]]*'\'\)'.*$/ { next }
            { print }
        ' > "$out"
    wc -l "$out"
}

snapshot_host() {
    if [ ! -f /etc/selinux/config ]; then
        echo "[skip] host: /etc/selinux/config not present"
        return 0
    fi
    local policy
    policy=$(awk -F= '/^SELINUXTYPE=/ {print $2}' /etc/selinux/config | tr -d ' ')
    if [ -z "$policy" ]; then
        echo "[skip] host: SELINUXTYPE not set"
        return 0
    fi
    local src="/etc/selinux/$policy/contexts/files/file_contexts"
    if [ ! -f "$src" ]; then
        echo "[skip] host: $src not present"
        return 0
    fi
    local out="$DEST/host_${policy}.fc"
    echo "[copy] host policy '$policy' -> $out"
    cp "$src" "$out"
    [ -f "${src}.local" ] && cp "${src}.local" "${out}.local"
    [ -f "${src}.homedirs" ] && cp "${src}.homedirs" "${out}.homedirs"
    wc -l "$out"
}

case "${1:-all}" in
    all)
        fetch_aosp
        fetch_aosp_vendor
        fetch_aosp_props
        snapshot_host
        ;;
    aosp)
        fetch_aosp
        fetch_aosp_vendor
        ;;
    aosp_props)
        fetch_aosp_props
        ;;
    host)
        snapshot_host
        ;;
    *)
        echo "usage: $0 [all|aosp|aosp_props|host]" >&2
        exit 2
        ;;
esac

echo "done. inventory:"
ls -la "$DEST" | grep -v '^total\|\.gitignore' || true
