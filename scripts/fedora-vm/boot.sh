#!/usr/bin/env bash
# Copyright 2026 Jeff Kim <hiking90@gmail.com>
# SPDX-License-Identifier: Apache-2.0
#
# Boot the rsguard Fedora SELinux VM.
#
# Default: foreground, serial console on stdio (Ctrl-A X to exit qemu).
#   ./boot.sh
#
# Background daemon (logs to $VM_DIR/console.log, PID at $VM_DIR/qemu.pid):
#   ./boot.sh --daemon
#
# First boot takes ~90 s for cloud-init to install packages over the
# network. Subsequent boots are <10 s. SSH lands on $SSH_PORT (default
# 2223 — avoids the 2222 used by the existing Arch VM in ~/qemu/).

set -euo pipefail

VM_DIR="${VM_DIR:-$HOME/qemu/fedora-rsguard}"
SSH_PORT="${SSH_PORT:-2223}"
RAM_MB="${RAM_MB:-2048}"
SMP="${SMP:-2}"

OVERLAY_IMG="$VM_DIR/overlay.qcow2"
SEED_ISO="$VM_DIR/seed.iso"
PID_FILE="$VM_DIR/qemu.pid"
LOG_FILE="$VM_DIR/console.log"

mode="foreground"
if [[ "${1:-}" == "--daemon" || "${1:-}" == "-d" ]]; then
    mode="daemon"
fi

[[ -f "$OVERLAY_IMG" ]] || { echo "missing $OVERLAY_IMG — run setup.sh first" >&2; exit 1; }
[[ -f "$SEED_ISO" ]]    || { echo "missing $SEED_ISO — run setup.sh first" >&2; exit 1; }

# Refuse to start a second instance on the same disk — qcow2 doesn't
# tolerate concurrent writers and overlay corruption is silent.
if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "VM already running as PID $(cat "$PID_FILE")" >&2
    echo "stop with: kill \$(cat $PID_FILE)" >&2
    exit 1
fi

# Prefer KVM (near-native, local dev), but fall back to pure software
# emulation (TCG) when /dev/kvm is absent or unreadable — e.g. on CI
# runners without nested virtualization. TCG boots are far slower but
# keep the workflow portable. Override explicitly with ACCEL=tcg|kvm.
ACCEL="${ACCEL:-auto}"
if [[ "$ACCEL" == "auto" ]]; then
    if [[ -r /dev/kvm && -w /dev/kvm ]]; then
        ACCEL="kvm"
    else
        ACCEL="tcg"
    fi
fi
if [[ "$ACCEL" == "kvm" ]]; then
    accel_args=(-enable-kvm -cpu host)
    echo "[boot] acceleration: KVM (-cpu host)"
else
    # A concrete CPU model is required under TCG; "max" exposes the
    # widest feature set the emulator supports.
    accel_args=(-accel tcg -cpu max)
    echo "[boot] acceleration: TCG software emulation (no KVM) — expect a slow boot"
fi

qemu_args=(
    "${accel_args[@]}"
    -smp "$SMP"
    -m "$RAM_MB"
    -drive "file=$OVERLAY_IMG,format=qcow2,if=virtio,cache=writeback"
    -drive "file=$SEED_ISO,format=raw,if=virtio,readonly=on"
    -netdev "user,id=net0,hostfwd=tcp::${SSH_PORT}-:22"
    -device virtio-net-pci,netdev=net0
    -device virtio-rng-pci  # speeds up cloud-init's ssh-keygen
)

if [[ "$mode" == "daemon" ]]; then
    echo "[boot] starting QEMU in background — log: $LOG_FILE, pid: $PID_FILE"
    nohup qemu-system-x86_64 \
        "${qemu_args[@]}" \
        -nographic \
        -serial "file:$LOG_FILE" \
        -monitor none \
        -pidfile "$PID_FILE" \
        </dev/null >>"$LOG_FILE" 2>&1 &
    disown
    echo "[boot] waiting up to 5 s for QEMU to drop pidfile..."
    for _ in $(seq 1 50); do
        [[ -f "$PID_FILE" ]] && break
        sleep 0.1
    done
    if [[ -f "$PID_FILE" ]]; then
        echo "[boot] QEMU PID $(cat "$PID_FILE") — first boot may take ~90 s before SSH on :$SSH_PORT"
    else
        echo "[boot] WARNING: pidfile not created; check $LOG_FILE"
        exit 1
    fi
else
    echo "[boot] foreground — exit with Ctrl-A X"
    exec qemu-system-x86_64 \
        "${qemu_args[@]}" \
        -nographic
fi
