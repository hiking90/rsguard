#!/usr/bin/env bash
# Copyright 2026 Jeff Kim <hiking90@gmail.com>
# SPDX-License-Identifier: Apache-2.0
#
# Report VM state: running / SSH reachable / cloud-init done / SELinux on.

set -euo pipefail

VM_DIR="${VM_DIR:-$HOME/qemu/fedora-rsguard}"
SSH_PORT="${SSH_PORT:-2223}"
SSH_USER="${SSH_USER:-fedora}"
PID_FILE="$VM_DIR/qemu.pid"

check() {
    local label="$1" cmd="$2"
    printf '%-30s ' "$label"
    if eval "$cmd" >/dev/null 2>&1; then
        echo "ok"
    else
        echo "FAIL"
    fi
}

echo "VM dir: $VM_DIR"
echo "SSH:    $SSH_USER@localhost:$SSH_PORT"
echo

check "pidfile present" "[[ -f '$PID_FILE' ]]"
if [[ -f "$PID_FILE" ]]; then
    PID=$(cat "$PID_FILE")
    check "qemu PID $PID alive" "kill -0 '$PID'"
fi

ssh_opts=(
    -p "$SSH_PORT"
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR
    -o ConnectTimeout=2
    -o BatchMode=yes
)

check "ssh reachable" "ssh ${ssh_opts[*]} $SSH_USER@localhost true"

if ssh "${ssh_opts[@]}" "$SSH_USER@localhost" true >/dev/null 2>&1; then
    check "cloud-init finished" "ssh ${ssh_opts[*]} $SSH_USER@localhost 'cloud-init status | grep -qE \"status: (done|disabled)\"'"
    check "SELinux enforcing/permissive" "ssh ${ssh_opts[*]} $SSH_USER@localhost 'getenforce | grep -qE \"Enforcing|Permissive\"'"
    check "selinuxfs mounted" "ssh ${ssh_opts[*]} $SSH_USER@localhost 'test -d /sys/fs/selinux/class'"
    check "cargo available" "ssh ${ssh_opts[*]} $SSH_USER@localhost 'command -v cargo'"
fi
