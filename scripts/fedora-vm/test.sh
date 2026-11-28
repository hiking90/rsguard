#!/usr/bin/env bash
# Copyright 2026 Jeff Kim <hiking90@gmail.com>
# SPDX-License-Identifier: Apache-2.0
#
# Run rsguard's test suite inside the Fedora SELinux VM.
#
# Boots the VM in daemon mode if not already up, waits for cloud-init
# to finish provisioning, rsyncs the project tree (excluding `target/`
# and `.git/`), and runs the cargo test suite over SSH.
#
# Unlike a vanilla Ubuntu CI runner, this VM has SELinux enforcing and
# libselinux installed, so it is the one place the SELinux-gated unit
# tests AND the `tests/` integration suite (diff_libselinux, external
# corpus, …) actually execute instead of self-skipping. We therefore
# default to a full `--all-features` run (not `--lib`, which omits the
# `tests/` directory) and promote the libselinux differential diff to a
# hard failure (strict mode) so semantic drift from upstream is caught
# here automatically rather than landing green.
#
# Usage:
#   ./test.sh                # cargo test --all-features (full suite)
#   ./test.sh -- --release   # extra args after `--` go to cargo test
#   CARGO_CMD="check"        # override cargo subcommand
#   RSGUARD_DIFF_STRICT=0    # downgrade libselinux diff to warn-only
#   RSGUARD_ROOT_TESTS=0     # skip the sudo pass over the `_as_root` tests
#
# Returns the first failing command's exit status (cargo's, or the sudo
# pass's).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

VM_DIR="${VM_DIR:-$HOME/qemu/fedora-rsguard}"
SSH_PORT="${SSH_PORT:-2223}"
SSH_USER="${SSH_USER:-fedora}"
VM_HOST="${VM_HOST:-localhost}"
CARGO_CMD="${CARGO_CMD:-test --all-features}"
REMOTE_DIR="${REMOTE_DIR:-/home/$SSH_USER/rsguard}"
# Promote the libselinux differential diff (diff_libselinux.rs) to a
# hard failure by default — the whole point of running on a real
# SELinux host is to catch drift, not just log it.
RSGUARD_DIFF_STRICT="${RSGUARD_DIFF_STRICT:-1}"

# Per-invocation SSH options: skip known_hosts (port-2223 fingerprint
# rotates as overlay rebuilds) and silence the banner.
SSH_BASE_OPTS=(
    -p "$SSH_PORT"
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR
    -o ConnectTimeout=2
    -o ServerAliveInterval=15
)

ssh_run() {
    ssh "${SSH_BASE_OPTS[@]}" "$SSH_USER@$VM_HOST" "$@"
}

log() { printf '[test] %s\n' "$*"; }
die() { printf '[test] error: %s\n' "$*" >&2; exit 1; }

# --- step 1: ensure VM is up + reachable -------------------------------------
PID_FILE="$VM_DIR/qemu.pid"
if ! [[ -f "$PID_FILE" ]] || ! kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    log "VM not running — launching with boot.sh --daemon"
    "$SCRIPT_DIR/boot.sh" --daemon
fi

# TCG (no-KVM) boots are much slower, so allow CI to raise this.
SSH_WAIT="${SSH_WAIT:-180}"
log "waiting for SSH on $VM_HOST:$SSH_PORT (timeout ${SSH_WAIT} s)..."
SECONDS=0
while (( SECONDS < SSH_WAIT )); do
    if ssh_run "true" >/dev/null 2>&1; then
        log "SSH up after ${SECONDS} s"
        break
    fi
    sleep 2
done
ssh_run "true" >/dev/null 2>&1 || die "SSH never came up — check $VM_DIR/console.log"

# --- step 2: wait for cloud-init to finish package install --------------------
# `cloud-init status --wait` blocks until the first-boot pipeline
# completes. On subsequent boots this returns immediately.
log "waiting for cloud-init provisioning to finish..."
ssh_run "cloud-init status --wait" || log "cloud-init reported non-clean status (continuing — packages may still be usable)"

# --- step 3: verify SELinux is live -------------------------------------------
log "verifying SELinux state inside guest..."
ssh_run "set -e
    getenforce
    test -d /sys/fs/selinux/class
    ls /sys/fs/selinux/{access,create,context,policy_capabilities} >/dev/null
    echo guest-selinux-ok" \
    || die "SELinux not active in guest — cloud-init transcript at $VM_DIR/console.log"

# --- step 4: rsync project tree ----------------------------------------------
log "rsyncing project → $SSH_USER@$VM_HOST:$REMOTE_DIR"
ssh_run "mkdir -p $REMOTE_DIR"
rsync -az --delete \
    -e "ssh ${SSH_BASE_OPTS[*]}" \
    --exclude=target \
    --exclude=.git \
    --exclude=node_modules \
    --exclude="*.qcow2" \
    --exclude="*.iso" \
    "$PROJECT_ROOT/" "$SSH_USER@$VM_HOST:$REMOTE_DIR/"

# --- step 5: run cargo ---------------------------------------------------------
EXTRA_ARGS=()
if [[ "${1:-}" == "--" ]]; then
    shift
    EXTRA_ARGS=("$@")
fi

log "running: RSGUARD_DIFF_STRICT=$RSGUARD_DIFF_STRICT cargo $CARGO_CMD ${EXTRA_ARGS[*]:-}"
ssh_run "cd $REMOTE_DIR && RSGUARD_DIFF_STRICT=$RSGUARD_DIFF_STRICT cargo $CARGO_CMD ${EXTRA_ARGS[*]:-} 2>&1"

# --- step 6: tests that need root -----------------------------------------------
# Writing security.sehash needs CAP_SYS_ADMIN, so the `_as_root` tests in
# diff_libselinux.rs print SKIP in step 5. Build their binary as the
# login user (so target/ stays theirs) and run only that binary with sudo.
# Runs for the default full suite; RSGUARD_ROOT_TESTS=0 turns it off.
if [[ "$CARGO_CMD" == "test --all-features" && ${#EXTRA_ARGS[@]} -eq 0 \
      && "${RSGUARD_ROOT_TESTS:-1}" != 0 ]]; then
    log "running the _as_root tests of diff_libselinux with sudo"
    # Right after the suite the guest can be slow to answer the SSH
    # banner within ConnectTimeout; wait for it as step 1 does.
    SECONDS=0
    until ssh_run "true" >/dev/null 2>&1; do
        (( SECONDS < 30 )) || die "SSH stopped answering after the test suite"
        sleep 2
    done
    ssh_run "bash -s -- $REMOTE_DIR" <<'EOF'
set -euo pipefail
cd "$1"
exe=$(cargo test --all-features --test diff_libselinux --no-run 2>&1 \
    | sed -n 's/^ *Executable .*(\(.*\))$/\1/p' | tail -n 1)
if [[ -z "$exe" ]]; then
    echo "diff_libselinux test binary not found" >&2
    exit 1
fi
sudo -n "$exe" as_root --test-threads=1 --nocapture 2>&1
EOF
fi
