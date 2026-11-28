#!/usr/bin/env bash
# Copyright 2026 Jeff Kim <hiking90@gmail.com>
# SPDX-License-Identifier: Apache-2.0
#
# Interactive SSH into the Fedora SELinux VM. Accepts a remote command
# as positional args (passed to ssh verbatim), or drops into a shell
# when called without arguments.
#
#   ./ssh.sh                       # interactive shell
#   ./ssh.sh getenforce            # one-shot command
#   ./ssh.sh ls /sys/fs/selinux    # inspection
#
# Returns the SSH command's exit status.

set -euo pipefail

SSH_PORT="${SSH_PORT:-2223}"
SSH_USER="${SSH_USER:-fedora}"
VM_HOST="${VM_HOST:-localhost}"

exec ssh \
    -p "$SSH_PORT" \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR \
    "$SSH_USER@$VM_HOST" \
    "$@"
