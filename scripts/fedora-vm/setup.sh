#!/usr/bin/env bash
# Copyright 2026 Jeff Kim <hiking90@gmail.com>
# SPDX-License-Identifier: Apache-2.0
#
# Provision a Fedora 41 Cloud VM for rsguard SELinux testing.
#
# One-time setup:
#   1. Download Fedora Cloud base qcow2 (cached at $VM_DIR/Fedora-Cloud-Base.qcow2)
#   2. Create a sparse overlay so the base stays pristine across reboots
#   3. Build a cloud-init NoCloud seed ISO that:
#      - injects the host user's SSH public key into the `fedora` account
#      - grants passwordless sudo
#      - installs Rust toolchain + libselinux-devel + pcre2-devel + clang
#      - leaves SELinux in enforcing mode (Fedora default)
#
# Host prerequisites (install on Arch with `pacman -S libisoburn`):
#   - qemu-system-x86_64, qemu-img, ssh
#   - xorrisofs OR genisoimage OR mkisofs (for the seed ISO)
#
# After this script finishes, run `boot.sh` to start the VM and
# `test.sh` to rsync the project and exercise the test suite.

set -euo pipefail

VM_DIR="${VM_DIR:-$HOME/qemu/fedora-rsguard}"
FEDORA_VERSION="${FEDORA_VERSION:-41}"
DISK_SIZE="${DISK_SIZE:-20G}"
SSH_KEY="${SSH_KEY:-}"

# Fedora Cloud Base image (generic qcow2 with cloud-init). The "Generic"
# variant accepts NoCloud datasource. The point-release suffix (e.g. -1.4)
# changes between releases, and once a version reaches EOL it is moved off the
# active mirror network onto the archive host. So resolve both the filename and
# a live URL at runtime instead of hardcoding them — see resolve_image_url().
FEDORA_MIRRORS=(
    "https://download.fedoraproject.org/pub/fedora/linux/releases/${FEDORA_VERSION}/Cloud/x86_64/images"
    "https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/${FEDORA_VERSION}/Cloud/x86_64/images"
)

BASE_IMG="$VM_DIR/Fedora-Cloud-Base.qcow2"
OVERLAY_IMG="$VM_DIR/overlay.qcow2"
SEED_ISO="$VM_DIR/seed.iso"

log() { printf '[setup] %s\n' "$*"; }
die() { printf '[setup] error: %s\n' "$*" >&2; exit 1; }

# Resolve a working download URL for the Generic Cloud Base qcow2. For each
# mirror, list the image directory, pick the qcow2 for this version (whatever
# point release it happens to be), then confirm the file itself is actually
# served — an EOL release can still appear in a stale index while 404ing on
# download, in which case we fall through to the archive host. Echoes the URL.
resolve_image_url() {
    local base name
    for base in "${FEDORA_MIRRORS[@]}"; do
        name=$(curl -sL --fail "$base/" 2>/dev/null \
            | grep -oE "Fedora-Cloud-Base-Generic-${FEDORA_VERSION}-[0-9.]+\.x86_64\.qcow2" \
            | sort -u | tail -n1) || continue
        [[ -n "$name" ]] || continue
        # Range request acts as a cheap "is the file really there?" probe.
        if curl -sL --fail -r 0-0 -o /dev/null "$base/$name" 2>/dev/null; then
            echo "$base/$name"
            return 0
        fi
    done
    return 1
}

# Pick the first available ISO writer. cloud-init NoCloud requires
# ISO9660 with volume label "cidata" (joliet/rock recommended).
detect_iso_tool() {
    for tool in xorrisofs genisoimage mkisofs; do
        if command -v "$tool" >/dev/null 2>&1; then
            echo "$tool"
            return
        fi
    done
    die "no ISO9660 writer found — install libisoburn (xorriso) or cdrtools"
}

# Resolve the SSH public key path. Prefer ed25519, fall back to rsa.
resolve_ssh_key() {
    if [[ -n "$SSH_KEY" && -f "$SSH_KEY" ]]; then
        return
    fi
    for candidate in "$HOME/.ssh/id_ed25519.pub" "$HOME/.ssh/id_rsa.pub"; do
        if [[ -f "$candidate" ]]; then
            SSH_KEY="$candidate"
            return
        fi
    done
    die "no SSH public key found — generate one with 'ssh-keygen -t ed25519'"
}

mkdir -p "$VM_DIR"

# --- step 1: download base image if missing -----------------------------------
if [[ ! -f "$BASE_IMG" ]]; then
    log "resolving Fedora $FEDORA_VERSION Cloud base image URL..."
    IMG_URL=$(resolve_image_url) \
        || die "no Fedora $FEDORA_VERSION Cloud Base image found on any mirror (releases + archive)"
    log "downloading $IMG_URL (~600 MiB)..."
    # -C - resumes a partial download if interrupted.
    curl -L -C - --fail -o "$BASE_IMG.partial" "$IMG_URL" \
        || die "download failed — check $IMG_URL"
    mv "$BASE_IMG.partial" "$BASE_IMG"
    log "saved to $BASE_IMG"
else
    log "base image already present at $BASE_IMG"
fi

# --- step 2: create overlay (copy-on-write) -----------------------------------
if [[ ! -f "$OVERLAY_IMG" ]]; then
    log "creating $DISK_SIZE overlay on top of base..."
    qemu-img create -f qcow2 -F qcow2 -b "$BASE_IMG" "$OVERLAY_IMG" "$DISK_SIZE"
else
    log "overlay already present at $OVERLAY_IMG"
fi

# --- step 3: build cloud-init seed ISO ----------------------------------------
resolve_ssh_key
ISO_TOOL=$(detect_iso_tool)
log "using SSH key: $SSH_KEY"
log "using ISO tool: $ISO_TOOL"

TMP_SEED="$(mktemp -d)"
trap 'rm -rf "$TMP_SEED"' EXIT

cat > "$TMP_SEED/meta-data" <<EOF
instance-id: rsguard-fedora-1
local-hostname: rsguard-fedora
EOF

# Note: the `fedora` user is the default cloud-init account on Fedora
# Cloud images. We only need to inject our key + give NOPASSWD sudo.
# `dnf install` runs once during first boot.
cat > "$TMP_SEED/user-data" <<EOF
#cloud-config

# DNS workaround: QEMU's built-in DNS proxy at 10.0.2.3 forwards
# queries to the host's /etc/resolv.conf. On hosts where that file is
# a systemd-resolved stub (Arch + most modern desktops), the proxy has
# no real upstream and DNS in the guest fails. We bypass the guest's
# resolved entirely and pin /etc/resolv.conf to public DNS — runs
# before package-update so dnf can reach the mirrors on first boot.
bootcmd:
  - [ sh, -c, "systemctl stop systemd-resolved 2>/dev/null || true" ]
  - [ sh, -c, "systemctl disable systemd-resolved 2>/dev/null || true" ]
  - [ rm, -f, /etc/resolv.conf ]

write_files:
  - path: /etc/resolv.conf
    permissions: '0644'
    content: |
      nameserver 9.9.9.9
      nameserver 1.1.1.1

users:
  - name: fedora
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat "$SSH_KEY")
ssh_pwauth: false
package_update: true
package_upgrade: false
packages:
  - rust
  - cargo
  - clang
  - libselinux-devel
  - libselinux-utils
  - pcre2-devel
  - policycoreutils
  - policycoreutils-python-utils
  - selinux-policy-targeted
  - setools-console
  - git
  - rsync
runcmd:
  # Make sure selinuxfs is mounted and policy is loaded. Fedora Cloud
  # ships SELinux enforcing by default, but log the state for the
  # cloud-init transcript so failures here are diagnosable.
  - [ sh, -c, "getenforce && ls /sys/fs/selinux/access && echo SELINUX_OK" ]
  - [ sh, -c, "echo provisioning-complete > /var/lib/rsguard-ready" ]
EOF

case "$ISO_TOOL" in
    xorrisofs)
        xorrisofs -output "$SEED_ISO" -volid cidata -joliet -rock \
            "$TMP_SEED/user-data" "$TMP_SEED/meta-data" 2>/dev/null
        ;;
    genisoimage|mkisofs)
        "$ISO_TOOL" -output "$SEED_ISO" -volid cidata -joliet -rock \
            "$TMP_SEED/user-data" "$TMP_SEED/meta-data" 2>/dev/null
        ;;
esac

log "seed ISO written to $SEED_ISO"
log "setup complete. next: scripts/fedora-vm/boot.sh"
