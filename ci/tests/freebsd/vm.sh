#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Boot the official FreeBSD cloud image under KVM on the CI runner and run
# ci/tests/freebsd/run.sh in it as root. The exit status is that of run.sh.
#
#   run.sh prepare   first, on the runner
#   vm.sh RELEASE    one of the releases pinned below
#
# Needs qemu-system-x86, qemu-utils, xorriso, xz-utils and openssh-client. The
# VM, its disk and its keys are thrown away.
#
# Env: AC_PORT_2222  port on 127.0.0.1 that leads to sshd in the VM
#      BOOT_TIMEOUT  seconds to wait for sshd (300)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
RELEASE="${1:?usage: vm.sh RELEASE}"
SSH_PORT="${AC_PORT_2222:-2222}"
BOOT_TIMEOUT="${BOOT_TIMEOUT:-300}"

die() {
    echo "::error::$*" >&2
    exit 1
}

# CHECKSUM.SHA256 beside the image, also in the signed announcement at
# https://www.freebsd.org/releases/<release>R/checksums/
case "$RELEASE" in
    14.5) IMAGE_SHA256=a2a8cd84cd59077225a0e75ead852e8a08fe26f9ab251a96d5a4fd4fe1db4454 ;;
    15.2) IMAGE_SHA256=e07479cac65f61f44623b3251aeae53223887e0fc2347d84ed190f01e9d1425b ;;
    *) die "no pinned image for FreeBSD $RELEASE" ;;
esac
IMAGE="FreeBSD-$RELEASE-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2"
URL="https://download.freebsd.org/releases/VM-IMAGES/$RELEASE-RELEASE/amd64/Latest/$IMAGE.xz"

# Emulation without KVM would not finish in time.
[ -c /dev/kvm ] || die "no /dev/kvm on this machine"
if [ "${GITHUB_ACTIONS:-}" = true ] && [ ! -w /dev/kvm ]; then
    echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' \
        | sudo tee /etc/udev/rules.d/99-kvm4all.rules
    sudo udevadm control --reload-rules
    sudo udevadm trigger --settle --name-match=kvm
fi
[ -r /dev/kvm ] && [ -w /dev/kvm ] || die "no access to /dev/kvm"

WORK="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/ac-freebsd-vm.XXXXXX")"
CONSOLE="$WORK/console.log"
QEMU_PID=""
UP=""

cleanup() {
    local rc=$?
    # A VM that never answered or died says why on its console.
    if [ -n "$QEMU_PID" ]; then
        if [ -z "$UP" ] || ! kill -0 "$QEMU_PID" 2>/dev/null; then
            echo "--- last ssh attempt"
            cat "$WORK/ssh.err" 2>/dev/null || true
            echo "--- serial console"
            tail -200 "$CONSOLE" 2>/dev/null || true
        fi
        kill "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
    exit "$rc"
}
trap cleanup EXIT

echo "== fetch $IMAGE =="
bash "$ROOT/.github/scripts/fetch-verify.sh" "$URL" "$IMAGE_SHA256" "$WORK/$IMAGE.xz"
xz -dc -T0 "$WORK/$IMAGE.xz" >"$WORK/disk.qcow2"
rm "$WORK/$IMAGE.xz"
# The image grows its root file system to the disk at first boot.
qemu-img resize -f qcow2 "$WORK/disk.qcow2" 12G

echo "== boot =="
ssh-keygen -q -t ed25519 -N "" -C ci -f "$WORK/id"
ssh-keygen -q -t ed25519 -N "" -C host -f "$WORK/host"
echo "[127.0.0.1]:$SSH_PORT $(cat "$WORK/host.pub")" >"$WORK/known_hosts"

# Seed for nuageinit(7), which the image runs at first boot. The two firstboot
# scripts would update the base system and reboot.
mkdir "$WORK/seed"
cat >"$WORK/seed/meta-data" <<SEED
instance-id: autocert-ci
local-hostname: freebsd-ci
SEED
cat >"$WORK/seed/user-data" <<SEED
#cloud-config
users:
  - name: root
    ssh_authorized_keys:
      - $(cat "$WORK/id.pub")
ssh_pwauth: false
ssh_keys:
  ed25519_private: |
$(sed 's/^/    /' "$WORK/host")
  ed25519_public: $(cat "$WORK/host.pub")
write_files:
  - path: /etc/ssh/sshd_config
    append: true
    content: |
      PermitRootLogin prohibit-password
  - path: /etc/rc.conf.d/firstboot_freebsd_update
    content: |
      firstboot_freebsd_update_enable="NO"
  - path: /etc/rc.conf.d/firstboot_pkg_upgrade
    content: |
      firstboot_pkg_upgrade_enable="NO"
SEED
xorriso -as genisoimage -quiet -output "$WORK/seed.iso" -volid cidata \
    -joliet -rock "$WORK/seed"

qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp "$(nproc)" -m 4G \
    -display none -monitor none -serial "file:$CONSOLE" -no-reboot \
    -drive "file=$WORK/disk.qcow2,format=qcow2,if=virtio,cache=unsafe" \
    -drive "file=$WORK/seed.iso,format=raw,if=virtio,readonly=on" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" \
    -device virtio-net-pci,netdev=net0 \
    -device virtio-rng-pci </dev/null &
QEMU_PID=$!

vm() {
    ssh -F /dev/null -i "$WORK/id" -p "$SSH_PORT" \
        -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10 \
        -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 \
        -o UserKnownHostsFile="$WORK/known_hosts" \
        -o ServerAliveInterval=15 -o ServerAliveCountMax=8 \
        root@127.0.0.1 "$@"
}

SECONDS=0
until vm uname -a </dev/null 2>"$WORK/ssh.err"; do
    kill -0 "$QEMU_PID" 2>/dev/null || die "the VM stopped during boot"
    [ "$SECONDS" -lt "$BOOT_TIMEOUT" ] || die "no ssh to the VM within ${BOOT_TIMEOUT}s"
    sleep 2
done
UP=1
echo "up after ${SECONDS}s"

echo "== copy the tree, install packages =="
tar -C "$ROOT" --exclude=./.git -cf - . \
    | vm 'mkdir /root/autocert && tar -xof - -C /root/autocert'
vm env ASSUME_ALWAYS_YES=yes pkg install -y bash curl gsed </dev/null

echo "== run.sh =="
vm 'cd /root/autocert && bash ci/tests/freebsd/run.sh' </dev/null
