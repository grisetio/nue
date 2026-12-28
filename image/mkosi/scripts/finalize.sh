#!/usr/bin/env bash
set -euo pipefail

readonly SELECTION=/usr/share/nue/kernel-selection.env

fail() {
  echo "finalize: $*" >&2
  exit 1
}

selected() {
  local value
  value=$(sed -n "s/^$1=//p" "$BUILDROOT$SELECTION")
  [[ -n $value ]] || fail "$SELECTION has no $1"
  printf '%s\n' "$value"
}

digest() {
  sha256sum <"$1" | cut -d ' ' -f 1
}

export_pinned() {
  local kind=$1 target=$2 path expected
  path=$(selected "${kind}_PATH")
  expected=$(selected "${kind}_SHA256")
  [[ -f $BUILDROOT$path ]] || fail "$path is missing"
  install -m 0644 "$BUILDROOT$path" "$target"
  [[ $(digest "$target") == "$expected" ]] || fail "$path changed after it was pinned"
}

require_services() {
  local unit state
  for unit in nue-firstboot.service nue-swap.service systemd-networkd.service docker.service chrony.service; do
    state=$(mkosi-chroot systemctl is-enabled "$unit") || fail "$unit is ${state:-missing}"
  done
  state=$(mkosi-chroot systemctl --global is-enabled nue-spaced.service) || fail "nue-spaced.service is ${state:-missing}"
  state=$(mkosi-chroot systemctl is-enabled tmp.mount || true)
  [[ $state == masked ]] || fail "tmp.mount is ${state:-missing}, so /tmp would use RAM"
}

require_agent_home() {
  local foreign
  foreign=$(mkosi-chroot find /home/agent ! -user agent -print -quit)
  [[ -z $foreign ]] || fail "$foreign does not belong to agent"
}

require_no_identity() {
  local key machine_id
  for key in "$BUILDROOT"/etc/ssh/ssh_host_*; do
    [[ ! -e $key ]] || fail "the image contains the SSH host key ${key#"$BUILDROOT"}"
  done
  machine_id=$(cat "$BUILDROOT/etc/machine-id")
  [[ -z $machine_id || $machine_id == uninitialized ]] || fail "the image contains a machine ID"
}

unwrap_kernel() {
  local source=$1 target=$2
  [[ -x $BUILDROOT/usr/local/bin/nue ]] || fail "arm64 needs the guest nue binary to unwrap the kernel"
  mkosi-chroot /usr/local/bin/nue image unwrap-kernel --input "$source" --output "$target"
  if [[ $(dd if="$target" bs=1 skip=56 count=4 status=none) != ARMd ]]; then
    rm -f "$target"
    fail "the unwrapped kernel has no ARMd magic"
  fi
}

write_metadata() {
  local boot_kernel=$1
  mkosi-chroot jq -n \
    --arg name "$name" \
    --arg architecture "$DISTRIBUTION_ARCHITECTURE" \
    --arg release "$RELEASE" \
    --arg package "$(selected KERNEL_PACKAGE)" \
    --arg version "$(selected KERNEL_VERSION)" \
    --arg kernel_release "$(selected KERNEL_RELEASE)" \
    --arg kernel_sha256 "$(selected KERNEL_SHA256)" \
    --arg initrd_sha256 "$(selected INITRD_SHA256)" \
    --arg boot_kernel "${boot_kernel##*/}" \
    --arg boot_kernel_sha256 "$(digest "$boot_kernel")" \
    --slurpfile config "$MKOSI_CONFIG" \
    --from-file scripts/metadata.jq >"$OUTPUTDIR/$name.meta.json"
}

name=nue-wild-$DISTRIBUTION_ARCHITECTURE
kernel=$OUTPUTDIR/$name.vmlinuz

require_services
require_agent_home
require_no_identity
export_pinned KERNEL "$kernel"
export_pinned INITRD "$OUTPUTDIR/$name.initrd.img"
if [[ $DISTRIBUTION_ARCHITECTURE == arm64 ]]; then
  unwrap_kernel "$kernel" "$OUTPUTDIR/$name.Image"
  kernel=$OUTPUTDIR/$name.Image
fi
write_metadata "$kernel"
