#!/bin/bash
# Boot only the reviewed base image. No NIC, host shares, persistent overlay or console log.
set -euo pipefail
umask 077
image=$(realpath -- "${1:?Pass the verified Rocky 10.3 GenericCloud qcow2}")
digest=68eae06d402c8b19e7dca06e85bdc43a3476089afa3ee20d93d0d43cf9871e9e
[[ -f "$image" && "$image" != *,* && $(sha256sum < "$image") == "$digest  -" ]] ||
    { echo 'Unsupported image or path' >&2; exit 1; }
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/seed"
cp tests/rocky-vm/guest.py unix/rocky/{compare,kisa_rocky,hardening/harden}.py "$work/seed/"
echo 'instance-id: iid-kisa-offline' > "$work/seed/meta-data"
cat > "$work/seed/user-data" <<'GUEST'
#!/bin/bash
set -eu
trap 'poweroff' EXIT
exec >/dev/ttyS0 2>/dev/null
umask 077
mount -o ro,nosuid,nodev,noexec LABEL=cidata /mnt
/usr/bin/python3 -I -B /mnt/guest.py
GUEST
genisoimage -quiet -o "$work/seed.iso" -V cidata -J -R "$work/seed"
timeout 45m qemu-system-x86_64 -accel tcg -cpu max -m 2048 -smp 2 -net none \
    -smbios type=1,serial=kisa-offline-test -vga std -display none -monitor none -serial stdio \
    -no-reboot -drive "file=$image,format=qcow2,snapshot=on,if=virtio" \
    -drive "file=$work/seed.iso,media=cdrom,readonly=on" |
    sed -un 's/\r//g; /^KISA-VM /p' | tee "$work/summary"
grep -qx 'KISA-VM PASS' "$work/summary"
