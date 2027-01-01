"""실물 설치기 이전 보호의 검증용 initramfs 오버레이. 설치 허가 경로는 없다.

원본 initrd는 변경하지 않고 마지막 newc 아카이브로 보호를 추가한다.
가상 UEFI·양성 대조·재부팅 검증 전에는 이 출력으로 USB를 기록하면 안 된다.
"""
import hashlib
import re
import stat

from .physical import USB_BYTES
from .validation import require

ORIGINAL = "26edba6a03a2424ddcb1a7a971acf137933a7fade74cf961594931976024550d"
INIT = "26f5f5a706dd766158c01c7a9f4c75814a77519e9a4f7489a3cf8cf6312e8aef"
DISABLE = ("63-md-raid-arrays.rules", "64-md-raid-assembly.rules", "56-lvm.rules",
           "69-lvm.rules", "97-dmraid.rules", "95-kpartx.rules", "95-dm-notify.rules")

RUNTIME = r'''#!/bin/sh
# 이 파일은 RAM의 initramfs 안에서만 실행한다. 내부 설치와 쓰기 해제는 없다.
stop() {
    echo "BM_PHYSICAL_$1" >/dev/console
    if [ -e /run/bm-physical/verify-stage ]; then
        case " $(cat /proc/cmdline) " in
            *" bm.proof=reboot "*) echo BM_PHYSICAL_REBOOT >/dev/console; reboot -f ;;
        esac
    fi
    while :; do sleep 3600; done
}
test -f /scripts/casper && test -f /conf/bm-physical.conf || exit 90
. /conf/bm-physical.conf
test "$INTERNAL_WRITE" = 0 || stop STOP_POLICY
cmd=" $(cat /proc/cmdline) "
case "$cmd" in *" bm.physical=1 "*) ;; *) exit 91 ;; esac
readonly_device() {
    device="$1"
    test -b "$device" || return 1
    # 비어 있는 광학 장치는 열기 자체가 실패할 수 있다. 커널이 이미 RO이면 유지한다.
    test "$(cat "/sys/class/block/${device##*/}/ro")" != 1 || return 0
    /usr/bin/blockdev --setro "$device" || return 1
    test "$(/usr/bin/blockdev --getro "$device")" = 1 &&
        test "$(cat "/sys/class/block/${device##*/}/ro")" = 1
}
case "$1" in
arm)
    mkdir -p /run/bm-physical
    for required in nopersistent noresume raid=noautodetect; do
        case "$cmd" in *" $required "*) ;; *) stop STOP_ARGS ;; esac
    done
    for argument in $cmd; do
        case "$argument" in
            autoinstall|persistent|persistent-*|resume=*|resume_offset=*|todisk=*|toram|netboot=*|url=*|iso-url=*|iso-scan/*|debian-installer/driver-update=*) stop STOP_ARGS ;;
        esac
    done
    test -x /usr/bin/blockdev || stop STOP_BLOCKDEV
    for entry in /sys/class/block/*; do
        test -e "$entry" || continue
        case "${entry##*/}" in loop*|ram*) continue ;; esac
        readonly_device "/dev/${entry##*/}" || stop STOP_READONLY
    done
    echo BM_PHYSICAL_ARMED >/dev/console
    ;;
udev)
    if readonly_device "$2"; then
        echo BM_READONLY=1
    else
        echo "$2" >>/run/bm-physical/failed
        echo "BM_PHYSICAL_RO_FAILURE $2" >/dev/console
        exit 1
    fi
    ;;
verify)
    touch /run/bm-physical/verify-stage
    secure=
    for file in /sys/firmware/efi/efivars/SecureBoot-*; do
        test -f "$file" || continue
        secure=$(dd if="$file" bs=1 skip=4 count=1 2>/dev/null)
    done
    test "$secure" = "$(printf '\001')" || stop STOP_SECURE_BOOT
    echo BM_PHYSICAL_SECURE_BOOT_1 >/dev/console
    for entry in /sys/class/block/*; do
        test -e "$entry" || continue
        echo "BM_PHYSICAL_STATE ${entry##*/} ro=$(cat "$entry/ro") sectors=$(cat "$entry/size")" >/dev/console
    done
    if [ -e /run/bm-physical/failed ]; then
        cat /run/bm-physical/failed >/dev/console
    fi
    test ! -e /run/bm-physical/failed || stop STOP_READONLY
    source=
    disks=
    count=0
    for entry in /sys/class/block/*; do
        test -e "$entry" || continue
        name="${entry##*/}"
        case "$name" in loop*|ram*) continue ;; esac
        test "$(cat "$entry/ro")" = 1 || stop STOP_READONLY
        test ! -f "$entry/partition" || continue
        case "$name" in sr*) continue ;; esac
        udevadm info --query=property --path="$entry" >/run/bm-physical/properties || stop STOP_INVENTORY
        serial=$(sed -n 's/^ID_SERIAL_SHORT=//p' /run/bm-physical/properties)
        if grep -qx ID_BUS=usb /run/bm-physical/properties && test "$serial" = "$USB_SERIAL"; then
            test -z "$source" || stop STOP_SOURCE
            test "$(/usr/bin/blockdev --getsize64 "/dev/$name")" = "$SOURCE_BYTES" || stop STOP_SOURCE
            source="/dev/$name"
        else
            count=$((count + 1))
            disks="$disks /dev/$name"
        fi
    done
    test -n "$source" || stop STOP_SOURCE
    echo BM_PHYSICAL_SOURCE_OK >/dev/console
    test "$count" = 1 || stop STOP_EXTRA_DISK
    for disk in $disks; do
        if /usr/sbin/blkid -p -c /dev/null "$disk" >/run/bm-physical/signatures 2>/dev/null; then
            stop STOP_EXISTING_DATA
        else
            code=$?
            test "$code" = 2 || stop STOP_INVENTORY
        fi
    done
    echo BM_PHYSICAL_READONLY_OK >/dev/console
    stop STOP_NO_APPROVAL
    ;;
*) exit 92 ;;
esac
'''


def patch_init(original):
    marker = b"run_scripts /scripts/init-top"
    require(isinstance(original, bytes) and original.startswith(b"#!/bin/sh")
            and original.count(marker) == 1 and b"bm-physical-ro" not in original, "INIT_ORDER")
    call = (b"/scripts/bm-physical-ro arm\n"
            b"if [ $? -ne 0 ]; then\n"
            b"    echo BM_PHYSICAL_STOP_ARM >/dev/console\n"
            b"    while :; do sleep 3600; done\nfi\n")
    return original.replace(marker, call + marker, 1)


def files(init, node, usb_serial):
    require(node in ("node01", "node02") and isinstance(usb_serial, str)
            and re.fullmatch(r"[0-9]{20}", usb_serial), "PHYSICAL_PROFILE")
    config = (f"NODE={node}\nUSB_SERIAL={usb_serial}\nSOURCE_BYTES={USB_BYTES}\nINTERNAL_WRITE=0\n")
    rule = (b'ACTION=="add|change", SUBSYSTEM=="block", '
            b'IMPORT{program}="/scripts/bm-physical-ro udev $devnode"\n')
    # ORDER를 바꾸는 대신 init가 premount를 실행하기 전에 직접 대조한다.
    patched = patch_init(init)
    marker = b"run_scripts /scripts/init-premount"
    require(patched.count(marker) == 1 or marker not in init, "INIT_ORDER")
    if marker in patched:
        patched = patched.replace(marker, b"/scripts/bm-physical-ro verify\n" + marker, 1)
    result = {"init": (patched, 0o755), "scripts/bm-physical-ro": (RUNTIME.encode(), 0o755),
              "conf/bm-physical.conf": (config.encode(), 0o600),
              "etc/udev/rules.d/00-bm-physical-ro.rules": (rule, 0o644)}
    for name in DISABLE:
        result["etc/udev/rules.d/" + name] = (b"# BM physical: disabled\n", 0o644)
    return result


def cpio(members):
    """단일 일반 파일만 넣는 결정적 newc 아카이브. 경로·장치 파일은 받지 않는다."""
    require(isinstance(members, dict) and members, "CPIO")
    output = bytearray()
    require("TRAILER!!!" not in members, "CPIO_PATH")
    directories = set()
    for name in members:
        require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_./!-]+", name)
                and not name.startswith("/") and all(part not in ("", ".", "..")
                    for part in name.split("/")), "CPIO_PATH")
        parts = name.split("/")
        directories.update("/".join(parts[:index]) for index in range(1, len(parts)))
    require(not directories.intersection(members), "CPIO_PATH")
    entries = [(name, b"", stat.S_IFDIR | 0o755) for name in sorted(directories)]
    for name, (data, mode) in sorted(members.items()):
        require(isinstance(data, bytes) and mode in (0, 0o600, 0o644, 0o755), "CPIO")
        entries.append((name, data, stat.S_IFREG | mode))
    entries.append(("TRAILER!!!", b"", 0))
    for inode, (name, data, flags) in enumerate(entries, 1):
        encoded = name.encode() + b"\x00"
        fields = (inode, flags, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded), 0)
        output.extend(b"070701" + b"".join(f"{item:08x}".encode() for item in fields))
        output.extend(encoded)
        output.extend(b"\x00" * (-len(output) % 4))
        output.extend(data)
        output.extend(b"\x00" * (-len(output) % 4))
    output.extend(b"\x00" * (-len(output) % 512))
    return bytes(output)


def overlay(original_initrd, init, node, usb_serial):
    require(isinstance(original_initrd, bytes)
            and hashlib.sha256(original_initrd).hexdigest() == ORIGINAL, "ORIGINAL_INITRD")
    require(isinstance(init, bytes) and hashlib.sha256(init).hexdigest() == INIT, "ORIGINAL_INIT")
    require(b"run_scripts /scripts/init-premount" in init, "INIT_ORDER")
    return original_initrd + b"\x00" * (-len(original_initrd) % 4) + cpio(files(init, node, usb_serial))
