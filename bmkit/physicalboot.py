"""실제 설치 파일을 읽는 라이브 부팅으로 보호를 전달한다. 동의 전에는 모두 RO다."""
import hashlib
import re

from . import physicalinit
from .validation import require

CASPER = "6cfed5189eabf839164da8f51784c5724b74f0f9867fa4676f45ff35227a9ae7"
CASPER_LIST = "b4195251d8697901a9538b06ee61d059889272ce86479b212b7cf0f6efa8b614"
TOOLS = {
    "sha256sum": "4d2db56c867e5324e0084c9e897f6360d37517de77ac96f2bd31494223d69a60",
    "ld-linux-x86-64.so.2": "bc3a160bc03c5b3d03f8eefada00cc99cb9dee5b0c1057565551b667e087df64",
    "libc.so.6": "097407f53c91508039447fce0de01efeb60360abaa6508a47ec9023ff1d63514",
    "libcrypto.so.3": "2785b623b3867b92d9c996b65b475a2e7ea048fd62155b80db5fbc1ead88b05e"}

LIVE_PACKAGE_UNITS = (
    'apt-daily.service', 'apt-daily-upgrade.service', 'apt-daily.timer',
    'apt-daily-upgrade.timer', 'unattended-upgrades.service', 'packagekit.service',
    'fwupd.service', 'fwupd-refresh.service', 'fwupd-refresh.timer',
    'update-notifier-download.service', 'update-notifier-download.timer', 'apt-news.service')


def patch_casper(data):
    require(isinstance(data, bytes) and hashlib.sha256(data).hexdigest() == CASPER, "ORIGINAL_CASPER")
    marker = b"# don't start autodetection before timeout has expired"
    network = b"if do_interactive_netmount ; then"
    require(data.count(marker) == 1 and data.count(network) == 1, "CASPER_LAYOUT")
    return data.replace(marker, b"return 1\n    " + marker).replace(network, b"if false ; then")


def patch_init(data):
    result = physicalinit.patch_init(data)
    before = b"run_scripts /scripts/init-premount"
    after = b"\nmountroot\n"
    require(result.count(before) == 1 and result.count(after) == 1, "INIT_ORDER")
    fail = b' || { echo BM_PHYSICAL_STOP_HANDOFF >/dev/console; while :; do sleep 3600; done; }\n'
    result = result.replace(before, b"/scripts/bm-physical-ro verify" + fail + b". /conf/param.conf\n" + before)
    return result.replace(after, after + b'/scripts/bm-physical-ro handoff "${rootmnt}"' + fail)


ALLOWED = r'''
allowed_device() {
    test "$MODE" = locked-install || return 1
    test -f /run/bm-physical/allow.env && test ! -L /run/bm-physical/allow.env || return 1
    . /run/bm-physical/allow.env
    test "$ALLOW_MANIFEST" = "$MANIFEST_SHA256" || return 1
    test -f /etc/bm-physical/nonce || return 1
    test "$ALLOW_NONCE" = "$(cat /etc/bm-physical/nonce)" || return 1
    actual=$(readlink -f "/sys/class/block/${1##*/}") || return 1
    case "$actual" in "$ALLOWED_PATH"|"$ALLOWED_PATH"/*) ;; *) return 1 ;; esac
    controller_serial=$(sed 's/^[[:space:]]*//;s/[[:space:]]*$//' "$CONTROLLER_SERIAL_PATH") || return 1
    test "$controller_serial" = "$ALLOWED_SHORT" || return 1
    test "$(cat "$ALLOWED_PATH/size")" = "$ALLOWED_SECTORS"
}
'''

VERIFY = r'''
    if [ "$MODE" = locked-install ]; then
        mkdir -p /run/bm-source || stop STOP_SOURCE
        mount -t iso9660 -o ro,nosuid,nodev,noexec "$source" /run/bm-source || stop STOP_SOURCE
        sum() { /bm-verify/ld-linux-x86-64.so.2 --library-path /bm-verify /bm-verify/sha256sum "$@"; }
        echo "$CASPER_LIST_SHA  /run/bm-source/casper/SHA256SUMS" | sum --check --status || stop STOP_SOURCE
        (cd /run/bm-source/casper && sum --check --status /conf/bm-casper-checksums) || stop STOP_SOURCE
        echo "$PAYLOAD_LIST_SHA  /run/bm-source/bm/payload.sha256" | sum --check --status || stop STOP_PAYLOAD
        (cd /run/bm-source && sum --check --status bm/payload.sha256) || stop STOP_PAYLOAD
        umount /run/bm-source || stop STOP_SOURCE
        cat /proc/sys/kernel/random/uuid >/run/bm-physical/nonce || stop STOP_NONCE
        printf 'export LIVEMEDIA=%s\nexport LIVEMEDIA_TIMEOUT=60\n' "$source" >>/conf/param.conf
        echo BM_PHYSICAL_LOCKED_LIVE >/dev/console
        exit 0
    fi
'''

HANDOFF = r'''
handoff)
    test "$MODE" = locked-install && test "$2" = /root || stop STOP_HANDOFF
    grep -q ' /root overlay ' /proc/mounts || stop STOP_HANDOFF
    test ! -e /root/etc/bm-physical || stop STOP_HANDOFF
    mkdir -m 0700 /root/etc/bm-physical || stop STOP_HANDOFF
    mkdir -p /root/usr/local/libexec /root/etc/udev/rules.d || stop STOP_HANDOFF
    cp /conf/bm-physical.conf /root/etc/bm-physical/config || stop STOP_HANDOFF
    cp /run/bm-physical/nonce /root/etc/bm-physical/nonce || stop STOP_HANDOFF
    cp /scripts/bm-physical-ro /root/usr/local/libexec/bm-physical-ro || stop STOP_HANDOFF
    chmod 0755 /root/usr/local/libexec/bm-physical-ro || stop STOP_HANDOFF
    printf '%s\n' 'ACTION=="add|change", SUBSYSTEM=="block", IMPORT{program}="/usr/local/libexec/bm-physical-ro udev $devnode"' >/root/etc/udev/rules.d/00-bm-physical-ro.rules || stop STOP_HANDOFF
    for name in 63-md-raid-arrays.rules 64-md-raid-assembly.rules 56-lvm.rules 69-lvm.rules 97-dmraid.rules 95-kpartx.rules 95-dm-notify.rules; do
        test ! -e "/root/etc/udev/rules.d/$name" || stop STOP_HANDOFF
        printf '# BM physical: disabled\n' >"/root/etc/udev/rules.d/$name" || stop STOP_HANDOFF
    done
    # 현장 확인 입력과 라이브 자동 로그인 프롬프트가 같은 콘솔을 읽지 않게 한다.
    for prefix in serial-getty getty; do
        terminal=tty1
        test "$prefix" = getty || terminal=ttyS0
        unit="${prefix}@${terminal}.service"
        test ! -e "/root/etc/systemd/system/$unit" || stop STOP_HANDOFF
        ln -s /dev/null "/root/etc/systemd/system/$unit" || stop STOP_HANDOFF
    done
    # 라이브 RAM의 자동 공급만 차단한다. 설치 대상은 원본 squashfs에서 따로 생성한다.
    for unit in BM_LIVE_PACKAGE_UNITS; do
        path="/root/etc/systemd/system/$unit"
        if [ -e "$path" ] || [ -L "$path" ]; then
            test -L "$path" && test "$(readlink "$path")" = /dev/null || stop STOP_HANDOFF
        else
            ln -s /dev/null "$path" || stop STOP_HANDOFF
        fi
    done
    mkdir -p /root/etc/systemd/system/snapd.service.d || stop STOP_HANDOFF
    path=/root/etc/systemd/system/snapd.service.d/10-bm-supply-offline.conf
    test ! -e "$path" && test ! -L "$path" || stop STOP_HANDOFF
    printf '[Service]\nPrivateNetwork=yes\n' >"$path" || stop STOP_HANDOFF
    echo BM_PHYSICAL_LIVE_HANDOFF >/dev/console
    ;;
'''
HANDOFF = HANDOFF.replace('BM_LIVE_PACKAGE_UNITS', ' '.join(LIVE_PACKAGE_UNITS))


def runtime():
    result = physicalinit.RUNTIME
    old = 'test -f /scripts/casper && test -f /conf/bm-physical.conf || exit 90\n. /conf/bm-physical.conf'
    new = '''umask 077
if [ -f /scripts/casper ] && [ -f /conf/bm-physical.conf ]; then
    . /conf/bm-physical.conf
    BDEV=/usr/bin/blockdev
elif [ "$1" = udev ] && [ -f /etc/bm-physical/config ]; then
    . /etc/bm-physical/config
    BDEV=/usr/sbin/blockdev
else
    exit 90
fi
MODE=${MODE:-proof}'''
    require(result.count(old) == 1, "GUARD_LAYOUT")
    result = result.replace(old, new)
    result = result.replace('    echo "BM_PHYSICAL_$1" >/dev/console', '''    echo "BM_PHYSICAL_$1" >/dev/console
    if [ "$1" = STOP_SECURE_BOOT ]; then
        echo 'Secure Boot is NOT ACTIVE. No disk changes were made.' >/dev/console
        echo 'Use UEFI boot with CSM off. Check Active/User Mode and enrolled keys in firmware.' >/dev/console
        echo 'Enabled alone is insufficient in Setup Mode. Firmware keys are never changed automatically.' >/dev/console
    fi''',1)
    result = result.replace('/usr/bin/blockdev', '"$BDEV"').replace('BDEV="$BDEV"', 'BDEV=/usr/bin/blockdev')
    require(result.count("autoinstall|persistent|") == 1, "GUARD_LAYOUT")
    result = result.replace("autoinstall|persistent|", "persistent|")
    result = result.replace('    for argument in $cmd; do',
                            '    case "$cmd" in *" autoinstall "*) test "$MODE" = locked-install || stop STOP_ARGS ;; esac\n'
                            '    for argument in $cmd; do', 1)
    marker = 'readonly_device() {'
    result = result.replace(marker, ALLOWED + '\n' + marker, 1)
    result = result.replace('test -b "$device" || return 1',
                            'test -b "$device" || return 1\n    allowed_device "$device" && return 0', 1)
    marker = '    stop STOP_NO_APPROVAL'
    require(result.count(marker) == 1, "GUARD_LAYOUT")
    result = result.replace(marker, VERIFY + marker)
    # 실물 설치 경로에서는 회전 매체를 보존 목록으로 분리한다. RO 관문은 앞에서 모든 장치에 적용된다.
    old_count = '''        else
            count=$((count + 1))
            disks="$disks /dev/$name"
        fi'''
    new_count = '''        else
            if [ "$MODE" = locked-install ]; then
                rotation=$(cat "$entry/queue/rotational") || stop STOP_INVENTORY
                case "$rotation" in
                    1) echo "BM_HDD_PRESERVED /dev/$name readonly=1" >/dev/console; continue ;;
                    0) ;;
                    *) stop STOP_INVENTORY ;;
                esac
            fi
            count=$((count + 1))
            disks="$disks /dev/$name"
        fi'''
    require(result.count(old_count) == 1, 'GUARD_LAYOUT')
    result = result.replace(old_count, new_count)
    marker = '    test "$count" = 1 || stop STOP_EXTRA_DISK'
    hardware = r'''    if [ "$MODE" = locked-install ]; then
        echo "BM_READONLY_HARDWARE node=$NODE" >/dev/console
        cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/board_name >/dev/console
        sed -n '/^model name/{p;q;}' /proc/cpuinfo >/dev/console
        for observed_disk in $disks; do
            echo "NVMe candidate $observed_disk bytes=$(/usr/bin/blockdev --getsize64 "$observed_disk")" >/dev/console
            udevadm info --query=property --name="$observed_disk" | grep -E '^ID_MODEL=' >/dev/console
        done
    fi
'''
    require(result.count(marker) == 1, "GUARD_LAYOUT")
    result = result.replace(marker, hardware + marker)
    result = result.replace('*) exit 92 ;;', HANDOFF + '\n*) exit 92 ;;')
    # 실제 장비 콘솔은 유지한다. QEMU의 독립 추적에서는 가상 직렬 진단만 선택한다.
    result = result.replace('>/dev/console', '>"$bm_console"')
    prefix = ('bm_console=/dev/console\n'
              '[ "$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)" = QEMU ] && bm_console=/dev/ttyS0\n')
    return result.replace('#!/bin/sh\n', '#!/bin/sh\n' + prefix, 1)


def overlay(original, init, casper, checksums, tools, node, usb_serial, kind, manifest, payload,
            *, signer_fingerprint=None):
    require(hashlib.sha256(original).hexdigest() == physicalinit.ORIGINAL
            and hashlib.sha256(init).hexdigest() == physicalinit.INIT, "ORIGINAL_INITRD")
    require(kind in ("physical-install", "emulation-install")
            and all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                    for value in (manifest, payload)), "MEDIA_CONTEXT")
    require(hashlib.sha256(checksums).hexdigest() == CASPER_LIST, "CASPER_CHECKSUMS")
    require(isinstance(tools, dict) and set(tools) == set(TOOLS)
            and all(hashlib.sha256(tools[name]).hexdigest() == digest for name, digest in TOOLS.items()),
            "VERIFIER_TOOLS")
    members = physicalinit.files(init, node, usb_serial)
    members["init"] = (patch_init(init), 0o755)
    members["scripts/casper"] = (patch_casper(casper), 0o755)
    members["scripts/bm-physical-ro"] = (runtime().encode(), 0o755)
    config = members["conf/bm-physical.conf"][0]
    config += (f"MODE=locked-install\nKIND={kind}\nMANIFEST_SHA256={manifest}\n"
               f"PAYLOAD_LIST_SHA={payload}\nCASPER_LIST_SHA={CASPER_LIST}\n").encode()
    if signer_fingerprint is not None:
        require(isinstance(signer_fingerprint,str)
                and re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}',signer_fingerprint),'MEDIA_TRUST')
        config += ('TRUST_SIGNER_FP='+signer_fingerprint+'\n').encode()
    members["conf/bm-physical.conf"] = (config, 0o600)
    members["conf/bm-casper-checksums"] = (checksums, 0o644)
    members.update({"bm-verify/" + name: (data, 0o755) for name, data in tools.items()})
    return original + b"\0" * (-len(original) % 4) + physicalinit.cpio(members)
