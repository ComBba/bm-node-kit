"""라이브 ISO와 호스트가 공유하는 폐기용 QEMU 전용 규칙. 실물 허가 경로는 없다."""

import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess

LAB_USER = "bluemango"
HOME_ROOT = Path("/home")


def installed_home(*, initial):
    """설치기가 만든 홈만 확인한다. 기존 폴더와 계정은 보정하지 않는다."""
    import pwd

    home = HOME_ROOT / LAB_USER
    users = [u for u in pwd.getpwall() if u.pw_name == LAB_USER or u.pw_dir == str(home)]
    check(len(users) == 1 and users[0].pw_name == LAB_USER and users[0].pw_dir == str(home)
          and users[0].pw_uid > 0, "ACCOUNT")
    info = home.lstat()
    check(stat.S_ISDIR(info.st_mode) and home.resolve() == home
          and (info.st_uid, info.st_gid) == (users[0].pw_uid, users[0].pw_gid)
          and info.st_mode & 0o722 == 0o700, "HOME")
    if initial:
        check(not os.path.lexists(home / "bm-setup"), "PROJECT_EXISTS")


def check(condition, code):
    if not condition:
        raise ValueError(code)


def expected(node):
    check(node in ("node01", "node02"), "NODE")
    suffix = node[-2:]
    short = "BMLAB00" + suffix
    return {
        "node": node, "release": "noble-r9700-v1", "vendor": "QEMU",
        "board": "LAB-BOARD-" + suffix, "cpu": "QEMU TCG CPU version 2.5+",
        "nic": ["0x8086:0x10d3"], "model": "QEMU NVMe Ctrl",
        "serial": "QEMU_NVMe_Ctrl_" + short + "_1", "short": short,
        "size": 32 * 1024**3, "secure": True, "blank": True,
        "disk_count": 1, "transport": "nvme",
    }


def validate(approval, observed):
    check(approval, "NO_GRANT")
    check(isinstance(approval, dict) and isinstance(observed, dict), "INVALID")
    canonical = expected(approval.get("node"))
    for row in (approval, observed):
        check(row.keys() == canonical.keys(), "FIELDS")
        for name, value in canonical.items():
            check(type(row[name]) is type(value) and row[name] == value, "MISMATCH_" + name.upper())


def single_disk(devices):
    check(isinstance(devices, list) and all(isinstance(d, dict) for d in devices), "INVENTORY")
    candidates = [d for d in devices if not (
        d.get("type") in ("rom", "loop") and d.get("ro") is True)]
    check(len(candidates) == 1, "DISK_COUNT")
    disk = candidates[0]
    check(disk.get("type") == "disk" and disk.get("tran") == "nvme"
          and disk.get("name") == "nvme0n1" and disk.get("ro") is False, "DISK_TYPE")
    check(not disk.get("children") and disk.get("fstype", "unknown") is None
          and disk.get("mountpoints") == [None], "DISK_USED")
    return disk


def blanks(result):
    check(result == {"signatures": []}, "SIGNATURE")


def storage(report, digest, response):
    check(re.fullmatch("[0-9a-f]{64}", digest)
          and response == f"ALLOW {digest}\n".encode("ascii"), "NO_GRANT")
    validate(report, report)
    # Subiquity match.serial 에는 와일드카드가 없는 실제 ID_SERIAL만 쓴다.
    return {"config": [
        {"id": "target", "type": "disk", "match": {"serial": report["serial"]},
         "ptable": "gpt", "grub_device": False},
        {"id": "esp", "type": "partition", "device": "target", "number": 1,
         "size": 1073741824, "flag": "boot", "grub_device": True},
        {"id": "system", "type": "partition", "device": "target", "number": 2, "size": -1},
        {"id": "efifs", "type": "format", "volume": "esp", "fstype": "fat32"},
        {"id": "rootfs", "type": "format", "volume": "system", "fstype": "ext4"},
        {"id": "root", "type": "mount", "device": "rootfs", "path": "/"},
        {"id": "boot", "type": "mount", "device": "efifs", "path": "/boot/efi"},
    ]}


def checksum(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def verify_payload(root, manifest):
    root = root.resolve()
    files = manifest["files"]
    check({"autoinstall.yaml", "bm/labguard.py", "bm/late.sh", "bm/kit/files.sha256",
           "boot/grub/grub.cfg"} <= files.keys(), "INCOMPLETE")
    for name, digest in files.items():
        relative = Path(name)
        check(not relative.is_absolute() and ".." not in relative.parts, "INPUT_PATH")
        path = root / relative
        check(path.resolve() == path and path.is_file() and checksum(path) == digest, "PAYLOAD")


def verify_kit(root, manifest):
    # 매체를 만들 때 파일을 복사한 뒤에도 잠금 목록의 해시와 일치해야 한다.
    listed = {}
    for line in (root / "bm/kit/files.sha256").read_text().splitlines():
        digest, separator, name = line.partition("  ")
        check(separator and re.fullmatch("[0-9a-f]{64}", digest)
              and name not in listed and name and ".." not in Path(name).parts
              and not Path(name).is_absolute(), "KIT_LIST")
        listed[name] = digest
    actual = {path.removeprefix("bm/kit/"): digest for path, digest in manifest["files"].items()
              if path.startswith("bm/kit/") and path != "bm/kit/files.sha256"}
    check(listed and actual == listed, "KIT_DIGEST")


def command(*arguments):
    return subprocess.check_output(arguments, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                                    "LANG": "C"}, timeout=60, text=True,
                                   stderr=subprocess.DEVNULL)


def observe(target):
    command("udevadm", "settle", "--timeout=30")
    result = command("lsblk", "-bJ", "-o", "NAME,TYPE,SIZE,RO,MODEL,SERIAL,TRAN,FSTYPE,MOUNTPOINTS")
    disk = single_disk(json.loads(result)["blockdevices"])
    device = "/dev/" + disk["name"]
    blanks(json.loads(command("wipefs", "--json", "--no-act", device)))
    rows = command("udevadm", "info", "-q", "property", "-n", device)
    udev = dict(row.split("=", 1) for row in rows.splitlines() if "=" in row)
    check(udev["DEVNAME"] == device and disk["model"] == udev["ID_MODEL"]
          and disk["serial"] == udev["ID_SERIAL_SHORT"], "UDEV")
    cpu = {s.partition(":")[2].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
           if s.startswith("model name")}
    check(len(cpu) == 1, "CPU")
    interfaces = [dev for dev in Path("/sys/class/net").glob("*/device")]
    nics = sorted((dev / "vendor").read_text().strip() + ":" + (dev / "device").read_text().strip()
                  for dev in interfaces)
    secure, = Path("/sys/firmware/efi/efivars").glob("SecureBoot-*")
    return {
        "node": target["node"], "release": target["release"],
        "vendor": Path("/sys/class/dmi/id/sys_vendor").read_text().strip(),
        "board": Path("/sys/class/dmi/id/board_name").read_text().strip(),
        "cpu": cpu.pop(), "nic": nics, "model": disk["model"], "serial": udev["ID_SERIAL"],
        "short": disk["serial"], "size": disk["size"], "transport": disk["tran"],
        "disk_count": 1, "secure": secure.read_bytes()[4:] == b"\x01", "blank": True,
    }


def serial(message):
    with open("/dev/ttyS0", "w") as out:
        print("BM_" + message, file=out, flush=True)


def live_source(args, mount):
    # 고정한 casper는 0~59회차에 부팅 매체를 찾는다. 다른 디스크로의 탐색 전환을 막는다.
    required = ("live-media=/dev/sr0", "LIVEMEDIA_TIMEOUT=60", "nopersistent", "noresume")
    check(args.count("---") == 1 and "--" not in args, "MEDIA_ARGS")
    for argument in required:
        key = argument.partition("=")[0]
        check([word for word in args if word.partition("=")[0] == key] == [argument]
              and args.index(argument) < args.index("---"), "MEDIA_ARGS")
    check(not any(word.partition("=")[0] in (
        "persistent", "resume", "todisk", "url", "iso-url", "netboot", "live-media-path",
        "debian-installer/driver-update") for word in args), "MEDIA_ARGS")
    fields = mount.split()
    check(len(fields) == 3 and fields[:2] == ["/dev/sr0", "iso9660"]
          and "ro" in fields[2].split(",") and "rw" not in fields[2].split(","), "MEDIA_MOUNT")


def early():
    # 설치기 밖에서는 어떤 장치도 열지 않는다. 가상 직렬 포트와 읽기 전용 ISO가 모두 필요하다.
    port = Path("/dev/virtio-ports/org.bmkit.lab")
    args = Path("/proc/cmdline").read_text().split()
    check("bm.readonly=1" not in args, "READ_ONLY")
    check(port.is_char_device() and "autoinstall" in args and
          "subiquity.autoinstallpath=/cdrom/autoinstall.yaml" in args, "NO_GRANT")
    live_source(args, command("findmnt", "-n", "-o", "SOURCE,FSTYPE,OPTIONS", "-M", "/cdrom"))
    cd = Path("/cdrom")
    live = Path("/autoinstall.yaml")
    raw = (cd / "bm/manifest.json").read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    manifest = json.loads(raw)
    target = manifest["hardware"]
    validate(target, target)
    config = json.loads(live.read_bytes())
    check(live.read_bytes() == (cd / "autoinstall.yaml").read_bytes(), "CONFIG")
    check(config["autoinstall"]["identity"]["hostname"] == target["node"], "HOSTNAME")
    lock = "!"
    check(config["autoinstall"]["identity"] == {
        "hostname": target["node"], "username": LAB_USER, "password": lock
    } and config["autoinstall"]["user-data"] == {
        "ssh_deletekeys": False, "disable_root": True, "ssh_pwauth": False
    }, "ACCOUNT")
    check(config["autoinstall"]["storage"]["config"][0]["match"] == {"serial": "BM-NO-TARGET"},
          "STORAGE")
    report = observe(target)
    validate(target, report)
    serial("PROBE_OK")
    verify_payload(cd, manifest)
    verify_kit(cd, manifest)
    serial("PAYLOAD_OK")
    message = json.dumps({"hardware": report, "manifest": digest}, sort_keys=True).encode()
    signal.alarm(60)
    with port.open("r+b", buffering=0) as channel:
        channel.write(message + b"\n")
        response = channel.readline(128)
    signal.alarm(0)
    config["autoinstall"]["storage"] = storage(report, digest, response)
    validate(target, observe(target))
    pending = Path("/autoinstall.bm.pending")
    with pending.open("x") as f:
        json.dump(config, f)
    pending.replace(live)
    with Path("/run/bm-lab-grant").open("x") as marker:
        marker.write(digest + "\n")
    serial("GRANT_CONSUMED")


if __name__ == "__main__":
    try:
        early()
    except Exception as exc:
        code = str(exc) if type(exc) is ValueError else type(exc).__name__
        serial("STOP_" + (code if re.fullmatch("[A-Z_]{1,40}", code) else "CHECK"))
        raise SystemExit(1)
