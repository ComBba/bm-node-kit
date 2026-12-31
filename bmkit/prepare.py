"""폐기용 QEMU 전용 설치 매체. USB 기록과 실물 승인은 제공하지 않는다."""

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from . import labguard
from .offline import stage
from .plan import plans
from .supply import ISO, check_blob, external_root, release_files, select, verify
from .validation import ROOT, require

GRUB = """set timeout=0
set default=0
menuentry 'BM lab - single use' {
    linux /casper/vmlinuz autoinstall subiquity.autoinstallpath=/cdrom/autoinstall.yaml live-media=/dev/sr0 LIVEMEDIA_TIMEOUT=60 nopersistent noresume console=tty0 console=ttyS0,115200n8 systemd.unit=multi-user.target noprompt --- console=tty0 console=ttyS0,115200n8
    initrd /casper/initrd
}
menuentry 'BM lab - read only stop' {
    linux /casper/vmlinuz autoinstall subiquity.autoinstallpath=/cdrom/autoinstall.yaml live-media=/dev/sr0 LIVEMEDIA_TIMEOUT=60 nopersistent noresume bm.readonly=1 console=ttyS0,115200n8 systemd.unit=multi-user.target noprompt ---
    initrd /casper/initrd
}
"""

SOURCES_SHA256 = "3d3e0d097b51c21aeb8d3330de0220e33d29e694dd56c0de5797b8bbc6cb1ec9"
BOOT = {
    "casper/install-sources.yaml": SOURCES_SHA256,
    "casper/initrd": "26edba6a03a2424ddcb1a7a971acf137933a7fade74cf961594931976024550d",
    "EFI/boot/bootx64.efi": "6fe6e1bcbe6cf6baec8e056d40361ca1aa715cc04ddcc2855351de060b84350b",
    "EFI/boot/grubx64.efi": "52b8b3503d3efabfac8793f07e1db5d22c51d90ebb5b6319962fab5d02f49956",
    "casper/vmlinuz": "d5d71ed32239eaa9bcb0528227a7adb62688250ce9f163b3e04e9675ddf86cff",
}


def check_source(source, digest):
    require(source == "ubuntu-desktop-minimal" and digest == SOURCES_SHA256, "SOURCE")


def config(node):
    labguard.expected(node)
    lock = "!"  # 로그인 암호를 만들지 않는다.
    return {"autoinstall": {
        "version": 1,
        "refresh-installer": {"update": False},
        "source": {"id": "ubuntu-desktop-minimal", "search_drivers": False},
        "locale": "en_US.UTF-8",
        "keyboard": {"layout": "us"},
        "timezone": "Asia/Seoul",
        "identity": {"hostname": node, "username": labguard.LAB_USER, "password": lock},
        "user-data": {"ssh_deletekeys": False, "disable_root": True, "ssh_pwauth": False},
        "network": {"version": 2, "renderer": "NetworkManager", "ethernets": {
            "wired": {"match": {"name": "en*"}, "dhcp4": True, "optional": True}}},
        "apt": {"geoip": False, "fallback": "offline-install"},
        "storage": {"config": [{"id": "stop", "type": "disk", "match": {"serial": "BM-NO-TARGET"}}]},
        "early-commands": [["/usr/bin/python3", "-IB", "/cdrom/bm/labguard.py"]],
        "late-commands": [["bash", "/cdrom/bm/late.sh"]],
        "error-commands": ["echo BM_INSTALL_ERROR >/dev/ttyS0", "poweroff -f"],
        "shutdown": "reboot",
    }}


def new_folder(path):
    parent = external_root(path.absolute().parent)
    require(path.name not in ("", ".", ".."), "OUTPUT")
    output = parent / path.name
    output.mkdir(mode=0o700)
    return output


def manifest(root, node):
    plan = next(row for row in plans() if row["name"] == node)
    target = labguard.expected(node)
    require(plan["release"] == target["release"], "RELEASE")
    return {"hardware": target,
            "plan": hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest(),
            "files": {p.relative_to(root).as_posix(): labguard.checksum(p)
                      for p in sorted(root.rglob("*")) if p.is_file()}}


def boot_record(text):
    require("GPT" in text and re.search(r"El Torito boot img\s*:\s*\d+\s+UEFI\s+y\b", text),
            "NO_UEFI")


def xorriso(image, *args):
    return subprocess.run(["xorriso", "-abort_on", "FAILURE", "-indev", image, *args],
                          capture_output=True, check=True, timeout=1800).stdout.decode()


def efi(image):
    report = xorriso(image, "-report_el_torito", "plain", "-report_system_area", "plain")
    boot_record(report)
    record, = [s.split() for s in report.splitlines() if "El Torito boot img" in s and "UEFI" in s]
    sectors, lba = map(int, record[-2:])
    require(0 < sectors <= 65536 and lba > 0, "EFI_RANGE")
    with image.open("rb") as stream:
        stream.seek(2048*lba)
        data = stream.read(sectors*512)
    require(len(data) == sectors*512, "EFI_RANGE")
    return hashlib.sha256(data).hexdigest()


def remaster(original, stage_dir, destination):
    pristine = efi(original)
    listing = stage_dir / "md5sum.txt"
    xorriso(original, "-osirrox", "on", "-extract", "/md5sum.txt", listing)
    changed = [p for p in sorted(stage_dir.rglob("*")) if p.is_file() and p != listing]
    names = [p.relative_to(stage_dir).as_posix() for p in changed]
    lines = [l for l in listing.read_text().splitlines() if not l.endswith(" ./boot/grub/grub.cfg")]
    listing.unlink()
    # 원본 casper 호환용이다. 신뢰 판정은 서명한 원본과 별도 SHA256으로 한다.
    for p, name in zip(changed, names):
        with p.open("rb") as data:
            digest = hashlib.file_digest(data, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()
        lines.append(f"{digest}  ./{name}")
    listing.write_text("\n".join(lines) + "\n")
    # 원본 /boot를 덮어쓰지 않고 메뉴만 교체한다.
    mappings = [arg for path in sorted(stage_dir.iterdir()) if path.name != "boot"
                for arg in ("-map", path, "/" + path.name)]
    mappings.extend(["-map", stage_dir / "boot/grub/grub.cfg", "/boot/grub/grub.cfg"])
    require(not destination.exists() and not destination.is_symlink(), "OUTPUT")
    xorriso(original, "-outdev", destination, *mappings, "-boot_image", "any", "replay",
            "-commit", "-end")
    require(efi(destination) == pristine, "EFI_CHANGED")
    with tempfile.TemporaryDirectory(dir=stage_dir.parent) as tmp:
        checks = {**BOOT, **{name: labguard.checksum(p) for p, name in zip(changed, names)}}
        for name, digest in checks.items():
            out = Path(tmp) / name
            out.parent.mkdir(exist_ok=True, parents=True)
        extracts = [arg for name in checks for arg in ("-extract", "/" + name, Path(tmp) / name)]
        xorriso(destination, "-osirrox", "on", *extracts)
        require(all(labguard.checksum(Path(tmp) / n) == h for n, h in checks.items()), "READBACK")
    return pristine


def prepare(node, release, cache, fallback, output, cosign, lab):
    require(lab is True, "LAB_ONLY")
    target = labguard.expected(node)
    require(release == target["release"], "RELEASE")
    pins = release_files(release)
    source = select(cache, fallback, lambda folder: verify(folder, pins, cosign))
    parent = external_root(output.absolute().parent)
    require(shutil.disk_usage(parent).free >= 12 * 1024**3, "SPACE")
    require(shutil.which("xorriso") and shutil.which("ssh-keygen"), "BUILDER")
    root = new_folder(output)
    with tempfile.TemporaryDirectory(dir=root) as work:
        media = Path(work) / "overlay"
        bm = media / "bm"
        bm.mkdir(parents=True)
        (media / "boot/grub").mkdir(parents=True)
        (media / "boot/grub/grub.cfg").write_text(GRUB)
        config_data = config(node)
        sources = Path(work) / "install-sources.yaml"
        xorriso(source / "iso" / ISO, "-osirrox", "on", "-extract",
                "/casper/install-sources.yaml", sources)
        check_source(config_data["autoinstall"]["source"]["id"], labguard.checksum(sources))
        (media / "autoinstall.yaml").write_text(json.dumps(config_data, indent=2) + "\n")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lab",
                        "-f", root / "lab-key"], capture_output=True, check=True, timeout=60)
        shutil.copyfile(root / "lab-key.pub", bm / "lab-key.pub")
        shutil.copyfile(ROOT / "bmkit/labguard.py", bm / "labguard.py")
        for script in ("late.sh", "firstboot.sh", "bm-firstboot.service"):
            shutil.copyfile(ROOT / "builder" / script, bm / script)
        stage(source, bm / "kit", pins, desktop=True)
        approval = manifest(media, node)
        record = bm / "manifest.json"
        record.write_text(json.dumps(approval, sort_keys=True) + "\n")
        labguard.verify_payload(media, approval)
        labguard.verify_kit(media, approval)
        image = root / "lab.iso"
        partition = remaster(source / "iso" / ISO, media, image)
        check_blob(source, "iso/" + ISO, pins["iso/" + ISO])
        receipt = {"hardware": target, "manifest": labguard.checksum(record),
                   "bytes": image.stat().st_size, "image": labguard.checksum(image),
                   "efi": partition, "plan": approval["plan"]}
    with (root / "receipt.json").open("x") as handle:
        json.dump(receipt, handle, sort_keys=True)
    return {"node": node, "release": release, "lab": True, "physical_write": False,
            "bytes": receipt["bytes"], "sha256": receipt["image"], "efi": partition}
