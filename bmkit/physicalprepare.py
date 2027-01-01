"""실제 Ubuntu 설치 파일과 공급물을 유지하는 별도 매체 빌더. 기본 설치는 미승인."""
import hashlib
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

from . import physicalboot
from .offline import stage as stage_kit
from .physical import profile as check_profile
from .physicalinstall import managers
from .prepare import efi, xorriso
from .supply import ISO, external_root, release_files, select, verify
from .validation import ROOT, require


def config(node):
    require(node in ("node01", "node02"), "NODE")
    lock = "!"
    return {"autoinstall": {
        "version": 1, "refresh-installer": {"update": False},
        "source": {"id": "ubuntu-desktop-minimal", "search_drivers": False},
        "locale": "en_US.UTF-8", "keyboard": {"layout": "us"}, "timezone": "Asia/Seoul",
        "identity": {"hostname": "bm-" + node, "username": "bluemango", "password": lock},
        "user-data": {"ssh_deletekeys": False, "disable_root": True, "ssh_pwauth": False},
        "network": {"version": 2, "renderer": "NetworkManager", "ethernets": {
            "wired": {"match": {"name": "en*"}, "dhcp4": True, "optional": True}}},
        "apt": {"geoip": False, "mirror-selection": {"primary": []}, "fallback": "offline-install"},
        "storage": {"config": [{"id": "stop", "type": "disk", "match": {"serial": "BM-PHYSICAL-NO-TARGET"}}]},
        "early-commands": [["bash", "-c", 'exec >/dev/console 2>&1; if [ "$(cat /sys/class/dmi/id/sys_vendor)" = QEMU ]; then exec >/dev/ttyS0 2>&1; fi; exec /usr/bin/python3 -IB /cdrom/bm/entry.py early-launch']],
        "late-commands": [["bash", "/cdrom/bm/physical-late.sh"],
                          ["/usr/bin/python3", "-IB", "/cdrom/bm/entry.py", "ui-complete"]],
        "error-commands": [["bash", "-c", 'exec >/dev/console 2>&1; if [ "$(cat /sys/class/dmi/id/sys_vendor)" = QEMU ]; then exec >/dev/ttyS0 2>&1; fi; /usr/bin/python3 -IB /cdrom/bm/entry.py revoke; /usr/bin/python3 -IB /cdrom/bm/entry.py diagnostics; echo BM_PHYSICAL_INSTALL_STOP; sleep infinity']],
        "shutdown": "reboot"}}


def grub(node, kind):
    require(node in ("node01", "node02") and kind in ("physical-install", "emulation-install"), "MEDIA_CONTEXT")
    title = ("BM TEST - virtual only" if kind == "emulation-install" else "BM Node Kit") + " " + node
    console = ("console=tty1 console=ttyS0,115200n8" if kind == "emulation-install"
               else "console=ttyS0,115200n8 console=tty1")
    return f"""serial --unit=0 --speed=115200
terminal_input console serial
terminal_output console serial
set timeout=0
set default=0
menuentry '{title} - automatic checks, then F10 approval' {{
 linux /casper/vmlinuz boot=casper bm.physical=1 autoinstall subiquity.autoinstallpath=/cdrom/autoinstall.yaml nopersistent noresume raid=noautodetect {console} systemd.unit=multi-user.target noprompt ---
 initrd /casper/initrd
}}
"""


def md5_listing(text, changed):
    names = set(changed)
    retained = [line for line in text.splitlines() if not any(line.endswith(" ./" + name) for name in names)]
    for name, data in sorted(changed.items()):
        if isinstance(data, Path):
            with data.open("rb") as stream:
                value = hashlib.file_digest(stream, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()
        else:
            value = hashlib.md5(data, usedforsecurity=False).hexdigest()
        retained.append(value + "  ./" + name)
    return "\n".join(retained) + "\n"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def mapping(overlay):
    result = []
    for path in sorted(overlay.rglob("*")):
        require(not path.is_symlink(), "OVERLAY_LINK")
        if path.is_file():
            result.extend(("-map", path, "/" + path.relative_to(overlay).as_posix()))
    return result


def check_overlay(overlay, receipt):
    manifest = json.loads((overlay / "bm/manifest.json").read_text())
    require(all(manifest.get(field) == receipt.get(field) for field in ("kind", "node", "release")), "OVERLAY_CONTEXT")
    require({row["role"]: row["fingerprint"] for row in managers(manifest.get("managers"))}
            == receipt.get("manager_fingerprints") and manifest.get("deferred_key") is False, "OVERLAY_MANAGERS")
    require(all(receipt.get(field) and digest(overlay / name) == receipt[field] for field, name in (
        ("manifest_sha256", "bm/manifest.json"), ("payload_sha256", "bm/payload.sha256"),
        ("initrd_sha256", "casper/initrd"))), "OVERLAY_RECEIPT")
    for name, value in manifest["files"].items():
        path = overlay / name
        require(not Path(name).is_absolute() and ".." not in Path(name).parts
                and path.resolve() == path and digest(path) == value, "OVERLAY_PAYLOAD")
    require((overlay / "boot/grub/grub.cfg").read_text() == grub(receipt["node"], receipt["kind"])
            and json.loads((overlay / "autoinstall.yaml").read_text()) == config(receipt["node"]), "OVERLAY_CONFIG")


def media_metadata(image):
    """읽기 전용 설치 매체의 서명 파일도 root 소유 일반 파일이어야 한다."""
    names = ('/bm/install-policy.json', '/bm/install-policy.json.sig', '/bm/install-allowed-signers')
    report = xorriso(image, '-lsdl', *names, '-end')
    rows = [line.split(maxsplit=8) for line in report.splitlines() if line.startswith('-')]
    require(len(rows)==3 and all(len(row)==9 and row[1]=='1' and row[2:4]==['0','0'] for row in rows)
            and {shlex.split(row[8])[0] for row in rows}==set(names), 'MEDIA_ROOT_OWNERSHIP')
    return {'uid':0,'gid':0,'regular_files':3,'single_link':True}


def build_image(output):
    """검증한 원본의 파일별 교체, EFI 보존과 모든 교체 파일 읽기 대조."""
    receipt = json.loads((output / "overlay-receipt.json").read_text())
    require(receipt["kind"] in ("physical-install", "emulation-install"), "MEDIA_CONTEXT")
    external_root(output.absolute())
    source, overlay = Path(receipt["source"]), output / "overlay"
    check_overlay(overlay, receipt)
    pins = release_files(receipt["release"])
    require(digest(source) == pins["iso/" + ISO][1], "ORIGINAL_ISO")
    files = {p.relative_to(overlay).as_posix(): digest(p) for p in overlay.rglob("*") if p.is_file()}
    size = sum(p.stat().st_size for p in overlay.rglob("*") if p.is_file())
    require(shutil.disk_usage(output).free >= source.stat().st_size + 2*size + 1024**3, "SPACE")
    image = output / "installer.iso"
    require(not image.exists() and not image.is_symlink(), "OUTPUT")
    xorriso(source, "-outdev", image, '-uid', '0', '-gid', '0', *mapping(overlay),
            "-boot_image", "any", "replay", "-commit", "-end")
    ownership = media_metadata(image)
    require(efi(image) == receipt["efi"], "EFI_CHANGED")
    with tempfile.TemporaryDirectory(dir=output) as folder:
        root = Path(folder)
        # 원본 squashfs는 매체 부팅 시 서명 원본의 잠긴 전체 목록으로 다시 읽는다.
        extracts = []
        for name, value in files.items():
            destination = root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            extracts.extend(("-extract", "/" + name, destination))
        xorriso(image, "-osirrox", "on", *extracts)
        require(all(digest(root / name) == value for name, value in files.items()), "IMAGE_READBACK")
    require(digest(source) == pins["iso/" + ISO][1], "ORIGINAL_ISO")
    receipt.update(bytes=image.stat().st_size, sha256=digest(image), image=str(image),
                   image_readback=True, media_ownership=ownership, boot_validation="NOT_RUN", physical_write=False)
    (output / "image-receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    return receipt


def prepare_overlay(profile, kind, cache, output, tool_paths, initrd, init, casper, checksums,
                    *, cosign="cosign", fallback=None, trust=None):
    """수정 원본과 별개로 실제 설치 파일을 유지할 오버레이를 준비한다. ISO 기록은 별도다."""
    checked = check_profile(profile)
    require(profile["schema"] == 2, "MEDIA_MANAGERS")
    pair = managers(profile["managers"])
    node, release = checked["node"], checked["release"]
    require(kind in ("physical-install", "emulation-install"), "MEDIA_CONTEXT")
    require(isinstance(trust,dict) and set(trust)=={'policy','signature','signers','signer_fingerprint'}, 'MEDIA_TRUST')
    from .physicaltrust import verify_files
    policy=verify_files(Path(trust['policy']),Path(trust['signature']),Path(trust['signers']),trust['signer_fingerprint'])
    require(policy.get('node')==node and policy.get('kind')==kind
            and policy.get('usb_serial')==profile['usb_serial'] and managers(policy['managers'])==pair,'MEDIA_TRUST')
    pins = release_files(release)
    source = select(cache, fallback, lambda path: verify(path, pins, cosign))
    parent = external_root(output.absolute().parent)
    require(shutil.disk_usage(parent).free >= 2*1024**3, "SPACE")
    require(not output.exists() and not output.is_symlink(), "OUTPUT")
    require(subprocess.check_output(["xorriso", "-version"], stderr=subprocess.DEVNULL).startswith(b"xorriso 1.5.6"), "BUILDER")
    output.mkdir(mode=0o700)
    overlay = output / "overlay"
    bm = overlay / "bm"
    bm.mkdir(parents=True)
    for name,key in (('install-policy.json','policy'),('install-policy.json.sig','signature'),
                     ('install-allowed-signers','signers')):
        (bm/name).write_bytes(Path(trust[key]).read_bytes())
    (overlay / "boot/grub").mkdir(parents=True)
    (overlay / "casper").mkdir()
    (overlay / "boot/grub/grub.cfg").write_text(grub(node, kind))
    (overlay / "autoinstall.yaml").write_text(json.dumps(config(node), indent=2) + "\n")
    stage_kit(source, bm / "kit", pins, desktop=True)
    for name in ("physical-late.sh", "physical-firstboot.sh", "bm-physical-firstboot.service"):
        shutil.copyfile(ROOT / "builder" / name, bm / name)
    code = bm / "source"
    for folder in ("bmkit", "defaults", "schema", "nodes", "roles", "profiles", "locks"):
        for path in sorted((ROOT / folder).rglob("*")):
            if path.is_file() and path.suffix in (".py", ".json"):
                target = code / path.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)
    entry = '''import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent / "source"))
from bmkit.physicalruntime import entry
raise SystemExit(entry(sys.argv[1:]))
'''
    (bm / "entry.py").write_text(entry)
    packages = []
    for path in sorted((bm / "kit/apt/debs").glob("*.deb")):
        fields = subprocess.check_output(["dpkg-deb", "--show", "--showformat=${Package}\t${Version}\t${Architecture}", path], text=True).split("\t")
        require(len(fields) == 3, "PACKAGE")
        packages.append(dict(zip(("name", "version", "architecture"), fields)))
    require(len(packages) == 57 and len({row["name"] for row in packages}) == 57, "PACKAGE")
    files = {path.relative_to(overlay).as_posix(): digest(path)
             for path in sorted(overlay.rglob("*")) if path.is_file()}
    manifest = {"kind": kind, "node": node, "release": release, "activation": "console-one-use",
                "internal_write_default": False, "deferred_key": False, "deferred_target": True,
                "managers": pair, "expected_target": profile["target"],
                "files": files, "packages": packages}
    record = bm / "manifest.json"
    record.write_text(json.dumps(manifest, sort_keys=True) + "\n")
    listed = {**files, "bm/manifest.json": digest(record)}
    payload = bm / "payload.sha256"
    payload.write_text("".join(f"{value}  ./{name}\n" for name, value in sorted(listed.items())))
    tools = {name: Path(path).read_bytes() for name, path in tool_paths.items()}
    protected = physicalboot.overlay(Path(initrd).read_bytes(), Path(init).read_bytes(), Path(casper).read_bytes(),
                                     Path(checksums).read_bytes(), tools, node, profile["usb_serial"], kind,
                                     digest(record), digest(payload), signer_fingerprint=trust['signer_fingerprint'])
    (overlay / "casper/initrd").write_bytes(protected)
    original_listing = output / "original-md5sum.txt"
    original = source / "iso" / ISO
    xorriso(original, "-osirrox", "on", "-extract", "/md5sum.txt", original_listing)
    changed = {path.relative_to(overlay).as_posix(): path
               for path in overlay.rglob("*") if path.is_file()}
    (overlay / "md5sum.txt").write_text(md5_listing(original_listing.read_text(), changed))
    pristine = efi(original)
    result = {"kind": kind, "node": node, "release": release, "efi": pristine,
              "usb_serial": profile["usb_serial"],
              "manager_fingerprints": {row["role"]: row["fingerprint"] for row in pair},
              "manifest_sha256": digest(record), "payload_sha256": digest(payload),
              "initrd_sha256": digest(overlay / "casper/initrd"), "physical_write": False,
              "internal_write_default": False, "packages": len(packages), "overlay": str(overlay),
              "source": str(original)}
    (output / "overlay-receipt.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    return result
