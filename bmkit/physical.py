"""실물 매체의 준비 계약. 장치를 열거나 설치·USB 기록을 실행하지 않는다.

가상 prepare/labguard의 허가와 식별자는 이 경로에서 사용할 수 없다.
준비 계약의 성공은 실물 부팅·설치 안전성 또는 쓰기 허가가 아니다.
"""

import hashlib
from pathlib import PurePosixPath
import re

from .plan import plans
from .validation import require

USB_MODEL = "USB SanDisk 3.2Gen1"
USB_BYTES = 61504880640
PDF = "Introducing the New SANDISK App.pdf"


def serial(value):
    return (isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9_.:+-]{1,128}", value))
            and not any(word in value.upper() for word in ("QEMU", "BMLAB", "LAB-BOARD")))


def profile(value):
    """구형 조사 계약과 두 관리 키 고정 계약 모두 내부 쓰기 승인을 만들지 않는다."""
    require(isinstance(value, dict), "PHYSICAL_PROFILE")
    paired = value.get("schema") == 2
    require(set(value) == {
        "schema", "kind", "node", "release", "hostname", "username", "workspace",
        "usb_serial", "target", "internal_write", "managers" if paired else "admin_fingerprint"}, "PHYSICAL_PROFILE")
    require(type(value["schema"]) is int and value["schema"] in (1, 2)
            and value["kind"] == "physical" and value["internal_write"] is False,
            "PHYSICAL_ONLY")
    node = value["node"]
    require(node in ("node01", "node02"), "NODE")
    plan = next(row for row in plans() if row["name"] == node)
    require(value["release"] == plan["release"] and value["hostname"] == "bm-" + node
            and value["username"] == "bluemango"
            and value["workspace"] == str(PurePosixPath("/home", "bluemango", "bm-setup")),
            "PHYSICAL_POLICY")
    require(isinstance(value["usb_serial"], str)
            and re.fullmatch(r"[0-9]{20}", value["usb_serial"]), "USB_SERIAL")
    missing = []
    target = value["target"]
    if target is None:
        missing.append("TARGET_INVENTORY")
    else:
        require(isinstance(target, dict) and set(target) == {
            "model", "serial", "bytes", "bus", "blank", "disk_count", "board"}, "TARGET")
        require(serial(target["serial"]) and type(target["bytes"]) is int
                and target["bytes"] > 0 and target["bus"] == "nvme"
                and target["blank"] is True and type(target["disk_count"]) is int
                and target["disk_count"] == 1, "TARGET")
        for field in ("model", "board"):
            text = target[field]
            require(isinstance(text, str) and 0 < len(text) <= 128
                    and text == text.strip() and all(32 <= ord(char) < 127 for char in text)
                    and not any(word in text.upper() for word in ("QEMU", "BMLAB", "LAB-BOARD")),
                    "TARGET")
    if paired:
        from .physicalinstall import managers
        managers(value["managers"])
    else:
        fingerprint = value["admin_fingerprint"]
        if fingerprint is None:
            missing.append("ADMIN_FINGERPRINT")
        else:
            require(isinstance(fingerprint, str)
                    and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fingerprint), "ADMIN_FINGERPRINT")
    missing += ["INSTALL_APPROVAL", "EARLY_READONLY_PROOF", "PHYSICAL_BOOT_PROOF"]
    return {"kind": "physical", "node": node, "release": plan["release"],
            "board": plan["board"], "source": "ubuntu-desktop-minimal",
            "internal_write": False, "status": "BLOCKED", "missing": missing}


def usb_target(disks, assignment, node):
    """매 호출마다 일련번호로 선택한다. 다른 장치는 선택하거나 열지 않는다."""
    require(isinstance(assignment, dict) and set(assignment) == {"node01", "node02"}
            and node in assignment and all(isinstance(s, str)
                and re.fullmatch(r"[0-9]{20}", s) for s in assignment.values())
            and len(set(assignment.values())) == 2, "USB_ASSIGNMENT")
    require(isinstance(disks, list) and all(isinstance(disk, dict) for disk in disks),
            "USB_INVENTORY")
    matches = [disk for disk in disks if disk.get("serial") == assignment[node]]
    require(len(matches) == 1, "USB_AMBIGUOUS")
    require(all(sum(disk.get("serial") == assigned for disk in disks) <= 1
                for assigned in assignment.values()), "USB_AMBIGUOUS")
    numbers = [disk.get("number") for disk in disks]
    require(all(type(number) is int and number >= 0 for number in numbers)
            and len(set(numbers)) == len(numbers), "USB_AMBIGUOUS")
    disk = matches[0]
    require(type(disk.get("number")) is int and disk["number"] >= 0
            and disk.get("model") == USB_MODEL and type(disk.get("bytes")) is int
            and disk["bytes"] == USB_BYTES and disk.get("bus") == "USB"
            and disk.get("boot") is False and disk.get("system") is False
            and disk.get("online") is True and disk.get("readonly") is False,
            "USB_IDENTITY")
    return disk["number"]


def usb_files(entries, preserved_pdf):
    """루트의 기존 두 항목과 보존 PDF를 대조한다. 실제 재열거는 호출자가 한다."""
    require(isinstance(entries, list) and len(entries) == 2
            and all(isinstance(entry, dict) for entry in entries), "USB_NEW_FILES")
    by_name = {entry.get("name"): entry for entry in entries}
    require(set(by_name) == {PDF, "System Volume Information"}, "USB_NEW_FILES")
    require(all(entry.get("reparse") is False for entry in entries)
            and by_name["System Volume Information"].get("directory") is True
            and by_name[PDF].get("directory") is False, "USB_NEW_FILES")
    require(isinstance(preserved_pdf, dict) and set(preserved_pdf) == {"bytes", "sha256"}
            and type(preserved_pdf["bytes"]) is int and preserved_pdf["bytes"] > 0
            and isinstance(preserved_pdf["sha256"], str)
            and re.fullmatch(r"[a-f0-9]{64}", preserved_pdf["sha256"]), "USB_PDF_BACKUP")
    require(type(by_name[PDF].get("bytes")) is int
            and by_name[PDF]["bytes"] == preserved_pdf["bytes"]
            and by_name[PDF].get("sha256") == preserved_pdf["sha256"], "USB_PDF_CHANGED")


def _read(stream, size):
    result = bytearray()
    while len(result) < size:
        data = stream.read(size - len(result))
        require(isinstance(data, bytes) and len(data) <= size - len(result), "USB_READ")
        if not data:
            break
        result.extend(data)
    return bytes(result)


def compare(original, recorded, size, digest, *, chunk=4 * 1024**2):
    """처음부터 기록 범위 전체를 읽어 비교한다. 쓰기와 flush는 실행하지 않는다."""
    require(type(size) is int and 0 < size <= USB_BYTES
            and isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest)
            and type(chunk) is int and 0 < chunk <= 16 * 1024**2, "USB_RANGE")
    original.seek(0)
    recorded.seek(0)
    source_hash = hashlib.sha256()
    target_hash = hashlib.sha256()
    offset = 0
    while offset < size:
        count = min(chunk, size - offset)
        source = _read(original, count)
        target = _read(recorded, count)
        require(len(source) == count and len(target) == count and source == target,
                "USB_READBACK")
        source_hash.update(source)
        target_hash.update(target)
        offset += count
    require(original.read(1) == b"" and source_hash.hexdigest() == digest
            and target_hash.hexdigest() == digest, "USB_SOURCE_CHANGED")
    return {"bytes": size, "sha256": digest, "status": "PASS"}
