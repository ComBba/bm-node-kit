"""현장 관측·공개키·RAM 일회 동의 계약. 이 모듈의 함수는 디스크를 쓰지 않는다."""
import base64
import hashlib
import json
import re
import struct
import uuid

from .physical import USB_BYTES
from .validation import require

KINDS = ("physical-install", "emulation-install")


def _text(value, limit=256):
    return (isinstance(value, str) and 0 < len(value) <= limit and value == value.strip()
            and all(32 <= ord(char) < 127 for char in value))


def _serial(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:+-]{1,128}", value)


def inventory(value, node, usb_serial, kind):
    require(kind in KINDS and node in ("node01", "node02") and isinstance(value, dict)
            and set(value) in ({"kind", "node", "release", "vendor", "board", "cpu", "secure", "source", "disks"},
                               {"kind", "node", "release", "vendor", "board", "cpu", "secure", "source", "disks", "hdds"}),
            "INSTALL_INVENTORY")
    require(value["kind"] == kind and value["node"] == node
            and value["release"] == "noble-r9700-v1" and value["secure"] is True, "INSTALL_CONTEXT")
    require(all(_text(value[field]) for field in ("vendor", "board", "cpu")), "INSTALL_HARDWARE")
    virtual = value["vendor"] == "QEMU"
    require(virtual == (kind == "emulation-install"), "INSTALL_ENVIRONMENT")
    source = value["source"]
    require(isinstance(source, dict) and set(source) == {"serial", "bytes", "bus", "fstype", "readonly"}
            and source["serial"] == usb_serial and isinstance(usb_serial, str)
            and re.fullmatch(r"[0-9]{20}", usb_serial)
            and type(source["bytes"]) is int and source["bytes"] == USB_BYTES
            and source["bus"] == "usb" and source["fstype"] == "iso9660"
            and source["readonly"] is True, "INSTALL_SOURCE")
    disks = value["disks"]
    require(isinstance(disks, list) and len(disks) == 1, "INSTALL_DISK_COUNT")
    disk = disks[0]
    require(isinstance(disk, dict) and set(disk) == {"name", "model", "serial", "short", "bytes",
            "transport", "readonly", "children", "mountpoints", "signatures"}, "INSTALL_DISK")
    require(isinstance(disk["name"], str) and re.fullmatch(r"nvme[0-9]+n[0-9]+", disk["name"])
            and _text(disk["model"]) and _serial(disk["serial"]) and _serial(disk["short"])
            and type(disk["bytes"]) is int and disk["bytes"] >= 32*1024**3
            and disk["bytes"] % 512 == 0 and disk["transport"] == "nvme"
            and disk["readonly"] is True and disk["children"] == []
            and disk["mountpoints"] == [None] and disk["signatures"] == [], "INSTALL_DISK")
    if kind == "physical-install":
        require(not any(marker in (disk["serial"] + " " + disk["model"]).upper()
                        for marker in ("QEMU", "BMLAB", "LAB-BOARD")), "INSTALL_ENVIRONMENT")
    preserved_hdds(value.get('hdds', []), {disk['name']})
    return disk


def preserved_hdds(rows, excluded=()):
    """자료와 파티션이 있는 HDD도 허용하되 모든 하위 장치는 RO·미마운트다."""
    require(isinstance(rows, list), 'INSTALL_HDD')
    names = set(excluded)
    def unmounted_readonly(child):
        require(isinstance(child, dict) and child.get('ro') in (1, True)
                and child.get('mountpoints') == [None], 'INSTALL_HDD')
        children = child.get('children', [])
        require(isinstance(children, list), 'INSTALL_HDD')
        for row in children:
            unmounted_readonly(row)
    for row in rows:
        require(isinstance(row, dict) and set(row) == {'name', 'model', 'serial', 'short', 'bytes',
                'transport', 'readonly', 'children', 'mountpoints', 'signatures', 'rotational'}
                and isinstance(row['name'], str) and re.fullmatch(r'[A-Za-z0-9_+-]+', row['name'])
                and row['name'] not in names and row['rotational'] is True
                and row['readonly'] is True and row['mountpoints'] == [None]
                and type(row['bytes']) is int and row['bytes'] > 0
                and isinstance(row['children'], list) and isinstance(row['signatures'], list), 'INSTALL_HDD')
        names.add(row['name'])
        for child in row['children']:
            unmounted_readonly(child)
    return rows


def console_confirmation(value):
    require(isinstance(value, dict) and value.get('node') in ('node01', 'node02'), 'INSTALL_NODE')
    return 'F10'


def public_key(line):
    require(_text(line, 16384) and "\n" not in line and "\r" not in line, "INSTALL_KEY")
    words = line.split()
    require(len(words) >= 2, "INSTALL_KEY")
    try:
        blob = base64.b64decode(words[1], validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("INSTALL_KEY") from exc
    require(0 < len(blob) <= 8192, "INSTALL_KEY")
    offset = 0
    def field():
        nonlocal offset
        require(offset + 4 <= len(blob), "INSTALL_KEY")
        length, = struct.unpack_from(">I", blob, offset)
        offset += 4
        require(0 < length <= 8192 and offset + length <= len(blob), "INSTALL_KEY")
        value = blob[offset:offset+length]
        offset += length
        return value
    name = field()
    require(name == words[0].encode(), "INSTALL_KEY")
    if name == b"ssh-ed25519":
        require(len(field()) == 32, "INSTALL_KEY")
    elif name == b"ssh-rsa":
        exponent, modulus = field(), field()
        require(int.from_bytes(exponent, "big") >= 3 and exponent[-1] & 1
                and int.from_bytes(modulus, "big").bit_length() >= 3072, "INSTALL_KEY")
    elif name in (b"ecdsa-sha2-nistp256", b"ecdsa-sha2-nistp384", b"ecdsa-sha2-nistp521"):
        curve, point = field(), field()
        require(name == b"ecdsa-sha2-" + curve and point[0] == 4
                and len(point) == {b"nistp256": 65, b"nistp384": 97, b"nistp521": 133}.get(curve),
                "INSTALL_KEY")
    else:
        raise ValueError("INSTALL_KEY")
    require(offset == len(blob), "INSTALL_KEY")
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return words[0] + " " + words[1], fingerprint


def challenge(value, nonce, fingerprint):
    _nonce(nonce)
    require(isinstance(fingerprint, str) and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fingerprint), "INSTALL_KEY")
    disk = inventory(value, value.get("node"), value.get("source", {}).get("serial"), value.get("kind"))
    digest = hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return f"ERASE {value['node']} {value['release']} {disk['serial']} {nonce} {digest[:16]} {fingerprint}"


def _nonce(nonce):
    require(isinstance(nonce, str) and re.fullmatch(r"[0-9a-f-]{36}", nonce), "INSTALL_NONCE")
    try:
        require(str(uuid.UUID(nonce)) == nonce and uuid.UUID(nonce).version == 4, "INSTALL_NONCE")
    except (ValueError, AttributeError) as exc:
        raise ValueError("INSTALL_NONCE") from exc


def approve(value, nonce, key, fingerprint, text):
    normalized, actual = public_key(key)
    require(actual == fingerprint and text == challenge(value, nonce, fingerprint), "INSTALL_NO_APPROVAL")
    return {"node": value["node"], "release": value["release"], "nonce": nonce,
            "target": value["disks"][0]["serial"], "fingerprint": fingerprint,
            "public_key": normalized, "one_use": True,
            "inventory_sha256": hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}


def managers(value):
    """두 관리 장비의 공개키와 각각 독립적으로 확인한 지문만 허용한다."""
    require(isinstance(value, list) and len(value) == 2, "INSTALL_MANAGERS")
    result = {}
    for row in value:
        require(isinstance(row, dict) and set(row) == {"role", "public_key", "fingerprint"}
                and row["role"] in ("windows", "mac") and row["role"] not in result,
                "INSTALL_MANAGERS")
        key, fingerprint = public_key(row["public_key"])
        require(fingerprint == row["fingerprint"], "INSTALL_KEY")
        result[row["role"]] = {"role": row["role"], "public_key": key, "fingerprint": fingerprint}
    require(set(result) == {"windows", "mac"}
            and result["windows"]["fingerprint"] != result["mac"]["fingerprint"], "INSTALL_MANAGERS")
    return [result[role] for role in ("windows", "mac")]


def paired_challenge(value, nonce, pair):
    keys = managers(pair)
    first = challenge(value, nonce, keys[0]["fingerprint"])
    return first + " " + keys[1]["fingerprint"]


def paired_approve(value, nonce, pair, text):
    keys = managers(pair)
    require(text == paired_challenge(value, nonce, keys), "INSTALL_NO_APPROVAL")
    return {"node": value["node"], "release": value["release"], "nonce": nonce,
            "target": value["disks"][0]["serial"], "managers": keys, "one_use": True,
            "inventory_sha256": hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}


def console_approve(value, nonce, pair, text):
    """현장 입력은 짧게 받고 SSD·HDD 관측과 일회 nonce는 설치기 내부에서 묶는다."""
    keys = managers(pair)
    _nonce(nonce)
    disk = inventory(value, value.get('node'), value.get('source', {}).get('serial'), value.get('kind'))
    require(text == console_confirmation(value), 'INSTALL_NO_APPROVAL')
    return {'node': value['node'], 'release': value['release'], 'nonce': nonce,
            'target': disk['serial'], 'managers': keys, 'one_use': True,
            'inventory_sha256': hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()}


def blank(stream, size, *, chunk=4*1024**2, progress=None):
    require(type(size) is int and size > 0 and type(chunk) is int and 0 < chunk <= 16*1024**2, "INSTALL_SCAN")
    stream.seek(0)
    left = size
    if progress:progress(0,size)
    while left:
        block = stream.read(min(chunk, left))
        require(isinstance(block, bytes) and 0 < len(block) <= min(chunk, left)
                and block.count(0) == len(block), "INSTALL_NONEMPTY")
        left -= len(block)
        if progress:progress(size-left,size)
    require(stream.read(1) == b"", "INSTALL_SCAN_CHANGED")
    return {"blank": True, "bytes": size}


def storage(disk):
    require(isinstance(disk, dict) and _serial(disk.get("serial"))
            and type(disk.get("bytes")) is int and disk["bytes"] >= 32*1024**3, "INSTALL_DISK")
    return {"config": [
        {"id": "target", "type": "disk", "match": {"serial": disk["serial"]}, "ptable": "gpt", "grub_device": False},
        {"id": "esp", "type": "partition", "device": "target", "number": 1,
         "size": 1073741824, "flag": "boot", "grub_device": True},
        {"id": "system", "type": "partition", "device": "target", "number": 2, "size": -1},
        {"id": "efifs", "type": "format", "volume": "esp", "fstype": "fat32"},
        {"id": "rootfs", "type": "format", "volume": "system", "fstype": "ext4"},
        {"id": "root", "type": "mount", "device": "rootfs", "path": "/"},
        {"id": "boot", "type": "mount", "device": "efifs", "path": "/boot/efi"}]}
