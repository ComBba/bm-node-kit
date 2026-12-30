"""종료한 QEMU의 가상 디스크와 비공개 기록을 읽기 전용으로 재대조한다."""

import json
from pathlib import Path
import re
import subprocess
import sys

from . import nvme
from .lab import (CASES, DENIALS, boot_order, confirm_metadata, denial, installation_change,
                  installed_source, preflight, snapshot, verify_pregrant)
from .labcheck import evidence, serial_id
from .monitor import compare
from .supply import external_root
from .validation import Invalid, load, require


def layout(row, case, size):
    sizes = {"blank.raw": size - (1024**3 if case == "wrong-size" else 0)}
    if case == "extra":
        sizes["extra.raw"] = 1024**3
    require(isinstance(row, dict) and row.keys() == sizes.keys(), "LAYOUT")
    for name, expected in sizes.items():
        data = row[name]
        require(isinstance(data, list) and len(data) == 5
                and all(type(n) is int and n >= 0 for n in data[:4])
                and data[1] == expected and isinstance(data[4], str)
                and re.fullmatch("[a-f0-9]{64}", data[4]), "LAYOUT")
    if case == "extra":
        require(row["extra.raw"][0] != row["blank.raw"][0] and row["extra.raw"][2] == 0,
                "LAYOUT")


def recorded(root, case, digest, size):
    require(case in CASES, "CASE")
    folder = root / ("run-interrupt" if case == "replay" else "run-" + case)
    require(folder.resolve() == folder and folder.is_dir(), "FOLDER")
    serial = evidence(folder / (case + ".log"), 16*1024**2)
    require(b"Secure boot enabled" in serial, "SECURE_BOOT")
    initial, final = load(folder / (case + ".writes.json"), outside=True)
    compare(initial, final, case)
    before, after = load(folder / (case + ".comparison.json"), outside=True)
    for row in (before, after):
        layout(row, case, size)
    marker = folder / "spent"
    if case in ("install", "interrupt", "replay"):
        require(evidence(marker, 65) == (digest + "\n").encode("ascii"), "PROVENANCE")
    else:
        require(not marker.is_symlink() and not marker.exists(), "UNEXPECTED_GRANT")
    if case == "install":
        verify_pregrant(folder)
        installation_change(before, after)
        boot_order(serial)
        serial_id(serial)
        stages = (b"BM_PROBE_OK", b"BM_PAYLOAD_OK", b"BM_GRANT_CONSUMED",
                  b"BM_LATE_START", b"BM_LATE_OK")
        require(all(serial.count(tag) == 1 for tag in stages)
                and all(serial.index(a) < serial.index(b) for a, b in zip(stages, stages[1:])),
                "BOOT")
        reason = "INSTALLED"
    else:
        require(before == after and b"BM_GRANT_CONSUMED" not in serial
                and b"BM_LATE_" not in serial and b"BM_FIRSTBOOT_" not in serial, "WROTE")
        allocated = after["blank.raw"][2]
        require((allocated > 0) == (case in ("existing", "reuse")), "ALLOCATION")
        if case == "interrupt":
            require(b"BM_PAYLOAD_OK" in serial and b"BM_STOP_" not in serial, "INTERRUPT")
            reason = "INTERRUPTED"
        else:
            denial(case, serial)
            reason = DENIALS[case]
    return folder, final, after, reason, nvme.review(folder, case, digest)


def review(root, case, digest, size, *, installed=None):
    require(installed is None or case == "reuse", "REUSE")
    folder, counts, after, reason, commands = recorded(root, case, digest, size)
    if case == "replay":
        _, _, previous, _, _ = recorded(root, "interrupt", digest, size)
        require(previous == after, "REPLAY")
    require(snapshot(folder) == after, "CHANGED")
    if case == "reuse":
        source, _, previous, _, _ = recorded(installed or root, "install", digest, size)
        require(snapshot(source) == previous, "CHANGED")
        # 두 파일 시스템에서 inode 번호가 같을 수 있다. 기존 기록 형식은 그대로 둔다.
        require(not (source / "blank.raw").samefile(folder / "blank.raw")
                and previous["blank.raw"][-1] == after["blank.raw"][-1], "COPY")
    return {"case": case, "reason": reason, "disks": counts, "unchanged": case != "install",
            "nvme": commands, "rechecked": True, "physical": False}


def main():
    from .__main__ import Parser
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--prepared", required=True, type=Path)
    parser.add_argument("--installed", type=Path)
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--node", choices=("node01", "node02"), required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--sha256", required=True)
    try:
        args = parser.parse_args()
        root = external_root(args.prepared)
        receipt = load(root / "receipt.json", outside=True)
        target = preflight(root, receipt, args.node, args.release, args.sha256)
        confirm_metadata(root, receipt)
        source = installed_source(args.installed, root, args.case, receipt,
                                  args.node, args.release, args.sha256)
        result = review(root, args.case, receipt["manifest"], target["size"], installed=source)
        print(json.dumps(result, sort_keys=True))
    except Invalid as exc:
        print(f"기록 대조 중단 [{exc}]", file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
        print("기록 대조 중단 [EVIDENCE]", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
