"""저장소 밖 관측 기록의 누락과 불일치를 찾는다. 승인·전원·쓰기 경로는 없다."""

from datetime import datetime
import json
from pathlib import Path
import re
import sys

from .plan import plans
from .supply import ISO, LOCK_SHA256, check_blob, external_root, release_files
from .validation import Invalid, load, require

STAGES = ("m5", "m6-single", "m6-dual")
COMMON = ("source", "commit", "release", "lock_sha256", "kernel", "rocm", "hip", "torch", "comfy")
IDENTITY = ("node_sha256", "disk_sha256", "host_sha256")


def target(stage):
    require(stage in STAGES, "STAGE")
    return next(p for p in plans() if p["name"] == ("node02" if stage == "m5" else "node01"))


def form(stage):
    plan = target(stage)
    dual = stage == "m6-dual"
    checks = ["assembly", "wiring_inspected", "uefi", "secure_boot", "no_mok_input",
              "driver_signed", "wired_live", "dhcp", "dns", "clock", "firmware",
              "prelogin_ssh", "sftp", "codex", "orca", "vpn", "gpu_after_ssh",
              "amd_smi", "rocminfo", "render_video", "thermal_review", "power_review"]
    if dual:
        checks.extend(["same_psu", "vendor_approved_two_connectors", "two_16pin_inspected"])
    return {
        "stage": stage, "source": None, "node": plan["name"], "commit": None,
        "board": plan["board"], "cpu": plan["cpu"], "nvme_slot": plan["nvme_slot"],
        "release": plan["release"], "lock_sha256": LOCK_SHA256,
        "iso_sha256": release_files(plan["release"])["iso/" + ISO][1],
        "kernel": "7.0.0-31-generic", "rocm": "10.2.0", "hip": None,
        "torch": None, "comfy": None, "nic": None, "link_mbps": None,
        **dict.fromkeys(IDENTITY), "checks": dict.fromkeys(checks),
        "wiring": plan["power_steps"] if dual else plan["power_steps"][:2],
        "wiring_sha256": None, "wiring_bytes": None, "wiring_kst": [None] * (5 if dual else 2),
        "boots": [{"booted": None, "network": None, "ssh": None, "fresh_session": None,
                   "host_sha256": None, "nvme_boot": None, "attached": dual and i == 1}
                  for i in range(3)],
        "gpus": [{"worker": worker, "slot": plan["slots"][i], "width": 8 if dual else 16,
                  "target": plan["gpu_target"], "pci": None, "device_sha256": None,
                  "matrix": None, "remote": None, "start": None, "end": None,
                  "max_celsius": None, "max_watts": None, "limits_ok": None,
                  "sample_sha256": None, "sample_bytes": None}
                 for i, worker in enumerate(plan["workers"][:2 if dual else 1])],
        "archive": {"approval_sha256": None, "uuid_sha256": None, "mounted_by_uuid": None,
                    "no_root_fallback": None} if dual else {},
    }


def structure(value, template):
    if template is None:
        require(value is not None, "MISSING")
        return
    require(type(value) is type(template), "TYPE")
    if isinstance(template, dict):
        require(value.keys() == template.keys(), "FIELDS")
        for key, spec in template.items():
            structure(value[key], spec)
    elif isinstance(template, list):
        require(len(value) == len(template), "COUNT")
        for item, spec in zip(value, template):
            structure(item, spec)
    else:
        require(value == template, "TARGET")


def match(value, pattern, code):
    require(isinstance(value, str) and re.fullmatch(pattern, value), code)


def fingerprint(value):
    match(value, r"[0-9a-f]{64}", "FINGERPRINT")


def kst(value):
    match(value, r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+09:00", "KST")
    return datetime.fromisoformat(value)


def reconnect(row, last):
    elapsed = []
    for boot in row["boots"]:
        require(boot["fresh_session"] is True and boot["nvme_boot"] is True
                and boot["host_sha256"] == row["host_sha256"], "SESSION")
        ready, network, ssh = (kst(boot[k]) for k in ("booted", "network", "ssh"))
        if last is not None:
            require(min(ready, network) > last, "ORDER")
        duration = int((ssh - max(ready, network)).total_seconds())
        require(0 <= duration <= 300, "SSH_TIMING")
        elapsed.append(duration)
        last = ssh
    return max(elapsed), last


def samples(folder, row, last):
    pci, devices, start, end = set(), set(), [], []
    for gpu in row["gpus"]:
        match(gpu["pci"], r"[0-9a-f]{4}:[0-9a-f]{2}:[01][0-9a-f]\.[0-7]", "PCI")
        fingerprint(gpu["device_sha256"])
        require(gpu["pci"] not in pci and gpu["device_sha256"] not in devices, "DUPLICATE_GPU")
        pci.add(gpu["pci"])
        devices.add(gpu["device_sha256"])
        require(all(gpu[k] is True for k in ("matrix", "remote", "limits_ok")), "GPU")
        require(all(type(gpu[k]) is int and gpu[k] > 0
                    for k in ("max_celsius", "max_watts", "sample_bytes")), "MEASUREMENT")
        start.append(kst(gpu["start"]))
        end.append(kst(gpu["end"]))
        fingerprint(gpu["sample_sha256"])
        check_blob(folder, gpu["worker"] + ".sample", (gpu["sample_bytes"], gpu["sample_sha256"]))
    require(last <= min(start) and max(start) < min(end), "CONCURRENCY")
    return max(end)


def validate(folder, row, stage, previous, last):
    structure(row, form(stage))
    require(row["source"] in ("synthetic", "vm", "physical-observation"), "SOURCE")
    for key in (*IDENTITY, "wiring_sha256"):
        fingerprint(row[key])
    for key in ("commit", "comfy"):
        match(row[key], r"[0-9a-f]{40}", "COMMIT")
    match(row["torch"], r"2\.15\.0(?:\+[0-9a-zA-Z._-]{1,60})?", "TORCH")
    match(row["hip"], r"7\.17(?:\.\d+){1,2}(?:-[0-9a-zA-Z._-]{1,60})?", "HIP")
    match(row["nic"], r"[0-9a-f]{4}:[0-9a-f]{4}", "NIC")
    require(type(row["link_mbps"]) is int and 0 < row["link_mbps"] <= target(stage)["lan_mbps"],
            "LINK")
    for key, observed in row["checks"].items():
        require(observed is True, "CHECK_" + key.upper())
    for prior in previous:
        require(all(row[k] == prior[k] for k in COMMON), "COMMON")
        same_node = row["node"] == prior["node"]
        require(all((row[k] == prior[k]) == same_node for k in IDENTITY), "IDENTITY")
        require(row["wiring_sha256"] != prior["wiring_sha256"], "WIRING")
        if same_node:
            require(prior["gpus"][0]["device_sha256"] == row["gpus"][0]["device_sha256"], "CARD")
        else:
            require(all(g["device_sha256"] != prior["gpus"][0]["device_sha256"]
                        for g in row["gpus"]), "DUPLICATE_GPU")
    require(type(row["wiring_bytes"]) is int and row["wiring_bytes"] > 0, "WIRING")
    check_blob(folder, "wiring.proof", (row["wiring_bytes"], row["wiring_sha256"]))
    events = [kst(stamp) for stamp in row["wiring_kst"]]
    require(all(a < b for a, b in zip(events, events[1:])), "WIRING_ORDER")
    if last is not None:
        require(last < events[-2], "STAGE_ORDER")
    if stage == "m6-dual":
        single = previous[-1]
        require(row["wiring_kst"][:2] == single["wiring_kst"]
                and events[2] < kst(single["boots"][0]["booted"]), "SINGLE_POST")
        archive = row["archive"]
        for key in ("approval_sha256", "uuid_sha256"):
            fingerprint(archive[key])
        require(archive["mounted_by_uuid"] is True and archive["no_root_fallback"] is True,
                "ARCHIVE")
    seconds, last = reconnect(row, events[-1])
    return seconds, samples(folder, row, last)


def inspect(folder, stage):
    root = external_root(folder)
    require(stage in STAGES, "STAGE")
    report = {"status": "BLOCKED", "physical_activation": False, "power_allowed": False,
              "write_allowed": False, "evidence": {}}
    previous, last = [], None
    for name in STAGES[:STAGES.index(stage)+1]:
        evidence = report["evidence"]
        if evidence and list(evidence.values())[-1]["status"] != "PASS":
            evidence[name] = {"status": "NOT_RUN"}
            continue
        path = root / name / "evidence.json"
        try:
            require(not path.parent.is_symlink() and not path.is_symlink(), "PATH")
            if not path.exists():
                evidence[name] = {"status": "BLOCKED", "reason": "NO_EVIDENCE"}
                continue
            row = load(path, outside=True)
            seconds, last = validate(path.parent, row, name, previous, last)
            evidence[name] = {"status": "PASS", "source": row["source"], "max_seconds": seconds}
            previous.append(row)
        except (ValueError, OSError, RecursionError, RuntimeError) as exc:
            report["status"] = "FAIL"
            evidence[name] = {"status": "FAIL", "reason": str(exc) if isinstance(exc, Invalid)
                              else "READ_OR_TIME"}
    return report, 1 if report["status"] == "FAIL" else 3


def main():
    from .__main__ import Parser
    parser = Parser(allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("form", "inspect"):
        p = sub.add_parser(command, allow_abbrev=False)
        p.add_argument("--stage", choices=STAGES, required=True)
        if command == "inspect":
            p.add_argument("--folder", type=Path, required=True)
    try:
        args = parser.parse_args()
        if args.command == "form":
            print(json.dumps(form(args.stage), indent=2))
            return 0
        result, status = inspect(args.folder, args.stage)
        print(json.dumps(result))
        return status
    except (OSError, ValueError, RuntimeError):
        print("FAIL [FIELD_INPUT]", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
