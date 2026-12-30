"""두 노드 전체의 무결성을 확인한 뒤 공개 필드만 반환한다."""

import hashlib
import json

from .validation import ROOT, read, require

NODES = ("node01", "node02")
ROLE_SLOTS = {"worker": "compute", "queue": "coordinator", "archive": "coordinator"}


def _catalog(kind, folder, names):
    location = ROOT / folder
    require({p.name for p in location.glob("*.json")} == {n + ".json" for n in names},
            "CATALOG")
    return {name: read(kind, location / f"{name}.json") for name in names}


def identities(path):
    local = read("local", path, outside=True)
    devices, assets = set(), set()
    for row in local.values():
        for key in ("ssd_serial", "usb_serial"):
            device = row[key].upper()
            require(device not in devices, "DUPLICATE_DEVICE")
            devices.add(device)
        asset = row["asset_id"].upper()
        require(asset not in assets, "DUPLICATE_ASSET")
        assets.add(asset)
    return local


def plans(local=None):
    base = _catalog("common", "defaults", ["common"])["common"]
    require(base["services"] == ["ssh", "sftp", "codex"], "COMPATIBILITY")
    board_pins = base.pop("board_sha256")
    boards = _catalog("board", "profiles/boards", board_pins)
    gpus = _catalog("gpu", "profiles/gpus", ["r9700"])
    for name, board in boards.items():
        canonical = json.dumps(board, sort_keys=True, separators=(",", ":")).encode()
        require(hashlib.sha256(canonical).hexdigest() == board_pins[name], "COMPATIBILITY")
        require(len(board["slots"]) == board["capacity"] and board["gpu"] in gpus,
                "COMPATIBILITY")
    for field in ("nvme_slot", "function"):
        require(len({board[field] for board in boards.values()}) == len(boards), "COMPATIBILITY")
    roles = _catalog("role", "roles", ROLE_SLOTS)
    for name, role in roles.items():
        require(role["service"] == name and role["exclusive"] == ROLE_SLOTS[name], "CONFLICT")
    nodes = _catalog("node", "nodes", NODES)
    workers, result, functions = set(), [], set()
    for name, node in nodes.items():
        require(name == node["name"], "NODE_ID")
        require(node["board"] in boards and node["gpu"] in gpus, "PROFILE")
        board, gpu = boards[node["board"]], gpus[node["gpu"]]
        services = list(base["services"])
        slots = set()
        for role in node["roles"]:
            require(role in roles, "PROFILE")
            spec = roles[role]
            require(spec["exclusive"] not in slots, "CONFLICT")
            slots.add(spec["exclusive"])
            services.append(spec["service"])
        require(node["cpu"] == board["cpu"] and node["gpu"] == board["gpu"]
                and node["gpu_count"] == board["capacity"] == len(node["workers"])
                and node["release"] == base["release"]
                and set(node["roles"]) == {"worker", board["function"]}, "COMPATIBILITY")
        require(not workers.intersection(node["workers"]), "DUPLICATE_WORKER")
        workers.update(node["workers"])
        functions.add(board["function"])
        # 공통 필드와 부품별 출력 이름을 분리한다. 동일 필드는 위에서 일치해야 한다.
        result.append({
            **base, **node, "services": services,
            "nvme_slot": board["nvme_slot"], "lan_mbps": board["lan_mbps"],
            "slots": board["slots"], "gpu_target": gpu["target"],
            "gpu_memory_gib": gpu["memory_gib"], "connector": gpu["connector"],
            "power": "HOLD_DUAL_16PIN" if node["gpu_count"] > 1 else "CHECK_PHYSICAL",
            "power_steps": ["ac-off", "single-16pin"] + (
                ["single-post", "ac-off", "vendor-dual-16pin"] if node["gpu_count"] > 1 else []),
            "identified": local is not None, "write_allowed": False,
            "verdict": "STOP", "reasons": ["NO_APPROVAL"],
        })
    require(functions == {"queue", "archive"}, "COMPATIBILITY")
    return result
