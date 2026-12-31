"""이미 검증한 가상 설치 한 건의 상태만 확인한다. 계정·호스트 등록은 제공하지 않는다."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from .lab import preflight
from .labcheck import DEST, connect, roundtrip, session
from .labguard import expected
from .supply import external_root, release_files, NODE
from .validation import load, require


KST = timezone(timedelta(hours=9))
PROBES = {
    "host_id": "VERIFY_SERIAL",
    "fresh_ssh": "CHECK_GUEST",
    "ssh_service": "CHECK_SSH",
    "sftp": "CHECK_SUBSYSTEM",
    "home_exec": "CHECK_HOME",
    "forwarding": "CHECK_FORWARDING",
    "orca_runtime": "VERIFY_MIRROR",
    "codex": "VERIFY_CODEX",
    "vpn_service": "CHECK_TAILSCALED",
    "vpn_unregistered": "CHECK_LAB_STATE",
    "virtual_lan": "CHECK_DHCP",
    "root_disk": "CHECK_MOUNT",
}
BLOCKERS = {"physical_lan": "PHYSICAL_REQUIRED", "vpn_registration": "REGISTRATION_REQUIRED",
            "orca_host": "REGISTRATION_REQUIRED", "codex_login": "ACCOUNT_REQUIRED",
            "gpu": "PHYSICAL_REQUIRED"}
ERRORS = (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError)


def timestamp(value):
    require(isinstance(value, str)
            and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+09:00", value), "TIMESTAMP")
    datetime.fromisoformat(value)
    return value


def report(node, results, previous, now):
    hardware = expected(node)
    require(set(results) <= PROBES.keys() and all(type(v) is bool for v in results.values())
            and set(previous) <= PROBES.keys() and "host_id" in results, "PROBES")
    checks = {}
    for key, reason in PROBES.items():
        value = results.get(key)
        status = "NOT_RUN" if value is None else "PASS" if value else "FAIL"
        last = timestamp(previous[key]) if key in previous else None
        checks[key] = {"status": status, "reason": "OK" if value else reason,
                       "last_ok_kst": timestamp(now) if value else last}
    for key, reason in BLOCKERS.items():
        checks[key] = {"status": "BLOCKED", "reason": reason, "last_ok_kst": None}
    passed = set(results) == PROBES.keys() and all(results.values())
    return {"node": node, "release": hardware["release"], "physical": False,
            "status": "BLOCKED" if passed else "FAIL", "observed_kst": timestamp(now),
            "checks": checks}, 3 if passed else 1


def history(path, manifest):
    if not path.exists() and not path.is_symlink():
        return {}
    data = load(path, outside=True)
    require(isinstance(data, dict) and set(data) == {"manifest", "success"}
            and data["manifest"] == manifest and isinstance(data["success"], dict)
            and set(data["success"]) <= PROBES.keys(), "HISTORY")
    return {key: timestamp(value) for key, value in data["success"].items()}


def atomic(path, data):
    require(not path.is_symlink() and path.resolve() == path
            and (not path.exists() or (path.is_file() and path.stat().st_nlink == 1)), "OUTPUT")
    handle, name = tempfile.mkstemp(dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(handle, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        temporary.unlink(missing_ok=True)


def save(path, manifest, result):
    local = {key: timestamp(row["last_ok_kst"]) for key, row in result["checks"].items()
             if key in PROBES and row["last_ok_kst"]}
    atomic(path, json.dumps({"manifest": manifest, "success": local}, sort_keys=True).encode())


def guest_identity(node):
    target = expected(node)
    return (f'test "$(hostname)" = {node} && test "$(id -un)" = bmlab && '
            'test "$(cat /sys/class/dmi/id/sys_vendor)" = QEMU && '
            f'test "$(cat /sys/class/dmi/id/board_name)" = {target["board"]} && '
            'test -c /dev/virtio-ports/org.bmkit.lab && '
            'systemctl is-active --quiet bm-firstboot.service && echo OK')


def forwarding(config):
    # 이 가상 머신의 SSH 서비스에 한정한다. 호스트에는 수신 포트를 열지 않는다.
    result = subprocess.run(["ssh", *config, "-W", "127.0.0.1:22", DEST],
                            input=b"", capture_output=True, timeout=30)
    return result.returncode == 0 and result.stdout.startswith(b"SSH-2.0-OpenSSH_")


def commands(release):
    path = "node/v24.22.3/" + NODE
    digest = release_files(release)[path][1]
    # 원격 출력과 Tailscale 상세 상태는 저장하지 않는다.
    return {
        "ssh_service": "systemctl is-active --quiet ssh.service && systemctl is-enabled --quiet ssh.service",
        "virtual_lan": "ip -4 -o addr show scope global | grep -q ' dynamic '",
        "root_disk": """test "$(findmnt -n -o SOURCE /)" = /dev/nvme0n1p2 && test -w "$HOME" """,
        "codex": """test "$(codex --version)" = 'codex-cli 0.180.0' """,
        "home_exec": """d=$(mktemp -d "$HOME/.bm-probe.XXXXXXXX") || exit 1
trap 'rm -f "$d/test"; rmdir "$d"' EXIT
cp /usr/bin/true "$d/test" && "$d/test" """,
        "orca_runtime": (f"printf '%s\\n' '{digest}  /opt/bm/kit/{path}' | sha256sum --status -c -"
                         ' && test "$(/opt/bm/node/bin/node --version)" = v24.22.3'),
        "vpn_service": ('test "$(tailscale version | head -1)" = 1.106.6'
                        " && systemctl is-enabled --quiet tailscaled.service"
                        " && systemctl is-active --quiet tailscaled.service"),
    }


def attempt(call):
    try:
        return call() is True
    except ERRORS:
        return False


def probe(prepared, node, release, sha256):
    try:
        config = connect(prepared, node, release, sha256)
    except ERRORS:
        return {"host_id": False}
    results = {"host_id": True,
               "fresh_ssh": attempt(lambda: session(config, guest_identity(node)) == "OK")}
    if not results["fresh_ssh"]:
        return results
    for name, command in commands(release).items():
        results[name] = attempt(lambda: session(config, command + " && echo OK") == "OK")
    state = """tailscale status --json | python3 -IB -c 'import json,sys
print(json.load(sys.stdin)["BackendState"])'"""
    results["vpn_unregistered"] = attempt(lambda: session(config, state) == "NeedsLogin")
    results["sftp"] = attempt(lambda: roundtrip(config) is None)
    results["forwarding"] = attempt(lambda: forwarding(config))
    return results


def doctor(prepared, node, release, sha256):
    root = external_root(prepared)
    record = load(root / "receipt.json", outside=True)
    preflight(root, record, node, release, sha256)
    folder = root / "run-install"
    require(folder.resolve() == folder and folder.is_dir(), "PROVENANCE")
    path = folder / "last-good.json"
    previous = history(path, record["manifest"])
    results = probe(root, node, release, sha256)
    result, status = report(node, results, previous, datetime.now(KST).isoformat(timespec="seconds"))
    save(path, record["manifest"], result)
    return result, status
