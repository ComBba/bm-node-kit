"""이미 검증한 가상 설치 한 건의 상태만 확인한다. 계정·호스트 등록은 제공하지 않는다."""

from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

from . import workspace
from .lab import preflight
from .labcheck import DEST, connect, roundtrip, session
from .labguard import expected
from .supply import external_root, release_files, NODE
from .validation import Invalid, load, require


KST = timezone(timedelta(hours=9))
PROBES = {
    "host_id": "VERIFY_SERIAL",
    "fresh_ssh": "CHECK_GUEST",
    "ssh_service": "CHECK_SSH",
    "sftp": "CHECK_SUBSYSTEM",
    "home_exec": "CHECK_HOME",
    "forwarding": "CHECK_FORWARDING",
    "workdir": "CHECK_WORKDIR",
    "node_mirror": "VERIFY_MIRROR",
    "codex": "VERIFY_CODEX",
    "vpn_service": "CHECK_TAILSCALED",
    "vpn_unregistered": "CHECK_LAB_STATE",
    "virtual_lan": "CHECK_DHCP",
    "root_disk": "CHECK_MOUNT",
}
BLOCKERS = {
    "physical_lan": "PHYSICAL_REQUIRED",
    "vpn_registration": "REGISTRATION_REQUIRED",
    "vpn_transport": "PRIVATE_ROUTE_REQUIRED",
    "orca_host": "REGISTRATION_REQUIRED",
    "orca_runtime": "REMOTE_HOST_REQUIRED",
    "orca_terminal": "REMOTE_HOST_REQUIRED",
    "codex_login": "ACCOUNT_REQUIRED",
    "gpu": "PHYSICAL_REQUIRED",
    "queue": "WORKER_REQUIRED",
}
# 인수 없이 실행하면 고정 경로의 권한과 공개 파일 내용을 대조하고 상태만 반환한다.
WORKDIR = shlex.join(["python3", "-IB", "-c", Path(workspace.__file__).read_text(encoding="utf-8")])
ERRORS = (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError)


def timestamp(value):
    require(isinstance(value, str)
            and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+09:00", value), "TIMESTAMP")
    datetime.fromisoformat(value)
    return value


CONNECTION_ERRORS = {"SSH_TIMEOUT", "NETWORK", "SSH_AUTH", "HOST_KEY_MISMATCH", "KEYSCAN_FAILED"}


def scan_error(error):
    if not isinstance(error, (subprocess.CalledProcessError, subprocess.TimeoutExpired)):
        return False
    return error.cmd == "ssh-keyscan" or (
        isinstance(error.cmd, (tuple, list)) and bool(error.cmd) and error.cmd[0] == "ssh-keyscan")


def connection_error(error):
    # 원문과 키, 호스트명을 노출하지 않는다. 인식한 진단도 신뢰 판정에는 쓰지 않는다.
    if isinstance(error, Invalid) and str(error) in {"HOST_ID", "HOST_CHANGED"}:
        return "HOST_KEY_MISMATCH"
    if isinstance(error, (subprocess.TimeoutExpired, TimeoutError)):
        return "SSH_TIMEOUT"
    if isinstance(error, ConnectionError):
        return "NETWORK"
    if isinstance(error, subprocess.CalledProcessError):
        if scan_error(error):
            return "KEYSCAN_FAILED"
        detail = error.stderr
        if isinstance(detail, str):
            detail = detail.encode(errors="replace")
        if not isinstance(detail, bytes):
            return None
        # SFTP는 신원 오류 뒤에 연결 종료를 추가로 출력할 수 있다.
        if b"Host key verification failed." in detail or b"REMOTE HOST IDENTIFICATION HAS CHANGED!" in detail:
            return "HOST_KEY_MISMATCH"
        if error.returncode == 255:
            last = detail.rstrip().split(b"\n")[-1]
            if last.endswith(b"Permission denied (publickey)."):
                return "SSH_AUTH"
            if last.endswith((b"Network is unreachable", b"No route to host", b"Connection refused")):
                return "NETWORK"
            if last.endswith(b"Connection timed out"):
                return "SSH_TIMEOUT"
    return None


WORK_STATES = {"PARENT_MISSING", "MISSING", "OK", "DIFFERENT",
               "MISSING+STAGED", "OK+STAGED", "DIFFERENT+STAGED"}


def report(node, results, previous, now, failures=None):
    work = results.get("workdir")
    deployment, stage = "NOT_RUN", None
    if isinstance(work, str):
        require(work in WORK_STATES, "PROBES")
        state = work.removesuffix("+STAGED")
        if state != "PARENT_MISSING":
            stage = work.endswith("+STAGED")
        if state in ("OK", "DIFFERENT"):
            deployment = "MATCH" if state == "OK" else "DIFFERENT"
        results = results | {"workdir": True if deployment != "NOT_RUN" else None}
    hardware = expected(node)
    timestamp(now)
    require(set(results) <= PROBES.keys() and "host_id" in results
            and all(type(v) is bool or (k == "workdir" and v is None) for k, v in results.items())
            and (results["host_id"] or len(results) == 1)
            and (results.get("fresh_ssh") or results.keys() <= {"host_id", "fresh_ssh"}), "PROBES")
    require(set(previous) <= PROBES.keys()
            and all(timestamp(value) <= now for value in previous.values()), "HISTORY")
    if failures is None:
        failures = {}
    require(isinstance(failures, dict)
            and all(results.get(k) is False and isinstance(v, str) and v in CONNECTION_ERRORS
                    for k, v in failures.items()), "CONNECTION")
    changed = "HOST_KEY_MISMATCH" in failures.values()
    checks = {}
    for key, reason in PROBES.items():
        value = results.get(key)
        reason = failures.get(key, reason)
        if key == "host_id" and changed:
            value, reason = False, "HOST_KEY_MISMATCH"
        status = "NOT_RUN" if value is None else "PASS" if value else "FAIL"
        if key == "workdir" and key in results and value is None:
            status, reason = "BLOCKED", "PROJECT_REQUIRED"
        checks[key] = {"status": status, "reason": "OK" if value else reason,
                       "last_ok_kst": now if value and not changed else previous.get(key)}
    access = checks["workdir"]
    if work == "PARENT_MISSING":
        access["reason"] = "PARENT_REQUIRED"
    access.update(deployment=deployment, staging_present=stage)
    for key, reason in BLOCKERS.items():
        checks[key] = {"status": "BLOCKED", "reason": reason, "last_ok_kst": None}
    passed = set(results) == PROBES.keys() and False not in results.values()
    return {"node": node, "release": hardware["release"], "physical": False,
            "status": "BLOCKED" if passed else "FAIL", "observed_kst": now,
            "checks": checks}, 3 if passed else 1


def history_record(path, manifest):
    """정책과 구판 항목을 그대로 둔 채 진단 전후에 비교할 기록을 읽는다."""
    if not path.exists() and not path.is_symlink():
        return None
    data = load(path, outside=True)
    require(isinstance(data, dict) and set(data) in (
                {"manifest", "success"}, {"manifest", "success", "workdir_policy"})
            and data["manifest"] == manifest and isinstance(data["success"], dict), "HISTORY")
    if "workdir_policy" in data:
        require(data["workdir_policy"] == "access-v1", "HISTORY")
    success = data["success"]
    require(set(success) <= PROBES.keys() | {"orca_runtime"}
            and not {"orca_runtime", "node_mirror"} <= success.keys(), "HISTORY")
    for value in success.values():
        timestamp(value)
    return data


def access_times(record):
    if record is None:
        return {}
    success = record["success"].copy()
    # 초기 실험에서 orca_runtime은 Node 보관본만 확인했다.
    if "orca_runtime" in success:
        success["node_mirror"] = success.pop("orca_runtime")
    if "workdir_policy" not in record:
        success.pop("workdir", None)
    return success


def history(path, manifest):
    return access_times(history_record(path, manifest))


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
    atomic(path, json.dumps({"manifest": manifest, "success": local,
                             "workdir_policy": "access-v1"}, sort_keys=True).encode())


def guest_identity(node):
    target = expected(node)
    return (f'test "$(hostname)" = {node} && test "$(id -un)" = bluemango && '
            'test "$(cat /sys/class/dmi/id/sys_vendor)" = QEMU && '
            f'test "$(cat /sys/class/dmi/id/board_name)" = {target["board"]} && '
            'test -c /dev/virtio-ports/org.bmkit.lab && '
            'systemctl is-active --quiet bm-firstboot.service && echo OK')


def forwarding(config):
    # 이 가상 머신의 SSH 서비스에 한정한다. 호스트에는 수신 포트를 열지 않는다.
    result = subprocess.run(["ssh", *config, "-W", "127.0.0.1:22", DEST],
                            input=b"", capture_output=True, timeout=30)
    result.check_returncode()
    return result.stdout.startswith(b"SSH-2.0-OpenSSH_")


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
        "node_mirror": (f"printf '%s\\n' '{digest}  /opt/bm/kit/{path}' | sha256sum --status -c -"
                         ' && test "$(/opt/bm/node/bin/node --version)" = v24.22.3'),
        "vpn_service": ('test "$(tailscale version | head -1)" = 1.106.6'
                        " && systemctl is-enabled --quiet tailscaled.service"
                        " && systemctl is-active --quiet tailscaled.service"),
    }


def checks(config, node, release):
    # 다음 검사는 앞선 연결에서 신원 오류가 없을 때만 꺼낸다.
    yield "fresh_ssh", lambda: session(config, guest_identity(node)) == "OK"
    for name, command in commands(release).items():
        yield name, lambda cmd=command: session(config, cmd + " && echo OK") == "OK"

    def workspace():
        work = session(config, WORKDIR)
        return work if work in WORK_STATES else False

    yield "workdir", workspace
    state = """tailscale status --json | python3 -IB -c 'import json,sys
print(json.load(sys.stdin)["BackendState"])'"""
    yield "vpn_unregistered", lambda: session(config, state) == "NeedsLogin"
    yield "sftp", lambda: roundtrip(config) is None
    yield "forwarding", lambda: forwarding(config) is True


def probe(prepared, node, release, sha256):
    try:
        config = connect(prepared, node, release, sha256)
    except ERRORS as exc:
        # connect의 나머지 단계는 로컬 영수증·직렬 기록·키 쌍을 점검한다.
        if scan_error(exc) or (isinstance(exc, Invalid)
                               and str(exc) in {"HOST_ID", "HOST_CHANGED", "HOST_KEY"}):
            reason = connection_error(exc)
            return {"host_id": False}, {"host_id": reason} if reason else {}
        raise Invalid("LOCAL_EVIDENCE") from exc

    results, failures = {"host_id": True}, {}
    for name, check in checks(config, node, release):
        try:
            results[name] = check()
        except ERRORS as exc:
            results[name] = False
            reason = connection_error(exc)
            if reason:
                failures[name] = reason
            if reason == "HOST_KEY_MISMATCH":
                break
        if name == "fresh_ssh" and not results[name]:
            break
    return results, failures


def doctor(prepared, node, release, sha256):
    root = external_root(prepared)
    record = load(root / "receipt.json", outside=True)
    preflight(root, record, node, release, sha256)
    folder = root / "run-install"
    require(folder.resolve() == folder and folder.is_dir(), "PROVENANCE")
    path = folder / "last-good.json"
    manifest = record["manifest"]
    lock = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Invalid("DOCTOR_BUSY") from exc
        previous = history_record(path, manifest)
        results, failures = probe(root, node, release, sha256)
        now = datetime.now(KST).isoformat(timespec="seconds")
        if previous is not None:
            require(all(value <= now for value in previous["success"].values()), "HISTORY")
        result, status = report(node, results, access_times(previous), now, failures)
        require(history_record(path, manifest) == previous, "HISTORY_CHANGED")
        if result["checks"]["host_id"]["status"] == "PASS":
            save(path, manifest, result)
        return result, status
    finally:
        os.close(lock)
