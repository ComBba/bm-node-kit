"""확인한 일회성 VM에서 전용 명령 경로의 변경만 시도한다."""

import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess

from . import managed
from .doctor import ERRORS, atomic, guest_identity
from .labcheck import DEST, connect, roundtrip, session
from .labguard import expected
from .supply import external_root, release_files, NODE
from .validation import Invalid, evidence, load, require


def source():
    return Path(managed.__file__).read_text(encoding="utf-8")


def preview(node, release, record, before, runtime):
    require(expected(node)["release"] == release and runtime in managed.PROFILES, "PROFILE")
    managed.validate(before)
    require(release_files(release)["node/v24.22.3/" + NODE][1] == managed.NODE_ARCHIVE, "MIRROR")
    inputs = [node, release, record["manifest"], record["image"], record["plan"],
              before, runtime, source()]
    key = hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()
    changes = [] if before["current"] == runtime else [
        ".bmkit-lab/" + runtime, ".bmkit-lab/active", ".bmkit-lab/state.json"]
    return {"node": node, "release": release, "id": key, "current": before["current"],
            "previous": before["previous"], "target": runtime, "changes": changes,
            "physical": False, "reboot": False,
            "risk": "전용 도구를 전환한다. 작업이 남거나 새 SSH·SFTP 확인이 실패하면 중단한다.",
            "recovery": "기존 연결로 복원한다. 이전 검증본이 있을 때 rollback으로 되돌린다."}


def stage(path, plan, record):
    if path.exists() or path.is_symlink():
        prior = load(path, outside=True)
        require(isinstance(prior, dict) and prior.keys() == plan.keys(), "FOREIGN")
        # 이전 준비 기록도 같은 설치본과 운영 코드에서 재현되는 경우에만 교체한다.
        before = {key: prior[key] for key in ("current", "previous")}
        try:
            known = preview(plan["node"], plan["release"], record, before, prior["target"])
        except ValueError as exc:
            raise Invalid("FOREIGN") from exc
        validate_stage(path, known)
        if known == plan:
            return
    atomic(path, json.dumps(plan, sort_keys=True).encode())


def validate_stage(path, plan):
    require(evidence(path, 65536) == json.dumps(plan, sort_keys=True).encode(), "STAGE")


def verify(config, node, profile, *, guard=None):
    def checked(call, *args):
        if guard is not None:
            guard()
        return call(config, *args)

    try:
        if checked(session, guest_identity(node)) != "OK":
            return False
        if profile is None:
            check = 'test ! -e "$HOME/.bmkit-lab/active" && test ! -L "$HOME/.bmkit-lab/active"'
        else:
            require(profile in managed.PROFILES, "PROFILE")
            check = ('d="$HOME/.bmkit-lab/active" && '
                     f'test "$(readlink "$d")" = {profile} && '
                     'test "$("$d/node" --version)" = v24.22.3 && '
                     """test "$("$d/codex" --version)" = 'codex-cli 0.180.0'""")
        if checked(session, check + " && echo OK") != "OK":
            return False
        checked(roundtrip)
        if guard is not None:
            guard()
        return True
    except ERRORS:
        return False


def receive(child):
    return managed.read_packet(child.stdout.fileno())


def remote(config, node, manifest, command, runtime=None, before=None, *, guard=None):
    packet = {"command": command, "node": node, "manifest": manifest, "runtime": runtime,
              "before": before}
    run = shlex.join(["python3", "-IB", "-c", source()])
    cmd = ["ssh", *config, "-T", DEST, run]
    if guard is not None:
        guard()
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        try:
            child.stdin.write(json.dumps(packet).encode() + b"\n")
            child.stdin.flush()
            row = receive(child)
            if command in ("apply", "rollback"):
                target = runtime if command == "apply" else before["previous"]
                require(target in managed.PROFILES and row == {"verify": target}, "SWITCH")
                ok = verify(config, node, target, guard=guard)
                child.stdin.write(b"COMMIT\n" if ok else b"RESTORE\n")
                child.stdin.flush()
                row = receive(child)
                require(ok, "RECONNECT")
            require(child.wait(timeout=30) == 0, "REMOTE")
            require(isinstance(row, dict), "REMOTE")
            if command == "plan" and set(row) == {"pending"}:
                require(row["pending"] is True, "REMOTE")
                return None
            require(set(row) == {"state"}, "REMOTE")
            return managed.validate(row["state"])
        finally:
            if child.poll() is None:
                child.stdin.close()
                try:
                    child.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    child.terminate()
                    child.wait(timeout=30)


def observed_inputs(root):
    folder = root / "run-install"
    return (load(root / "receipt.json", outside=True),
            evidence(folder / "spent", 65), evidence(folder / "port", 6), source())


def operation(command, prepared, node, release, sha256, runtime):
    require(command in ("plan", "prepare", "apply", "rollback")
            and (runtime in managed.PROFILES if command != "rollback" else runtime is None),
            "OPERATION")
    root = external_root(prepared)
    try:
        with managed.exclusive(root / "run-install"):
            return operate_locked(command, root, node, release, sha256, runtime)
    except BlockingIOError as exc:
        raise Invalid("OPERATION_BUSY") from exc


def operate_locked(command, root, node, release, sha256, runtime):
    folder = root / "run-install"
    inputs = observed_inputs(root)
    record = inputs[0]
    require(record["image"] == sha256 and re.fullmatch("[a-f0-9]{64}", record["manifest"]),
            "SCOPE")
    config = connect(root, node, release, sha256)
    trusted = evidence(folder / "known_hosts", 4096)

    def unchanged():
        require(observed_inputs(root) == inputs and
                evidence(folder / "known_hosts", 4096) == trusted, "INPUT_CHANGED")

    unchanged()
    require(session(config, guest_identity(node)) == "OK", "GUEST")
    args = (config, node, record["manifest"])
    before = remote(*args, "plan", guard=unchanged)
    unchanged()
    if before is None:
        require(command == "rollback", "PENDING")
        state = remote(*args, "recover", guard=unchanged)
        require(verify(config, node, state["current"], guard=unchanged), "RECOVERY")
        return {"action": "recover", "state": state, "physical": False}, 0
    if command == "rollback":
        require(before["previous"] in managed.PROFILES, "NO_BACKUP")
    else:
        plan = preview(node, release, record, before, runtime)
        path = folder / "proposal.json"
        if command == "plan":
            return plan, 0
        if command == "prepare":
            unchanged()
            stage(path, plan, record)
            return {"action": "prepare", "proposal": plan}, 0

    def confirm_inputs():
        unchanged()
        if command == "apply":
            validate_stage(path, plan)

    confirm_inputs()
    after = remote(*args, command, runtime, before, guard=confirm_inputs)
    confirm_inputs()
    target = runtime if command == "apply" else before["previous"]
    # 이미 활성화된 판본은 직전 백업을 그대로 유지해야 한다.
    expected_state = before if target == before["current"] else {
        "current": target, "previous": before["current"]}
    require(after == expected_state, "RESULT")
    return {"action": command, "state": after, "physical": False,
            "reconnected": True, "reboot": False}, 0
