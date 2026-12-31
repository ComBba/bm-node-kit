"""확인한 일회성 VM에서 전용 명령 경로의 변경만 시도한다."""

from contextlib import suppress
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess

from . import managed
from .doctor import ERRORS, KST, atomic, guest_identity, timestamp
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
            "recovery": "직전 복원 또는 미완료 복구 뒤 같은 rollback은 확정 상태를 확인만 한다. "
                        "다른 판본은 목표를 지정해 plan → prepare → apply로 전환한다."}


# 구판 전체 제안이 재현될 때만 prepare가 새 제안으로 교체할 수 있다.
PREVIOUS_GUIDANCE = "기존 연결로 복원한다. 이전 검증본은 rollback으로 복원한다. 직전 복원 반복은 확인만 한다."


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
        if prior["recovery"] == PREVIOUS_GUIDANCE:
            known = known | {"recovery": PREVIOUS_GUIDANCE}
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
            check = 'test ! -e "$HOME/.bmkit-lab/active" && test ! -L "$HOME/.bmkit-lab/active" && echo OK'
            expected_output = "OK"
        else:
            require(profile in managed.PROFILES, "PROFILE")
            check = ('d="$HOME/.bmkit-lab/active" && '
                     f'test "$(readlink "$d")" = {profile} && '
                     '"$d/node" --version && "$d/codex" --version')
            expected_output = managed.VERSIONS["node"] + "\n" + managed.VERSIONS["codex"]
        if checked(session, check) != expected_output:
            return False
        checked(roundtrip)
        if guard is not None:
            guard()
        return True
    except ERRORS:
        return False


def receive(child):
    try:
        row = managed.read_packet(child.stdout.fileno())
    except ValueError as exc:
        if str(exc) == "REMOTE_TIMEOUT":
            raise Invalid("REMOTE_TIMEOUT") from exc
        raise Invalid("REMOTE") from exc
    if isinstance(row, dict) and "failed" in row:
        reason = row.get("reason")
        require(set(row) == {"failed", "reason"} and row["failed"] is True
                and isinstance(reason, str) and reason in managed.REASONS, "REMOTE")
        raise Invalid("RECONNECT" if reason == "PROBE" else reason)
    return row


def close_transport(child):
    if child.poll() is not None:
        return
    # 이 호출에서 연 SSH 자식만 대상으로 한다. 끊긴 입력이 최초 오류를 가리지 않게 한다.
    with suppress(OSError):
        child.stdin.close()
    for stop in (child.terminate, child.kill):
        try:
            child.wait(timeout=30)
            return
        except subprocess.TimeoutExpired:
            stop()
    child.wait(timeout=30)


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
            if command in ("plan", "prepare") and set(row) == {"pending"}:
                require(row["pending"] is True, "REMOTE")
                return None
            require(set(row) == {"state"}, "REMOTE")
            return managed.validate(row["state"])
        finally:
            close_transport(child)


def confirmed(action, node, release, state, observed):
    managed.validate(state)
    require(action in ("apply", "rollback", "recover")
            and (action == "recover" or state["current"] in managed.PROFILES)
            and (action != "rollback" or state["previous"] in managed.PROFILES), "RESULT")
    return {"action": action, "node": node, "release": release, "state": state,
            "versions": dict(managed.VERSIONS) if state["current"] else None,
            "observed_kst": timestamp(observed), "reconnected": True, "sftp": True,
            "physical": False, "reboot": False}


def encode_result(record, result):
    scope = {key: record[key] for key in ("image", "manifest", "plan")}
    return json.dumps({**scope, "result": result}, sort_keys=True).encode()


def prior_result(path, record, node, release):
    if not path.exists() and not path.is_symlink():
        return None
    raw = evidence(path, 4096)
    try:
        saved = json.loads(raw)["result"]
        prior = confirmed(saved["action"], node, release, saved["state"], saved["observed_kst"])
    except (ValueError, TypeError, KeyError) as exc:
        raise Invalid("OPERATION_HISTORY") from exc
    require(raw == encode_result(record, prior), "OPERATION_HISTORY")
    return raw


def reversed_pair(state):
    managed.validate(state)
    require(state["previous"] in managed.PROFILES, "NO_BACKUP")
    return {"current": state["previous"], "previous": state["current"]}


def restoring(marker):
    return isinstance(marker, dict) and set(marker) == {"rollback_from", "observed"}


def recovery_check(path, record):
    if not path.exists() and not path.is_symlink():
        return None
    raw = evidence(path, 4096)
    try:
        state = json.loads(raw)["result"]["recheck"]
        if restoring(state):
            origin = state["rollback_from"]
            require(state["observed"] in (None, origin, reversed_pair(origin)), "RECOVERY_RECORD")
        elif state not in (None, "requested"):
            managed.validate(state)
    except (ValueError, TypeError, KeyError) as exc:
        raise Invalid("RECOVERY_RECORD") from exc
    require(raw == encode_result(record, {"recheck": state}), "RECOVERY_RECORD")
    return state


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

    history = folder / "last-operation.json"
    retry = folder / "recovery-check.json"
    recheck = recovery_check(retry, record)
    updating = command in ("apply", "rollback")
    previous = prior_result(history, record, node, release) if updating else None

    def unchanged():
        require(observed_inputs(root) == inputs and
                evidence(folder / "known_hosts", 4096) == trusted, "INPUT_CHANGED")
        require(recovery_check(retry, record) == recheck, "RECOVERY_CHANGED")
        if updating:
            require(prior_result(history, record, node, release) == previous, "HISTORY_CHANGED")

    def remember(state):
        nonlocal recheck
        unchanged()
        atomic(retry, encode_result(record, {"recheck": state}))
        recheck = state

    def finish(action, state):
        unchanged()
        now = datetime.now(KST).isoformat(timespec="seconds")
        result = confirmed(action, node, release, state, now)
        try:
            atomic(history, encode_result(record, result))
            if recheck is not None:
                require(recovery_check(retry, record) == recheck, "RECOVERY_CHANGED")
                atomic(retry, encode_result(record, {"recheck": None}))
        except OSError as exc:
            # 원격 확정 뒤 기록 실패는 재시도 전에 상태 조회가 필요하다.
            raise Invalid("RESULT_NOT_RECORDED") from exc
        return result, 0

    unchanged()
    require(session(config, guest_identity(node)) == "OK", "GUEST")
    args = (config, node, record["manifest"])
    if command == "prepare":
        before = remote(*args, "prepare", runtime, guard=unchanged)
    else:
        before = remote(*args, "plan", guard=unchanged)
    unchanged()
    # 완료 응답의 출력 직전에도 프로세스가 끝날 수 있다. 확정 이력이 있으면
    # 반대 방향 전환에는 별도의 prepare와 apply로 목표를 명시해야 한다.
    if command == "rollback" and before is not None and recheck is None and previous:
        last = json.loads(previous)["result"]
        if last["action"] == "rollback":
            require(last["state"] == before, "RECOVERY_CHANGED")
            remember({"rollback_from": reversed_pair(before), "observed": before})
        elif last["action"] == "recover":
            require(last["state"] == before, "RECOVERY_CHANGED")
            remember(before)

    action = "recover"
    if restoring(recheck):
        origin = recheck["rollback_from"]
        target = reversed_pair(origin)
        if command == "plan" and before is not None:
            plan = preview(node, release, record, before, runtime)
            return {**plan, "recovery_check_required": True, "rollback_target": target["current"],
                    "recovery": "plan과 doctor로 복원 목표와 접속을 대조한다. "
                                "rollback은 확정 경로만 재확인한다."}, 0
        require(command == "rollback", "RECOVERY" if before is not None else "PENDING")
        state = before
        if state is None:
            require(recheck["observed"] is None, "RECOVERY_CHANGED")
            # 이전 복원과 같은 방향의 미완료 기록만 게스트 잠금 안에서 정리한다.
            state = remote(*args, "recover", before=origin, guard=unchanged)
        require(state in (origin, target) and recheck["observed"] in (None, state),
                "RECOVERY_CHANGED")
        if recheck["observed"] is None:
            remember({**recheck, "observed": state})
        if state == target:
            action = "rollback"
        require(remote(*args, "check", state["current"], guard=unchanged) == state,
                "RECOVERY_CHANGED")
    elif before is None:
        require(command == "rollback", "PENDING")
        require(recheck in (None, "requested"), "RECOVERY_CHANGED")
        # 응답을 잃어도 같은 요청이 일반 판본 전환으로 바뀌지 않게 한다.
        if recheck is None:
            remember("requested")
        state = remote(*args, "recover", guard=unchanged)
        remember(state)
    elif recheck is not None:
        if command == "plan":
            plan = preview(node, release, record, before, runtime)
            return {**plan, "recovery_check_required": True,
                    "recovery": "plan의 확정 경로와 doctor의 새 접속을 먼저 대조한다. "
                                "재확인 요청이 남아 있으면 rollback은 판본을 바꾸지 않고 확인만 한다."}, 0
        require(command == "rollback", "RECOVERY")
        require(recheck == "requested" or before == recheck, "RECOVERY_CHANGED")
        state = before
        if recheck == "requested":
            remember(state)
        if state["current"] is not None:
            checked = remote(*args, "check", state["current"], guard=unchanged)
            require(checked == state, "RECOVERY_CHANGED")
    if recheck is not None:
        require(verify(config, node, state["current"], guard=unchanged), "RECOVERY")
        # 게스트의 복구 잠금은 새 SSH와 SFTP를 확인하기 전에 풀린다.
        require(remote(*args, "plan", guard=unchanged) == state, "RECOVERY_CHANGED")
        return finish(action, state)
    if command == "rollback":
        reversed_pair(before)
        remember({"rollback_from": before, "observed": None})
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
    return finish(command, after)
