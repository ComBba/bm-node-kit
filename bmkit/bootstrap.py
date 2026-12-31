"""공개 계획 예제만 가상 node02 전용 경로에 전송한다."""

import argparse
from contextlib import suppress
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

from . import workspace
from .doctor import WORKDIR, guest_identity
from .labcheck import DEST, connect, roundtrip, session
from .managed import exclusive
from .ops import observed_inputs
from .supply import external_root
from .validation import ROOT, evidence, require


def blob(name):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "cat-file", "blob", workspace.REVISION + ":" + name],
        cwd=ROOT, stderr=subprocess.DEVNULL, timeout=15).decode()


def payload():
    approved = blob("PUBLIC.txt").splitlines()
    require(set(workspace.FILES) <= set(approved), "ALLOWLIST")
    raw = workspace.encode({name: blob(name) for name in workspace.FILES})
    workspace.decode(raw)
    return raw


ERRORS = (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError)


class DeploymentError(ValueError):
    """확인 가능한 단계만 표시하고 원격 응답 원문을 숨긴다."""


def transfer(config, node, manifest, raw, guard):
    guard()
    require(session(config, guest_identity(node)) == "OK", "IDENTITY")
    guard()
    workspace.decode(raw)
    cmd = WORKDIR + " " + shlex.join([node, manifest])
    try:
        response = subprocess.run(["ssh", *config, "-T", DEST, cmd], input=raw, capture_output=True,
                                  check=True, timeout=120)
        fields = response.stdout.decode().split()
    except subprocess.CalledProcessError as exc:
        if exc.returncode == 2 and exc.stdout == b"REFUSED\n":
            raise DeploymentError("GUEST_REFUSED") from exc
        raise DeploymentError("UNCONFIRMED") from exc
    except ERRORS as exc:
        raise DeploymentError("UNCONFIRMED") from exc
    if (len(fields) != 3 or fields[0] not in ("CREATED", "UNCHANGED")
            or fields[1:] != [workspace.REVISION, workspace.DIGEST]):
        raise DeploymentError("UNCONFIRMED")
    try:
        guard()
        require(session(config, guest_identity(node)) == "OK", "IDENTITY")
        guard()
        require(session(config, WORKDIR) in ("OK", "OK+STAGED"), "WORKSPACE")
        guard()
        roundtrip(config)
        guard()
    except ERRORS as exc:
        raise DeploymentError("CONFIRM_FAILED") from exc
    return {"action": fields[0], "revision": workspace.REVISION, "sha256": workspace.DIGEST,
            "files": len(workspace.FILES), "sftp": True, "fresh_ssh": True, "physical": False}


def run(prepared, sha256):
    root = external_root(prepared)
    folder = root / "run-install"
    with exclusive(folder):
        inputs = observed_inputs(root)
        config = connect(root, "node02", "noble-r9700-v1", sha256)
        trusted = evidence(folder / "known_hosts", 4096)

        def guard():
            require(observed_inputs(root) == inputs and
                    evidence(folder / "known_hosts", 4096) == trusted, "INPUT_CHANGED")

        return transfer(config, "node02", inputs[0]["manifest"], payload(), guard)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "[BEFORE_SEND] 인수를 확인하세요.\n")


def main(argv=None):
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--lab", action="store_true", required=True)
    parser.add_argument("--prepared", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args(argv)
    try:
        result = run(args.prepared, args.sha256)
    except DeploymentError as exc:
        phase = str(exc)
    except ERRORS:
        phase = "BEFORE_SEND"
    else:
        try:
            print(json.dumps(result, sort_keys=True), flush=True)
            return 0
        except OSError:
            phase = "OUTPUT_FAILED"
            # 종료 때 같은 버퍼를 다시 내보내면 단계 안내 뒤에 예외가 붙고 120으로 끝난다.
            if sys.stdout is sys.__stdout__:
                with suppress(OSError, ValueError), open(os.devnull, "wb") as sink:
                    os.dup2(sink.fileno(), sys.stdout.fileno())
    messages = {
        "OUTPUT_FAILED": "확인 결과 출력에 실패했습니다. doctor부터 확인하세요.",
        "BEFORE_SEND": "배치 요청 전 중단 · 입력과 신원을 확인하세요.",
        "GUEST_REFUSED": "게스트가 쓰기 전에 거부했습니다. 상위와 기존 내용을 확인하세요.",
        "UNCONFIRMED": "요청 결과를 확인할 수 없습니다. doctor부터 확인하세요.",
        "CONFIRM_FAILED": "배치 응답 이후 재검증에 실패했습니다. doctor부터 확인하세요.",
    }
    print(f"[{phase}] {messages[phase]}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
