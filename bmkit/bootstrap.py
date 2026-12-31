"""공개 계획 예제만 가상 node02 전용 경로에 전송한다."""

import argparse
import json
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


def transfer(config, node, manifest, raw, guard):
    guard()
    require(session(config, guest_identity(node)) == "OK", "IDENTITY")
    guard()
    workspace.decode(raw)
    cmd = WORKDIR + " " + shlex.join([node, manifest])
    response = subprocess.run(["ssh", *config, "-T", DEST, cmd], input=raw, capture_output=True,
                              check=True, timeout=120)
    fields = response.stdout.decode().split()
    require(len(fields) == 3 and fields[0] in ("CREATED", "UNCHANGED")
            and fields[1:] == [workspace.REVISION, workspace.DIGEST], "RESPONSE")
    guard()
    require(session(config, guest_identity(node)) == "OK", "IDENTITY")
    guard()
    require(session(config, WORKDIR) == "OK", "WORKSPACE")
    guard()
    roundtrip(config)
    guard()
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


def main(argv=None):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--lab", action="store_true", required=True)
    parser.add_argument("--prepared", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(run(args.prepared, args.sha256), sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
        print("작업 폴더 확인 중단 [WORKSPACE] · doctor와 기존 내용을 먼저 확인하세요.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
