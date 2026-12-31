import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from .decision import simulate
from .plan import NODES, identities, plans
from .validation import Invalid, read, require


class RemoteError(Exception):
    """원격 명령에서 식별한 고정 진단 코드."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Invalid("ARGUMENTS")


def lab_options(parser, *, optional=False, runtime=False):
    parser.add_argument("--lab", action="store_true", required=not optional)
    parser.add_argument("--prepared", type=Path, required=not optional)
    parser.add_argument("--release", required=not optional)
    parser.add_argument("--sha256", required=not optional)
    if runtime:
        parser.add_argument("--runtime", choices=("installed", "mirror"), required=not optional)


def execute():
    parser = Parser(allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("plan", "simulate", "diff", "mock-build"):
        p = sub.add_parser(command, allow_abbrev=False)
        if command in ("plan", "simulate"):
            p.add_argument("--node", choices=NODES, required=command == "simulate")
            p.add_argument("--local", required=command == "simulate")
        if command == "plan":
            lab_options(p, optional=True, runtime=True)
        if command == "simulate":
            p.add_argument("--facts", required=True)
    build = sub.add_parser("prepare", allow_abbrev=False)
    lab_options(build, optional=True, runtime=True)
    build.add_argument("--node", required=True, choices=NODES)
    build.add_argument("--cache", type=Path)
    build.add_argument("--fallback", type=Path)
    build.add_argument("--output", type=Path)
    build.add_argument("--cosign")
    for command in ("doctor", "apply", "rollback"):
        action = sub.add_parser(command, allow_abbrev=False)
        action.add_argument("--node", choices=NODES, required=True)
        lab_options(action, runtime=command == "apply")
    args = parser.parse_args()
    if args.command == "doctor":
        from .doctor import doctor
        return doctor(args.prepared, args.node, args.release, args.sha256)
    if args.command == "prepare" and not args.prepared:
        from .prepare import prepare
        require(args.lab and args.release and args.cache and args.output
                and not args.runtime and not args.sha256, "ARGUMENTS")
        return prepare(args.node, args.release, args.cache, args.fallback, args.output,
                       args.cosign or "cosign", args.lab), 0
    if args.command in ("prepare", "apply", "rollback") or (
            args.command == "plan" and any(v is not None for v in
            (args.prepared, args.runtime, args.release, args.sha256))) or (
            args.command == "plan" and args.lab):
        from .ops import operation
        require(args.lab and args.prepared and args.node and args.release and args.sha256
                and (args.command == "rollback" or args.runtime)
                and all(getattr(args, key, None) is None
                        for key in ("local", "cache", "fallback", "output", "cosign")), "ARGUMENTS")
        try:
            return operation(args.command, args.prepared, args.node, args.release,
                             args.sha256, getattr(args, "runtime", None))
        except (subprocess.SubprocessError, TimeoutError, ConnectionError) as exc:
            from .doctor import connection_error
            raise RemoteError(connection_error(exc) or "SSH_OPERATION") from exc
    local = identities(args.local) if getattr(args, "local", None) is not None else None
    rows = plans(local)
    if args.command == "diff":
        a, b = rows
        return {k: [a[k], b[k]] for k in a if a[k] != b[k]}, 0
    if args.command == "mock-build":
        return {p["name"]: hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()
                for p in rows}, 0
    selected = [row for row in rows if not args.node or args.node == row["name"]]
    if args.command == "simulate":
        facts = read("facts", args.facts, outside=True)
        packet = simulate(selected[0], local[args.node], facts)
        return packet, 3 if packet["verdict"] == "STOP" else 0
    return selected, 0


def main():
    try:
        value, code = execute()
    except Invalid as exc:
        if str(exc) == "RECOVERY_CHANGED":
            print("확정 상태 불일치 [RECOVERY_CHANGED] · rollback을 반복하지 마세요. "
                  "같은 폴더에서 plan과 doctor를 먼저 확인하세요. 미확인 요청이 없고 "
                  "신원과 상태를 대조했다면 목표를 지정해 plan --runtime <목표> → "
                  "prepare → apply를 진행하세요.", file=sys.stderr)
            return 2
        if str(exc) == "PENDING":
            print("미완료 기록 [PENDING] · 기록을 보존하세요. 같은 관리 폴더의 doctor로 "
                  "신원과 접속을 확인하고 큐가 비었을 때만 rollback으로 기록을 대조하세요.",
                  file=sys.stderr)
            return 2
        if str(exc) in {"RECOVERY", "RECOVERY_RECORD", "REMOTE",
                        "REMOTE_TIMEOUT", "RESULT_NOT_RECORDED", "JOURNAL", "HISTORY_CHANGED"}:
            print(f"확정 상태 확인 필요 [{exc}] · rollback을 바로 반복하지 마세요. "
                  "같은 설치의 plan과 doctor로 확정 경로와 접속을 먼저 확인하세요.", file=sys.stderr)
            return 2
        print(f"입력 거부 [{exc}]", file=sys.stderr)
        return 2
    except RemoteError as exc:
        print(f"원격 작업 중단 [{exc}] · rollback을 반복하기 전에 plan과 doctor를 확인하세요.",
              file=sys.stderr)
        return 2
    except subprocess.SubprocessError:
        print("준비 중단 [BUILDER]", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError, RuntimeError, KeyError, TypeError):
        print("입력 거부 [INVALID_FILE]", file=sys.stderr)
        return 2
    print(json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
