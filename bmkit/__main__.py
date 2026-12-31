import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from .decision import simulate
from .plan import NODES, identities, plans
from .validation import Invalid, read


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Invalid("ARGUMENTS")


def execute():
    parser = Parser(allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("plan", "simulate", "diff", "mock-build"):
        p = sub.add_parser(command, allow_abbrev=False)
        if command in ("plan", "simulate"):
            p.add_argument("--node", choices=NODES, required=command == "simulate")
            p.add_argument("--local", required=command == "simulate")
        if command == "simulate":
            p.add_argument("--facts", required=True)
    build = sub.add_parser("prepare", allow_abbrev=False)
    build.add_argument("--lab", action="store_true", required=True)
    build.add_argument("--node", required=True, choices=NODES)
    build.add_argument("--release", required=True)
    build.add_argument("--cache", required=True, type=Path)
    build.add_argument("--fallback", type=Path)
    build.add_argument("--output", required=True, type=Path)
    build.add_argument("--cosign", default="cosign")
    health = sub.add_parser("doctor", allow_abbrev=False)
    health.add_argument("--lab", action="store_true", required=True)
    health.add_argument("--prepared", type=Path, required=True)
    health.add_argument("--node", required=True, choices=NODES)
    health.add_argument("--release", required=True)
    health.add_argument("--sha256", required=True)
    args = parser.parse_args()
    if args.command == "doctor":
        from .doctor import doctor
        return doctor(args.prepared, args.node, args.release, args.sha256)
    if args.command == "prepare":
        from .prepare import prepare
        options = vars(args)
        del options["command"]
        return prepare(**options), 0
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
        print(f"입력 거부 [{exc}]", file=sys.stderr)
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
