"""내보낼 Git 트리를 명시 목록과 비교한다. 실패 시 내용과 파일명은 표시하지 않는다."""

import argparse
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bmkit.validation import SECRET, Invalid, require

PRIVATE = re.compile(
    r"/(?:Users|home)/[A-Za-z0-9_.-]+/|[A-Za-z]:\\Users\\|"
    r"\b(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b|"
    r"(?<![\w.+-])[\w.+-]+@(?!users\.noreply\.github\.com\b|github\.com\b)[\w.-]+\.\w+"
)
ASSIGNMENT = re.compile(
    r"""(?ix)(?<![\w-])["']?(?:[a-z0-9]+[-_])*"""
    r"""(?:passw(?:or)?d|(?:access|refresh|api)?token|(?:api|auth|private)[-_]?key|(?:client)?secret|cookie)"""
    r"""["']?[ \t]*[:=][ \t]*"""
    r"""(?:[rubf]{0,2}["'][^"'\r\n]+["']|"""
    # 단일 행 호출 또는 여러 행의 문자열을 받는 호출이 실제로 닫혀야 한다.
    r"""(?![a-z_][\w.]*[ \t]*\((?:[^()\r\n]*|(?:\r?\n[ \t]+r?"[^"\r\n]*")+\r?\n[ \t]*)"""
    r"""\)[ \t]*(?=\Z|\\[rn]|[\r\n,#}\];'"]))[^\s'"]{8,})"""
)
CARRIER = re.compile(r"(?<![\d.])100\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\d)")
# 명시 목록 도입 전 두 트리만 별도로 고정한다. 새 커밋에서는 목록 생략 불가.
PRE_LIST = {"ba69048268607eb6345d1c1c706fbde0b56a04da",
            "0c4a95e0f953216f7b5fb5b0333f6f196bca85ad"}
FIRST_FIXTURE = "ef6cb1d122e10fbf58d9265bbb9415c5c83051d0"
SUFFIXES = {".json", ".md", ".py", ".yml"}
SPECIAL = {".gitignore", "PUBLIC.txt", "PREPARE.cmd", "builder/offline.sh",
           "builder/late.sh", "builder/firstboot.sh", "builder/bm-firstboot.service",
           "builder/physical-late.sh", "builder/physical-firstboot.sh", "builder/bm-physical-firstboot.service"}


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def inspect(raw, oid=None):
    require(len(raw) <= 256 * 1024 and b"\0" not in raw, "BINARY")
    value = raw.decode("utf-8")
    if oid == FIRST_FIXTURE:  # 초기 회귀 시험의 알려진 합성 표시만 제외한다.
        value = value.replace('"PRIVATE_SENTINEL"', '""')
    require(not SECRET.search(value) and not ASSIGNMENT.search(value), "SECRET")
    for second, third, last in CARRIER.findall(value):
        require(not (64 <= int(second) <= 127 and max(int(third), int(last)) <= 255), "PRIVATE")
    require(not PRIVATE.search(value), "PRIVATE")


def tree(rev):
    entries = {}
    for row in git("ls-tree", "-rz", rev).split(b"\0"):
        if not row:
            continue
        header, name = row.split(b"\t", 1)
        mode, kind, oid = header.split()
        require(kind == b"blob" and mode in {b"100644", b"100755"}, "FILE_MODE")
        entries[name.decode()] = oid.decode()
    return entries


def allowed(entries):
    require("PUBLIC.txt" in entries, "ALLOWLIST")
    names = git("cat-file", "blob", entries["PUBLIC.txt"]).decode().splitlines()
    require(names == sorted(entries) and all(
        re.fullmatch(r"[A-Za-z0-9_./-]+", name)
        and (name in SPECIAL or Path(name).suffix in SUFFIXES) for name in names), "ALLOWLIST")


def audit(history):
    if history:
        require(git("rev-parse", "--is-shallow-repository").strip() == b"false", "SHALLOW")
    revisions = git("rev-list", "HEAD").decode().splitlines() if history else ["HEAD"]
    seen = set()
    files = tree("HEAD")
    for rev in revisions:
        entries = tree(rev)
        if rev not in PRE_LIST:
            allowed(entries)
        if history:
            a, c, message = git("show", "-s", "--format=%ae%x00%ce%x00%B", rev).split(b"\0", 2)
            for email in (a, c):
                require(email == b"noreply@github.com"
                        or re.fullmatch(rb"[\w.+-]+@users\.noreply\.github\.com", email), "IDENTITY")
            inspect(message)
            inspect(git("show", "-s", "--format=%an %cn", rev))
        for oid in set(entries.values()) - seen:
            inspect(git("cat-file", "blob", oid), oid)
            seen.add(oid)
    print(f"PASS commits={len(revisions)} files={len(files)} blobs={len(seen)}")


if __name__ == "__main__":
    options = argparse.ArgumentParser()
    options.add_argument("--history", action="store_true")
    try:
        audit(options.parse_args().history)
    except Invalid as error:
        sys.exit(f"FAIL [{error}]")
    except (OSError, ValueError, subprocess.CalledProcessError):
        sys.exit("FAIL [GIT_OR_ENCODING]")
