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
    r"(?i:\b(?:password|api_key|token|authkey)\s*[:=]\s*[^\s'\"]{8,})|"
    r"[\w.+-]+@(?!users\.noreply\.github\.com\b|github\.com\b)[\w.-]+\.\w+"
)
SUFFIXES = {".json", ".md", ".py", ".yml"}
SPECIAL = {".gitignore", "PUBLIC.txt"}


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def inspect(raw):
    require(len(raw) <= 256 * 1024 and b"\0" not in raw, "BINARY")
    value = raw.decode("utf-8")
    require(not SECRET.search(value), "SECRET")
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


def audit(history):
    files = tree("HEAD")
    require("PUBLIC.txt" in files, "ALLOWLIST")
    names = git("cat-file", "blob", files["PUBLIC.txt"]).decode().splitlines()
    require(names == sorted(files) and all(
        re.fullmatch(r"[A-Za-z0-9_./-]+", name)
        and (name in SPECIAL or Path(name).suffix in SUFFIXES) for name in names), "ALLOWLIST")
    revisions = git("rev-list", "HEAD").decode().splitlines() if history else ["HEAD"]
    seen = set()
    for rev in revisions:
        entries = tree(rev)
        require(entries.keys() <= files.keys(), "ALLOWLIST")
        if history:
            require(git("rev-parse", "--is-shallow-repository").strip() == b"false", "SHALLOW")
            a, c, message = git("show", "-s", "--format=%ae%x00%ce%x00%B", rev).split(b"\0", 2)
            for email in (a, c):
                require(email == b"noreply@github.com"
                        or re.fullmatch(rb"[\w.+-]+@users\.noreply\.github\.com", email), "IDENTITY")
            inspect(message)
            inspect(git("show", "-s", "--format=%an %cn", rev))
        for oid in set(entries.values()) - seen:
            inspect(git("cat-file", "blob", oid))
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
