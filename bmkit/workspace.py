"""가상 노드에만 보내는 독립 실행 코드. 이미 존재하는 프로젝트는 바꾸지 않는다."""

import ctypes
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile


REVISION = "0902fffa4021681c49e8a3a6428b44a3f3592747"
DIGEST = "f1df4591ca6115446dfa19af8154ec016739279fb66c6de1ded7e4be8ea2d606"
FILES = (
    "bmkit/__init__.py", "bmkit/__main__.py", "bmkit/decision.py", "bmkit/plan.py",
    "bmkit/validation.py", "defaults/common.json", "nodes/node01.json", "nodes/node02.json",
    "profiles/boards/eagle-ice.json", "profiles/boards/proart-neo.json",
    "profiles/gpus/r9700.json", "roles/archive.json", "roles/queue.json", "roles/worker.json",
    "schema/board.json", "schema/common.json", "schema/facts.json", "schema/gpu.json",
    "schema/local.json", "schema/node.json", "schema/role.json",
)
PARENT = Path("/home") / "bluemango"
LIMIT = 65536


def check(ok):
    if not ok:
        raise ValueError("WORKSPACE")


def encode(files):
    return json.dumps(files, sort_keys=True, separators=(",", ":")).encode()


def decode(data):
    check(len(data) <= LIMIT and hashlib.sha256(data).hexdigest() == DIGEST)
    files = json.loads(data)
    check(tuple(sorted(files)) == FILES and encode(files) == data)
    return files


def directory(path):
    info = path.lstat()
    check(stat.S_ISDIR(info.st_mode) and path.resolve() == path
          and info.st_uid == os.geteuid() and not info.st_mode & 0o022
          and os.access(path, os.R_OK | os.W_OK | os.X_OK))
    return info


def verify(root):
    folders = {root}
    for name in FILES:
        folders.update((root / name).parents[:len(Path(name).parts) - 1])
    entries = folders | {root / name for name in FILES}
    for path in sorted(folders):
        directory(path)
        check(set(path.iterdir()) == {p for p in entries if p.parent == path})
    files = {}
    for name in FILES:
        path = root / name
        info = path.lstat()
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
              and info.st_size <= LIMIT and path.resolve() == path and not info.st_mode & 0o022)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
            check(os.path.samestat(os.fstat(f.fileno()), info))
            body = f.read(LIMIT + 1)
        check(len(body) == info.st_size)
        files[name] = body.decode()
    decode(encode(files))


def diagnose(parent):
    """접근성, 고정 목록 일치, 준비 경로 존재를 원격 이름 노출 없이 구분한다."""
    try:
        if not os.path.lexists(parent):
            return "PARENT_MISSING"
        directory(parent)
        suffix = "+STAGED" if any(p.name.startswith(".bm-stage-") for p in parent.iterdir()) else ""
        project = parent / "bm-setup"
        if not os.path.lexists(project):
            return "MISSING" + suffix
        directory(project)
        try:
            verify(project)
        except (OSError, ValueError, RuntimeError):
            return "DIFFERENT" + suffix
        return "OK" + suffix
    except (OSError, ValueError, RuntimeError):
        return "UNSAFE"


def status(parent):
    value = diagnose(parent).removesuffix("+STAGED")
    if value in ("MISSING", "PARENT_MISSING"):
        return "MISSING"
    return "OK" if value == "OK" else "UNSAFE"


def publish(src, dest):
    # 공개 직전 빈 디렉터리와 경합해도 대체하지 않는다.
    libc = ctypes.CDLL(None, use_errno=True)
    a, b = os.fsencode(src), os.fsencode(dest)
    if sys.platform == "linux":
        rc = libc.renameat2(-100, a, -100, b, 1)  # AT_FDCWD, RENAME_NOREPLACE
    elif sys.platform == "darwin":
        rc = libc.renamex_np(a, b, 4)  # RENAME_EXCL, 합성 시험
    else:
        raise ValueError("PLATFORM")
    if rc:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def install(parent, raw):
    files = decode(raw)
    initial = directory(parent)
    project = parent / "bm-setup"
    if os.path.lexists(project):
        verify(project)
        sync(parent)
        return "UNCHANGED"
    # 중단된 준비 폴더를 삭제하거나 재사용하지 않는다.
    stage = Path(tempfile.mkdtemp(dir=parent, prefix=".bm-stage-"))
    for name, text in files.items():
        path = stage / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as out:
            out.write(text.encode())
            out.flush()
            os.fsync(out.fileno())
    verify(stage)
    for folder in sorted((p for p in stage.rglob("*") if p.is_dir()), reverse=True):
        sync(folder)
    sync(stage)
    check(os.path.samestat(initial, directory(parent)))
    publish(stage, project)
    sync(parent)
    verify(project)
    return "CREATED"


def request(node, manifest):
    import pwd

    check(node == "node02" and sys.platform == "linux" and os.geteuid() != 0
          and socket.gethostname() == node and pwd.getpwuid(os.geteuid()).pw_name == "bluemango"
          and Path("/sys/class/dmi/id/sys_vendor").read_text().strip() == "QEMU"
          and Path("/sys/class/dmi/id/board_name").read_text().strip() == "LAB-BOARD-02"
          and Path("/dev/virtio-ports/org.bmkit.lab").is_char_device()
          and Path("/opt/bm/grant").read_text().strip() == manifest)
    os.umask(0o077)
    raw = sys.stdin.buffer.read(LIMIT + 1)
    decode(raw)
    check(diagnose(PARENT).removesuffix("+STAGED") in ("OK", "MISSING"))
    return raw


def guest(node, manifest):
    try:
        raw = request(node, manifest)
    except (OSError, ValueError, RuntimeError, KeyError):
        print("REFUSED")
        return 2
    result = install(PARENT, raw)
    print(result, REVISION, DIGEST)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        print(diagnose(PARENT))
    else:
        sys.exit(guest(*sys.argv[1:]))
