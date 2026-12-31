"""가상 게스트의 전용 도구 경로만 교체한다. 표준 라이브러리만 사용하는 원격 실행부."""

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile


PROFILES = ("installed", "mirror")
VERSIONS = {"node": "v24.22.3", "codex": "codex-cli 0.180.0"}
CODEX_BIN = "046cfe6da4cb02263537141873d63f8a7b457062aabc4a47d99a08c37ccec51b"
NODE_BIN = "a7ec1b37e6ff9d187e4198c5b6df9a4eb1c74dd31804fb3bac55cc4ceca1ac01"
NODE_SIZE = 126891984
NODE_ARCHIVE = "061ec3e3062115705b56b51fa9cc330ab50d34b6969387d4e4b1a50c6809acc2"
NODE_PATH = Path("/opt/bm/node/bin/node")
CODEX_PATH = Path("/opt/bm/codex/bin/codex")
MIRROR = Path("/opt/bm/kit/node/v24.22.3/node-v24.22.3-linux-x64.tar.gz")


REASONS = {"QUEUE", "STALE", "PENDING", "JOURNAL", "DIGEST", "VERSION", "LAB_ONLY",
           "TOOLS", "FOREIGN", "FILE", "FOLDER", "PROBE", "REMOTE_TIMEOUT", "BUSY"}


def failure(error):
    result = {"failed": True}
    if isinstance(error, BlockingIOError):
        result["reason"] = "BUSY"
    elif type(error) is ValueError and str(error) in REASONS:
        result["reason"] = str(error)
    return result


def check(ok, code):
    if not ok:
        raise ValueError(code)


def plain(path):
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.resolve() == path, "FILE")
    return info


def directory(path):
    check(path.is_dir() and path.resolve() == path and path.stat().st_uid == os.geteuid(), "FOLDER")


def digest(file, expected):
    plain(file)
    with file.open("rb") as data:
        check(hashlib.file_digest(data, "sha256").hexdigest() == expected, "DIGEST")


def restore_node(output):
    digest(MIRROR, NODE_ARCHIVE)
    with tarfile.open(MIRROR, "r:gz") as bundle:
        member = bundle.getmember("node-v24.22.3-linux-x64/bin/node")
        check(member.isreg() and member.size == NODE_SIZE, "MEMBER")
        with bundle.extractfile(member) as source, \
             os.fdopen(os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700), "wb") as out:
            shutil.copyfileobj(source, out)
            out.flush()
            os.fsync(out.fileno())


def ensure_tools(root, profile):
    check(profile in PROFILES, "PROFILE")
    directory(root)
    target = root / profile
    check(not target.is_symlink(), "TOOLS")
    if not target.exists():
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            stage = Path(tmp) / "tools"
            stage.mkdir()
            (stage / "codex").symlink_to(CODEX_PATH)
            if profile == "mirror":
                restore_node(stage / "node")
            else:
                (stage / "node").symlink_to(NODE_PATH)
            verify_tools(stage, profile)
            stage.rename(target)
    else:
        verify_tools(target, profile)


def verify_tools(folder, profile):
    directory(folder)
    bin_node, bin_codex = folder / "node", folder / "codex"
    check(set(folder.iterdir()) == {bin_node, bin_codex}
          and bin_codex.is_symlink() and bin_codex.readlink() == CODEX_PATH, "TOOLS")
    digest(CODEX_PATH, CODEX_BIN)
    if profile == "installed":
        check(bin_node.is_symlink() and bin_node.readlink() == NODE_PATH, "TOOLS")
        digest(NODE_PATH, NODE_BIN)
    else:
        digest(bin_node, NODE_BIN)
    for path in (bin_node, bin_codex):
        value = subprocess.check_output([path, "--version"], stderr=subprocess.PIPE, timeout=60)
        check(value.strip() == VERSIONS[path.name].encode(), "VERSION")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def persist(path, manifest, state):
    directory(path.parent)
    if path.exists() or path.is_symlink():
        plain(path)
    raw = json.dumps({"manifest": manifest, "state": state}, sort_keys=True).encode()
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp, path)
        sync_dir(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


def load(path, manifest):
    check(plain(path).st_size <= 4096, "SIZE")
    raw = path.read_bytes()
    data = json.loads(raw)
    check(isinstance(data, dict) and set(data) == {"state", "manifest"}
          and data["manifest"] == manifest and json.dumps(data, sort_keys=True).encode() == raw,
          "SCOPE")
    return data["state"]


def validate(state):
    check(isinstance(state, dict) and set(state) == {"current", "previous"}
          and all(v in (*PROFILES, None) for v in state.values())
          and (state["previous"] is None or state["current"] in PROFILES
               and state["current"] != state["previous"]), "STATE")
    return state


def pointer(root):
    active = root / "active"
    if not active.is_symlink():
        check(not active.exists(), "FOREIGN")
        return None
    name = os.readlink(active)
    check(name in PROFILES, "LINK")
    directory(root / name)
    return name


def inspect(root, manifest):
    check(re.fullmatch("[a-f0-9]{64}", manifest) and root.resolve() == root, "SCOPE")
    if not root.exists():
        return {"current": None, "previous": None}
    directory(root)
    pending = root / "pending.json"
    check(not pending.exists() and not pending.is_symlink(), "PENDING")
    state = validate(load(root / "state.json", manifest))
    check(pointer(root) == state["current"], "FOREIGN")
    return state


def switch(root, target):
    old = pointer(root)
    if old == target:
        return
    if target is None:
        (root / "active").unlink()
    else:
        check(target in PROFILES, "PROFILE")
        directory(root / target)
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            link = Path(tmp) / "active"
            link.symlink_to(target)
            os.replace(link, root / "active")
    sync_dir(root)


def recover(root, manifest, *, rollback_from=None):
    pending = root / "pending.json"
    if not pending.exists() and not pending.is_symlink():
        return
    journal = load(pending, manifest)
    check(isinstance(journal, dict) and set(journal) == {"old", "new"}, "JOURNAL")
    old, new = validate(journal["old"]), validate(journal["new"])
    if rollback_from is not None:
        check(old == validate(rollback_from) and new["current"] == old["previous"], "JOURNAL")
    state = validate(load(root / "state.json", manifest))
    check(new["current"] in PROFILES and new["current"] != old["current"]
          and new["previous"] == old["current"] and state in (old, new)
          and pointer(root) in (old["current"], new["current"]), "JOURNAL")
    if state["current"] is not None:
        verify_tools(root / state["current"], state["current"])
    switch(root, state["current"])
    pending.unlink()
    sync_dir(root)


@contextmanager
def exclusive(root):
    directory(root)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def drained(root):
    jobs = root / "jobs"
    directory(jobs)
    check(not any(jobs.iterdir()) and not (root / "accepting").exists()
          and not (root / "accepting").is_symlink(), "QUEUE")


def precheck(root, manifest, profile):
    check(profile in PROFILES, "PROFILE")

    def sources():
        digest(CODEX_PATH, CODEX_BIN)
        if profile == "installed":
            digest(NODE_PATH, NODE_BIN)
        else:
            digest(MIRROR, NODE_ARCHIVE)

    if not root.exists():
        state = inspect(root, manifest)
        sources()
        check(not root.exists() and not root.is_symlink(), "STALE")
        return state
    with exclusive(root):
        drained(root)
        state = inspect(root, manifest)
        current = state["current"]
        if current is not None:
            verify_tools(root / current, current)
        if profile != current:
            target = root / profile
            if target.exists() or target.is_symlink():
                verify_tools(target, profile)
            else:
                sources()
        drained(root)
        check(state == inspect(root, manifest), "STALE")
        return state


def change(root, manifest, mode, profile, before, approve):
    validate(before)
    check(mode in ("apply", "rollback") and root.resolve() == root
          and re.fullmatch("[a-f0-9]{64}", manifest), "REQUEST")
    if mode == "rollback":
        check(profile is None, "PROFILE")
        profile = before["previous"]
    check(profile in PROFILES, "PROFILE")
    if not root.exists():
        check(before == inspect(root, manifest), "STALE")
        with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
            stage = Path(tmp) / "root"
            stage.mkdir(mode=0o700)
            (stage / "jobs").mkdir()
            persist(stage / "state.json", manifest, before)
            stage.rename(root)
            sync_dir(root.parent)
    with exclusive(root):
        def ready():
            # 계획 조회 뒤 새로 생긴 미완료 기록은 명시적 복구에서만 처리한다.
            drained(root)
            check(inspect(root, manifest) == before, "STALE")

        ready()
        if mode == "rollback":
            directory(root / profile)

        def verify_fallback():
            current = before["current"]
            if mode == "apply" and current is not None and current != profile:
                verify_tools(root / current, current)

        verify_fallback()
        ensure_tools(root, profile)
        # 아카이브 검사나 복사 중에 작업이 들어왔으면 활성 링크를 건드리지 않는다.
        ready()

        def confirm():
            check(approve(profile) is True, "PROBE")
            check(pointer(root) == profile, "FOREIGN")
            verify_tools(root / profile, profile)
            verify_fallback()
            drained(root)
            check(load(root / "state.json", manifest) == before, "STALE")

        if profile == before["current"]:
            confirm()
            return inspect(root, manifest)
        after = {"current": profile, "previous": before["current"]}
        journal = {"old": before, "new": after}
        pending = root / "pending.json"
        persist(pending, manifest, journal)
        try:
            switch(root, profile)
            confirm()
            check(load(pending, manifest) == journal, "JOURNAL")
            persist(root / "state.json", manifest, after)
        finally:
            check(load(pending, manifest) == journal, "JOURNAL")
            recover(root, manifest)
        return after


def guest_home(request):
    import pwd
    import socket

    check(isinstance(request, dict)
          and set(request) == {"command", "manifest", "node", "runtime", "before"}, "REQUEST")
    node, manifest = request["node"], request["manifest"]
    check(node in ("node01", "node02") and re.fullmatch("[a-f0-9]{64}", manifest), "REQUEST")
    check(sys.platform == "linux" and os.geteuid() != 0 and socket.gethostname() == node
          and pwd.getpwuid(os.geteuid()).pw_name == "bluemango", "LAB_ONLY")
    check(Path("/sys/class/dmi/id/sys_vendor").read_text().strip() == "QEMU"
          and Path("/sys/class/dmi/id/board_name").read_text().strip() == "LAB-BOARD-" + node[-2:]
          and Path("/dev/virtio-ports/org.bmkit.lab").is_char_device()
          and Path("/opt/bm/grant").read_text().strip() == manifest, "LAB_ONLY")
    home = Path.home()
    directory(home)
    check(home == Path("/home/bluemango"), "LAB_ONLY")
    return home / ".bmkit-lab"


def read_message(fd, limit):
    import select
    import time

    # 양쪽 모두 한 번에 한 줄만 보낸 뒤 상대 응답을 기다린다.
    # 첫 바이트가 와도 다음 조각이나 개행을 무기한 기다리지 않는다.
    deadline = time.monotonic() + 240
    data = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        check(remaining > 0 and select.select([fd], [], [], remaining)[0], "REMOTE_TIMEOUT")
        part = os.read(fd, limit + 1 - len(data))
        check(part and len(data) + len(part) <= limit, "REMOTE")
        data.extend(part)
        if b"\n" in part:
            check(part.endswith(b"\n") and part.count(b"\n") == 1, "REMOTE")
            return bytes(data)
        check(len(data) < limit, "REMOTE")


def read_packet(fd):
    def unique(pairs):
        data = dict(pairs)
        check(len(data) == len(pairs), "DUPLICATE")
        return data

    return json.loads(read_message(fd, 4096).decode("utf-8"), object_pairs_hook=unique)


def follow_up(profile):
    print(json.dumps({"verify": profile}), flush=True)
    return read_message(sys.stdin.fileno(), 32) == b"COMMIT\n"


def execute(request):
    root = guest_home(request)
    manifest = request["manifest"]
    command = request["command"]
    pending = root / "pending.json"
    if command in ("plan", "prepare"):
        if pending.exists():
            return {"pending": True}
        if command == "prepare":
            check(request["before"] is None, "REQUEST")
            return {"state": precheck(root, manifest, request["runtime"])}
        return {"state": inspect(root, manifest)}
    if command == "check":
        profile = request["runtime"]
        with exclusive(root):
            state = inspect(root, manifest)
            check(request["before"] is None and profile in PROFILES
                  and state["current"] == profile, "PROFILE")
            verify_tools(root / profile, profile)
            return {"state": state}
    if command == "recover":
        with exclusive(root):
            check(pending.exists(), "NO_PENDING")
            drained(root)
            recover(root, manifest, rollback_from=request.get("before"))
            return {"state": inspect(root, manifest)}
    state = change(root, manifest, command, request["runtime"], request["before"], follow_up)
    return {"state": state}


if __name__ == "__main__":
    try:
        request = read_packet(sys.stdin.fileno())
        print(json.dumps(execute(request)), flush=True)
    except Exception as error:
        print(json.dumps(failure(error), separators=(",", ":")), flush=True)
        raise SystemExit(2)
