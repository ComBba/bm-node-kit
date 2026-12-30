"""폐기용 VM의 첫 부팅 이후 루프백으로만 연결한다. 실제 호스트는 받지 않는다."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile

from .lab import boot_order, confirm_metadata, preflight, verify_pregrant
from .offline import inputs
from .supply import external_root, release_files
from .validation import Invalid, load, require

HOST = "127.0.0.1"
DEST = "bmlab@" + HOST


def serial_id(log):
    matches = re.findall(rb"(?m)^BM_HOST_ID (SHA256:[a-zA-Z0-9+/]{43})\r?$", log)
    require(len(matches) == 1, "SERIAL_ID")
    return matches[0].decode("ascii")


def trust(folder, port, data, expected):
    # 일부 OpenSSH는 서버 주석도 표준 출력으로 보낸다. 키 한 줄만 신뢰 파일에 남긴다.
    lines = [line for line in data.splitlines() if not line.startswith(b"# ")]
    require(len(lines) == 1, "HOST_KEY")
    data = lines[0] + b"\n"
    row = data.split()
    require(len(row) == 3 and row[0] == f"[{HOST}]:{port}".encode()
            and row[1] == b"ssh-ed25519", "HOST_KEY")
    try:
        public = base64.b64decode(row[2], validate=True)
    except ValueError as exc:
        raise Invalid("HOST_KEY") from exc
    digest = base64.b64encode(hashlib.sha256(public).digest()).decode().rstrip("=")
    require(expected == "SHA256:" + digest, "HOST_ID")
    path = folder / "known_hosts"
    if path.exists():
        require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1
                and path.read_bytes() == data, "HOST_CHANGED")
    else:
        with path.open("xb") as file:
            file.write(data)


def options(folder, port):
    require(type(port) is int and 1024 <= port <= 65535, "PORT")
    require(folder.is_absolute() and not re.search(r'[\x00-\x1f\x7f"\\%$]', str(folder)), "SSH_PATH")
    settings = ["BatchMode=yes", "StrictHostKeyChecking=yes", "ControlMaster=no",
                "ControlPath=none", "IdentityAgent=none", "ForwardAgent=no", "IdentitiesOnly=yes",
                "PreferredAuthentications=publickey", "ConnectTimeout=10", "UpdateHostKeys=no",
                "GlobalKnownHostsFile=/dev/null", 'UserKnownHostsFile="' + str(folder / "known_hosts") + '"',
                "HostKeyAlgorithms=ssh-ed25519", f"Port={port}"]
    return ["-F", "/dev/null", "-i", str(folder.parent / "lab-key"),
            *(word for option in settings for word in ("-o", option))]


def packages(pins):
    result = {}
    for name in inputs(pins, desktop=True):
        if not name.endswith(".deb"):
            continue
        package, version, arch = Path(name).stem.split("_")
        result[package] = (version.replace("%3a", ":"), arch)
    return result


def assert_packages(output, expected):
    rows = [line.split() for line in output.splitlines()]
    require(len(rows) == len(expected) and all(len(r) == 4 for r in rows), "PACKAGE_COUNT")
    require({r[0]: tuple(r[1:]) for r in rows}
            == {name: (*pair, "installed") for name, pair in expected.items()}, "PACKAGE_STATE")


def no_removals(output):
    require(re.fullmatch(r"\d+ upgraded, \d+ newly installed, 0 to remove and \d+ not upgraded\.",
                         output), "REMOVAL")


def client_identity(root, manifest):
    private = root / "lab-key"
    public = root / "lab-key.pub"
    cert = root / "lab-key-cert.pub"
    info = private.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not info.st_mode & 0o077
            and info.st_uid == os.getuid() and 0 < info.st_size < 4096, "KEY")
    require(not cert.exists() and not cert.is_symlink() and public.is_file()
            and not public.is_symlink() and public.stat().st_nlink == 1
            and 0 < public.stat().st_size < 1024, "KEY")
    data = public.read_bytes()
    require(hashlib.sha256(data).hexdigest() == manifest["files"]["bm/lab-key.pub"]
            and len(data.splitlines()) == 1 and data.split()[:1] == [b"ssh-ed25519"]
            and len(data.split()) == 3, "KEY")
    result = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", private],
                            stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=10)
    require(result.stdout.split()[:2] == data.split()[:2], "KEY_PAIR")


def evidence(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
            and 0 < info.st_size <= limit and path.resolve() == path, "PROVENANCE")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as file:
        current = os.fstat(file.fileno())
        require(os.path.samestat(info, current) and current.st_nlink == 1, "PROVENANCE")
        data = file.read(limit + 1)
        require(len(data) == info.st_size, "PROVENANCE")
        return data


def connect(prepared, node, release, sha256):
    root = external_root(prepared)
    record = load(root / "receipt.json", outside=True)
    preflight(root, record, node, release, sha256)
    manifest = confirm_metadata(root, record)
    folder = root / "run-install"
    require(folder.resolve() == folder and folder.is_dir()
            and evidence(folder / "spent", 65) == (record["manifest"] + "\n").encode("ascii"),
            "PROVENANCE")
    verify_pregrant(folder)
    log = evidence(folder / "install.log", 16*1024**2)
    boot_order(log)
    client_identity(root, manifest)
    fingerprint = serial_id(log)
    value = evidence(folder / "port", 6)
    require(re.fullmatch(rb"[1-9][0-9]{3,4}\n", value), "PORT")
    return authenticate(folder, int(value), fingerprint)


def authenticate(folder, port, fingerprint):
    config = options(folder, port)
    key = subprocess.run(["ssh-keyscan", "-T", "10", "-p", str(port), "-t", "ed25519", HOST],
                         capture_output=True, check=True, timeout=20)
    trust(folder, port, key.stdout, fingerprint)
    return config


def session(config, command, timeout=90):
    process = subprocess.run(["ssh", *config, "-T", DEST, command], capture_output=True,
                             timeout=timeout, check=True)
    return process.stdout.decode().strip()


def roundtrip(config):
    folder = ".bm-transfer-" + secrets.token_hex(12)
    with tempfile.TemporaryDirectory() as tmp:
        sent = Path(tmp) / "input"
        sent.write_bytes(os.urandom(16384))
        batch = (f"mkdir {folder}\ncd {folder}\nput input payload\nget payload output\n"
                 f"rm payload\ncd ..\nrmdir {folder}\n")
        subprocess.run(["sftp", *config, "-b", "-", DEST], cwd=tmp, input=batch.encode(),
                       check=True, timeout=90, capture_output=True)
        require(sent.read_bytes() == (Path(tmp) / "output").read_bytes(), "SFTP")


def request_poweroff(prepared):
    folder = external_root(prepared) / "run-install"
    spent = folder / "spent"
    require(folder.resolve() == folder and spent.is_file() and not spent.is_symlink()
            and spent.stat().st_nlink == 1, "PROVENANCE")
    value = spent.read_bytes()
    require(re.fullmatch(rb"[0-9a-f]{64}\n", value), "PROVENANCE")
    with (folder / "poweroff").open("xb") as out:
        out.write(value)


def verify_guest(prepared, node, release, sha256, poweroff=False):
    args = connect(prepared, node, release, sha256)
    require(session(args, "hostname") == node, "HOSTNAME")
    require(session(args, "id -un") == "bmlab", "ACCOUNT")
    require(session(args, "codex --version") == "codex-cli 0.180.0", "CODEX")
    require(session(args, "/opt/bm/node/bin/node --version") == "v24.22.3", "NODE")
    require(session(args, "systemctl is-active ssh.service") == "active", "SSH")
    require(session(args, "systemctl is-enabled ssh.service") == "enabled", "SSH")
    require(session(args, "systemctl is-active bm-firstboot.service") == "active", "FIRSTBOOT")
    require(session(args, "uname -r") == "7.0.0-31-generic", "KERNEL")
    require(session(args, "findmnt -n -o SOURCE /") == "/dev/nvme0n1p2", "ROOT")
    require(session(args, "dpkg-query -W -f='${db:Status-Status}' language-pack-en") == "installed",
            "LANGUAGE")
    require(session(args, "grep -c '^LANG=.*en_US.UTF-8' /etc/default/locale") == "1", "LOCALE")
    require(session(args, "dpkg-query -W language-pack-de >/dev/null 2>&1 && echo present || echo absent")
            == "absent", "LANGUAGE_LAYER")
    no_removals(session(args, "grep ' newly installed, ' /var/log/bm-apt.log"))
    expected = packages(release_files(release))
    query = shlex.join(["dpkg-query", "-W", "-f=${Package} ${Version} ${Architecture} ${db:Status-Status}\\n",
                        *sorted(expected)])
    assert_packages(session(args, query), expected)
    roundtrip(args)
    if poweroff:
        session(args, "sync")
        request_poweroff(prepared)
    print(json.dumps({"node": node, "packages": len(expected), "kernel": "7.0.0-31-generic",
                      "language_pack_en": True, "host_id": "PASS", "ssh": "PASS", "sftp": "PASS",
                      "codex": "0.180.0", "nodejs": "24.22.3", "physical": False}, sort_keys=True))


def main():
    from .__main__ import Parser
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--prepared", type=Path, required=True)
    parser.add_argument("--node", required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--poweroff", action="store_true")
    try:
        verify_guest(**vars(parser.parse_args()))
    except Invalid as exc:
        print(f"VM 검사 중단 [{exc}]", file=sys.stderr)
        return 2
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.SubprocessError):
        print("VM 검사 중단 [GUEST]", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
