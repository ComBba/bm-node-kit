"""고정한 전체 공급물 한 벌을 고른다. 이 명령은 패키지나 이미지를 실행하지 않는다."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

from . import validation
from .validation import Invalid, ROOT, require

VERSION = "noble-r9700-v1"
LOCK_SHA256 = "c0ca95adfe848aa7398a70cedeb4d7cf5973f3f707114aa17d44cd5f17eddf0d"
ISO = "ubuntu-24.04.5.1-desktop-amd64.iso"
CODEX = "codex-package-x86_64-unknown-linux-musl.tar.gz"
NODE = "node-v24.22.3-linux-x64.tar.gz"
CD_FINGERPRINT = "843938DF228D22F7B3742BC0D94AA3F0EFE21092"
ARCHIVE_FINGERPRINT = "F6ECB3762474EDA9D21B7022871920D1991BC93C"
TAILSCALE_FINGERPRINT = "2596A99EAAB33821893C0A79458CA832957F5868"
NODE_FINGERPRINT = "5BE8A3F6C8A5C01D106C0AD820B1A390B168D356"
CERT_ID = "https://github.com/openai/codex/.github/workflows/rust-release.yml@refs/tags/rust-v0.180.0"
SOURCES = {
    "archive.ubuntu.com_ubuntu_dists_noble": ARCHIVE_FINGERPRINT,
    "archive.ubuntu.com_ubuntu_dists_noble-updates": ARCHIVE_FINGERPRINT,
    "security.ubuntu.com_ubuntu_dists_noble-security": ARCHIVE_FINGERPRINT,
    "pkgs.tailscale.com_stable_ubuntu_dists_noble": TAILSCALE_FINGERPRINT,
}


def check_blob(root, name, pin):
    """크기, 경로 및 스트림 전체 바이트를 판정한다."""
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts, "PATH")
    file = root / relative
    require(file.resolve() == file and not file.is_symlink(), "PATH")
    require(file.is_file() and stat.S_ISREG(file.stat().st_mode), "FILE")
    with file.open("rb") as stream:
        info = os.fstat(stream.fileno())
        require(info.st_size == pin[0] and info.st_nlink == 1, "SIZE")
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    require(digest == pin[1], "DIGEST")


def verify_set(root, pins):
    for name, pin in pins.items():
        check_blob(root, name, pin)
    for folder in ("apt/debs", "apt/desktop", "apt/tools"):
        present = {p.relative_to(root).as_posix() for p in (root / folder).glob("*.deb")}
        require(present == {n for n in pins if n.startswith(folder + "/")}, "EXTRA_PACKAGE")


def external_root(path):
    require(not path.is_symlink(), "PATH")
    root = path.resolve(strict=True)
    require(root.is_dir() and not any(p.samefile(ROOT) for p in (root, *root.parents)),
            "OUTSIDE_ONLY")
    return root


def select(primary, fallback, verify):
    for path in (primary, fallback):
        if path is None:
            continue
        try:
            root = external_root(path)
            verify(root)
            return root
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            continue
    raise Invalid("NO_VERIFIED_CACHE")


def checksum(body, name, digest):
    rows = [line[:64] for line in body.splitlines() if line[64:] in (" *"+name, "  "+name)]
    require(rows == [digest], "CHECKSUM")


def index_entry(body, name, pin):
    hashes = []
    active = False
    for line in body.splitlines():
        if not line.startswith(" "):
            active = line == "SHA256:"
        elif active:
            parts = line.split()
            if len(parts) == 3 and parts[2] == name:
                hashes.append([int(parts[1]), parts[0]])
    require(hashes == [pin], "INDEX")


def apt_members(indexes, packages):
    """서명된 인덱스에 각 deb의 이름·epoch·버전·아키텍처·크기·해시가 모두 있어야 한다."""
    remaining = set(packages)
    paths = {}
    for index in indexes:
        with index.open(encoding="utf-8") as contents:
            fields = {}
            for line in contents:
                if line.strip():
                    key, sep, value = line.rstrip().partition(": ")
                    if sep and key in {"Package", "Version", "Architecture", "SHA256", "Size", "Filename"}:
                        require(key not in fields, "INDEX_FIELD")
                        fields[key] = value
                    continue
                if fields:
                    require({"Package", "Version", "Architecture", "Size", "SHA256"} <= fields.keys(),
                            "INDEX_FIELD")
                    arch = fields["Architecture"]
                    version = fields["Version"].replace(":", "%3a")
                    name = f"{fields['Package']}_{version}_{arch}.deb"
                    if (arch in ("amd64", "all") and name in remaining
                            and packages[name] == [int(fields["Size"]), fields["SHA256"]]):
                        paths[name] = (index, fields.get("Filename", ""))
                        remaining.remove(name)
                    fields.clear()
    require(not remaining, "PACKAGE_NOT_SIGNED")
    return paths


def signed(keyring, expected, *args):
    with tempfile.TemporaryDirectory() as tmp:
        status = subprocess.run(
            ["gpgv", "--keyring", keyring, "--status-fd", "1", *args],
            env={**os.environ, "GNUPGHOME": tmp}, capture_output=True, check=True, timeout=60)
    # Linux의 다른 상태 줄에는 UTF-8이 아닌 바이트가 올 수 있다.
    prefix = b"[GNUPG:] VALIDSIG "
    valid = [line[len(prefix):].partition(b" ")[0] for line in status.stdout.split(b"\n")
             if line.startswith(prefix)]
    require(valid == [expected.encode("ascii")], "SIGNER")


def verify_apt(cache, pins):
    folder = cache / "apt/index"
    indexes = []
    for prefix, signer in SOURCES.items():
        metadata = folder / (prefix + "_InRelease")
        key = "tailscale.gpg" if signer == TAILSCALE_FINGERPRINT else "ubuntu.gpg"
        signed(folder / key, signer, metadata)
        for index in sorted(folder.glob(prefix + "_*_Packages")):
            logical = index.name[len(prefix)+1:].replace("_", "/")
            pin = pins.get(index.relative_to(cache).as_posix())
            require(pin is not None, "UNEXPECTED_INDEX")
            index_entry(metadata.read_text(), logical, pin)
            indexes.append(index)
    packages = {Path(name).name: pin for name, pin in pins.items() if name.endswith(".deb")}
    return apt_members(indexes, packages)


def verify(root, pins, cosign):
    verify_set(root, pins)
    iso = root / "iso"
    signed(iso / "ubuntu.gpg", CD_FINGERPRINT, iso / "SHA256SUMS.gpg", iso / "SHA256SUMS")
    checksum((iso / "SHA256SUMS").read_text(), ISO, pins["iso/" + ISO][1])
    node = root / "node/v24.22.3"
    signed(node / "release-keys.kbx", NODE_FINGERPRINT, node / "SHASUMS256.txt.sig", node / "SHASUMS256.txt")
    checksum((node / "SHASUMS256.txt").read_text(), NODE, pins["node/v24.22.3/" + NODE][1])
    codex = root / "codex"
    checksum((codex / "codex-package_SHA256SUMS").read_text(), CODEX, pins["codex/" + CODEX][1])
    verify_codex_proof(codex, codex / "codex.sigstore.json", cosign)
    verify_apt(root, pins)


def verify_codex_proof(codex, proof, cosign):
    # 투명성 로그의 체크포인트는 발급 시점에 따라 달라진다. 원본 서명과 신뢰 루트는 고정한다.
    require(proof.is_file() and proof.resolve() == proof and proof.stat().st_nlink == 1
            and proof.stat().st_size <= 128 * 1024, "PROOF")
    subprocess.run([cosign, "verify-blob", "--trusted-root", codex / "trusted_root.json",
                    "--bundle", proof, "--certificate-identity", CERT_ID,
                    "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
                    codex / CODEX], capture_output=True, check=True, timeout=120)


def validate_lock(lock):
    normalized = json.dumps(lock, sort_keys=True, separators=(",", ":")).encode("utf-8")
    require(hashlib.sha256(normalized).hexdigest() == LOCK_SHA256, "LOCK_DIGEST")
    require(set(lock) == {"release", "arch", "base", "files"}, "LOCK")
    require(lock["release"] == VERSION and lock["arch"] == "amd64", "RELEASE")
    require(re.fullmatch(r"ubuntu@sha256:[a-f0-9]{64}", lock["base"]), "BASE")
    pins = lock["files"]
    for name, pin in pins.items():
        require(re.fullmatch(r"(?:iso|apt/(?:debs|desktop|index|tools)|codex|node/v24\.22\.3)/"
                             r"[A-Za-z0-9][A-Za-z0-9%_.+~-]+", name), "PATH")
        require(isinstance(pin, list) and len(pin) == 2 and type(pin[0]) is int
                and pin[0] > 0 and re.fullmatch(r"[a-f0-9]{64}", pin[1]), "PIN")
    mandatory = {
        "iso/" + ISO, "iso/ubuntu.gpg", "iso/SHA256SUMS", "iso/SHA256SUMS.gpg",
        "codex/" + CODEX, "codex/" + CODEX + ".sigstore", "codex/codex-package_SHA256SUMS",
        "codex/trusted_root.json", "node/v24.22.3/" + NODE, "node/v24.22.3/SHASUMS256.txt",
        "node/v24.22.3/SHASUMS256.txt.sig", "node/v24.22.3/release-keys.kbx",
        "apt/index/tailscale.gpg", "apt/index/ubuntu.gpg",
        *("apt/index/" + prefix + "_InRelease" for prefix in SOURCES),
    }
    require(mandatory <= pins.keys(), "MISSING_PIN")
    for package in ("openssh-client", "openssh-server", "openssh-sftp-server", "gpg",
                    "ca-certificates", "tailscale", "git", "python3", "build-essential", "curl"):
        require(sum(n.startswith("apt/debs/" + package + "_") for n in pins) == 1, "PACKAGE")
    return pins


def release_spec(version):
    require(version == VERSION, "RELEASE")
    common = validation.read("common", ROOT / "defaults/common.json")
    lock = validation.load(ROOT / "locks" / (VERSION + ".json"))
    files = validate_lock(lock)
    require(common["release"] == VERSION and common["architecture"] == lock["arch"]
            and common["os"] + "-amd64.iso" == ISO, "RELEASE")
    return files, lock["base"]


def release_files(version):
    return release_spec(version)[0]


def main():
    from .__main__ import Parser
    p = Parser(allow_abbrev=False)
    p.add_argument("--release", required=True)
    p.add_argument("--cache", type=Path, required=True)
    p.add_argument("--fallback", type=Path)
    p.add_argument("--cosign", default="cosign")
    try:
        args = p.parse_args()
        pins = release_files(args.release)
        root = select(args.cache, args.fallback, lambda path: verify(path, pins, args.cosign))
        copy = "primary" if root == args.cache.resolve() else "fallback"
        print(f"PASS {VERSION} {copy} files={len(pins)}")
    except Invalid as exc:
        print(f"공급 중단 [{exc}]", file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        print("공급 중단 [LOCK]", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
