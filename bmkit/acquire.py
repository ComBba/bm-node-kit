"""공식 공급처에서 잠금 목록과 일치하는 누락 파일만 새로 받는다."""

import lzma
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from .supply import (
    CODEX, ISO, NODE, SOURCES, TAILSCALE_FINGERPRINT, check_blob, external_root,
    release_files, verify, verify_apt, verify_codex_proof,
)
from .validation import require

SNAPSHOT = "https://snapshot.ubuntu.com/ubuntu/20261230T140000Z/"
TAILSCALE = "https://pkgs.tailscale.com/stable/ubuntu/"
CODEX_ORIGIN = "https://github.com/openai/codex/releases/download/rust-v0.180.0/"
ISO_ORIGIN = "https://releases.ubuntu.com/24.04.5/"
NODE_ORIGIN = "https://nodejs.org/dist/v24.22.3/"
UBUNTU_KEYRING = "https://archive.ubuntu.com/ubuntu/project/ubuntu-archive-keyring.gpg"
NODE_KEYS = ("https://raw.githubusercontent.com/nodejs/release-keys/"
             "aa9c60e03ede6da1e133786ee621a6083b3a5e71/gpg/pubring.kbx")


def commit_verified(root, name, check, produce):
    """검증 전 파일은 최종 이름을 얻지 못한다. 경쟁 시 기존 파일을 보존한다."""
    dest = root / name
    require(not Path(name).is_absolute() and ".." not in Path(name).parts
            and dest.resolve() == dest and not dest.is_symlink(), "PATH")
    if dest.exists():
        check(dest)
        return
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        temp = Path(tmp) / "pending"
        produce(temp)
        check(temp)
        os.link(temp, dest)


def materialize(root, name, pin, produce):
    commit_verified(root, name, lambda file: check_blob(file.parent, file.name, pin), produce)


def download(url, dest, limit):
    require(url.startswith("https://"), "HTTPS")
    subprocess.run(["curl", "-q", "--proto", "=https", "--proto-redir", "=https",
                    "--fail", "--silent", "--location", "--retry", "2", "--max-filesize",
                    str(limit), "--connect-timeout", "20", "--max-time", "5400",
                    "--speed-limit", "8192", "--speed-time", "90", "-o", dest, url],
                   check=True, capture_output=True)


def decompress(packed, dest, limit):
    with lzma.open(packed, "rb") as stream, dest.open("xb") as output:
        while chunk := stream.read(1024 * 1024):
            limit -= len(chunk)
            require(limit >= 0, "INDEX_SIZE")
            output.write(chunk)


def package_url(prefix, filename):
    require(prefix in SOURCES and ".." not in filename and
            re.fullmatch(r"pool/[a-zA-Z0-9+_.~/:-]+\.deb", filename), "PACKAGE_URL")
    return (TAILSCALE if SOURCES[prefix] == TAILSCALE_FINGERPRINT else SNAPSHOT) + filename


def acquire(cache, release, cosign):
    pins = release_files(release)
    root = external_root(cache)

    def fetch(name, url):
        pin = pins[name]
        materialize(root, name, pin, lambda temp: download(url, temp, pin[0]))

    for name in ("SHA256SUMS", "SHA256SUMS.gpg", ISO):
        fetch("iso/" + name, ISO_ORIGIN + name)
    fetch("iso/ubuntu.gpg", UBUNTU_KEYRING)
    fetch("node/v24.22.3/release-keys.kbx", NODE_KEYS)
    for name in ("SHASUMS256.txt", "SHASUMS256.txt.sig", NODE):
        fetch("node/v24.22.3/" + name, NODE_ORIGIN + name)
    for name in ("codex-package_SHA256SUMS", CODEX + ".sigstore", CODEX):
        fetch("codex/" + name, CODEX_ORIGIN + name)
    trust = "codex/trusted_root.json"
    fetch(trust, "https://tuf-repo-cdn.sigstore.dev/targets/" + pins[trust][1] + ".trusted_root.json")

    def convert(temp):
        subprocess.run([cosign, "bundle", "create", "--artifact", root / "codex" / CODEX,
                        "--bundle", root / "codex" / (CODEX + ".sigstore"), "--out", temp],
                       check=True, capture_output=True, timeout=180)

    bundle = "codex/codex.sigstore.json"
    commit_verified(root, bundle,
                    lambda file: verify_codex_proof(root / "codex", file, cosign), convert)
    fetch("apt/index/ubuntu.gpg", UBUNTU_KEYRING)
    fetch("apt/index/tailscale.gpg", TAILSCALE + "noble.noarmor.gpg")
    for prefix, signer in SOURCES.items():
        vendor = signer == TAILSCALE_FINGERPRINT
        base = (TAILSCALE if vendor else SNAPSHOT) + "dists/" + prefix.rsplit("_", 1)[1] + "/"
        key = "apt/index/" + prefix + "_"
        fetch(key + "InRelease", base + "InRelease")
        for name, pin in pins.items():
            if name.startswith(key) and name.endswith("_Packages"):
                url = base + name[len(key):].replace("_", "/")
                if vendor:
                    fetch(name, url)
                else:
                    def unpack(temp, url=url, size=pin[0]):
                        packed = temp.with_suffix(".xz")
                        download(url + ".xz", packed, size + 1024 * 1024)
                        decompress(packed, temp, size)
                    materialize(root, name, pin, unpack)

    locations = verify_apt(root, pins)
    for name in pins:
        if name.endswith(".deb"):
            index, filename = locations[Path(name).name]
            prefix = next(p for p in SOURCES if index.name.startswith(p + "_"))
            fetch(name, package_url(prefix, filename))
    verify(root, pins, cosign)
    print(f"PASS {release} files={len(pins)}")


def main():
    from .__main__ import Parser
    args = Parser(allow_abbrev=False)
    args.add_argument("--cache", type=Path, required=True)
    args.add_argument("--release", required=True)
    args.add_argument("--cosign", default="cosign")
    os.umask(0o077)
    try:
        acquire(**vars(args.parse_args()))
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError, lzma.LZMAError):
        print("공급 중단 [ACQUIRE] 기존 파일을 보존했습니다.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
