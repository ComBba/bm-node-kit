"""폐기할 새 linux/amd64 컨테이너에 서명과 고정 해시를 검증한 파일만 전달한다."""

from contextlib import contextmanager
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from .disposable import LABEL, imported, reservation
from .supply import CODEX, ISO, NODE, ROOT, check_blob, release_spec, select, verify
from .validation import require

ARCHIVE = "codex/" + CODEX
RUNTIME = "node/v24.22.3/" + NODE


# 원본 Ubuntu Desktop 최소 설치본의 패키지 상태에서 --no-remove로 확인한다.
DESKTOP = frozenset("""
binutils binutils-common binutils-x86-64-linux-gnu build-essential bzip2 cpp-13
cpp-13-x86-64-linux-gnu curl dpkg-dev g++ g++-13 g++-13-x86-64-linux-gnu
g++-x86-64-linux-gnu gcc gcc-13 gcc-13-base gcc-13-x86-64-linux-gnu gcc-14-base
gcc-x86-64-linux-gnu git git-man libasan8 libatomic1 libbinutils libc-bin libc-dev-bin
libc6 libc6-dbg libc6-dev libcc1-0 libcrypt-dev libctf-nobfd0 libctf0 libcurl4t64
libdpkg-perl liberror-perl libgcc-13-dev libgcc-s1 libgomp1 libgprofng0 libhwasan0
libitm1 liblsan0 libquadmath0 libsframe1 libstdc++-13-dev libstdc++6 libtsan2 libubsan1
linux-libc-dev lto-disabled-list make openssh-client openssh-server openssh-sftp-server
rpcsvc-proto tailscale
""".split())


def inputs(pins, *, desktop=False):
    if desktop:
        selected = {name: Path(name).name.split("_", 1)[0] for name in pins
                    if name.startswith(("apt/debs/", "apt/desktop/"))}
        packages = [name for name, package in selected.items() if package in DESKTOP]
        require(len(packages) == len(DESKTOP) and set(selected.values()) >= DESKTOP,
                "DESKTOP_PACKAGES")
        return {k: pins[k] for k in (*packages, ARCHIVE, RUNTIME)}
    files = {name: pin for name, pin in pins.items()
             if name in (ARCHIVE, RUNTIME) or name.startswith("apt/debs/")}
    require({ARCHIVE, RUNTIME} <= files.keys() and len(files) > 2, "OFFLINE_INPUTS")
    return files


def stage(source, dest, pins, *, desktop=False):
    manifest = []
    for name, (_, digest) in sorted(inputs(pins, desktop=desktop).items()):
        relative = name.replace("apt/desktop/", "apt/debs/")
        target = dest / relative
        target.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(source / name, target)
        manifest.append(f"{digest}  {relative}\n")
    (dest / "files.sha256").write_text("".join(manifest))


def container(folder, image):
    command = ["docker", "run", "--rm", "--pull=never", "--platform=linux/amd64", "--network=none",
               "--cpus=2", "--memory=2g", "--pids-limit=384"]
    if folder is None:
        return command + ["--user=65534:65534", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                          "--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=384m,mode=1777",
                          "-i", image]
    return command + ["--mount", f"type=bind,source={folder},target=/cache,readonly", image]


def run_isolated(folder, image, arguments, *, stdin=None, stdout=None, timeout=1200):
    require((folder is None) == (stdin is not None), "SOURCE")
    with reservation("container") as owner, tempfile.TemporaryDirectory() as tmp:
        command = container(folder, image)
        cidfile = Path(tmp) / "cid"
        command[-1:-1] = ["--name", "bmkit-" + owner.identity, "--label",
                          LABEL + owner.identity, "--cidfile", cidfile]
        try:
            subprocess.run(command + arguments, check=True, timeout=timeout, stdin=stdin,
                           stdout=stdout, stderr=subprocess.PIPE if folder is None else None)
        finally:
            if cidfile.is_file():
                owner.identifier = cidfile.read_text().strip() or None


MINIMAL = [2238521344, "bfd64f8fa8ba45b7b5435940a1aaaccc493b04626e487dd41b390f9a9e3850fd"]
UNPACK = """
set -euo pipefail
cd /cache
sha256sum --quiet -c tools.sha256
for p in *.deb; do dpkg-deb -x "$p" /tmp/tools; done
export LD_LIBRARY_PATH=/tmp/tools/usr/lib/x86_64-linux-gnu:/tmp/tools/lib/x86_64-linux-gnu
/tmp/tools/usr/bin/unsquashfs -processors 2 -no-progress -no-xattrs -d /tmp/base minimal.squashfs >&2
test -s /tmp/base/var/lib/dpkg/status
tar --numeric-owner -C /tmp/base -cf - .
"""


@contextmanager
def test_image(source, pins, base, folder, desktop):
    if not desktop:
        yield base
        return
    require(shutil.disk_usage(folder.parent).free > 12 * 1024**3, "SPACE")
    folder.mkdir()
    subprocess.run(["xorriso", "-osirrox", "on", "-indev", source / "iso" / ISO,
                    "-extract", "/casper/minimal.squashfs", folder / "minimal.squashfs"],
                   capture_output=True, check=True, timeout=600)
    check_blob(folder, "minimal.squashfs", MINIMAL)
    manifest = []
    for package in ("squashfs-tools", "liblzo2-2"):
        names = [n for n in pins if n.startswith("apt/tools/" + package + "_")]
        require(len(names) == 1, "TOOLS")
        name = names[0]
        dest = folder / Path(name).name
        shutil.copyfile(source / name, dest)
        manifest.append(f"{pins[name][1]}  {dest.name}\n")
    (folder / "tools.sha256").write_text("".join(manifest))
    # 추출이 완전히 끝나기 전에는 Docker로 가져오지 않는다.
    with tempfile.TemporaryFile(dir=folder.parent) as archive:
        run_isolated(folder, base, ["bash", "-ec", UNPACK], stdout=archive)
        archive.seek(0)
        with imported(archive) as created:
            yield created


def smoke(cache, fallback, release, cosign, desktop=False):
    pins, base = release_spec(release)
    source = select(cache, fallback, lambda root: verify(root, pins, cosign))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        payload = root / "payload"
        payload.mkdir()
        stage(source, payload, pins, desktop=desktop)
        shutil.copyfile(ROOT / "builder" / "offline.sh", payload / "offline.sh")
        with test_image(source, pins, base, root / "desktop", desktop) as image:
            mode = "desktop" if desktop else "base"
            run_isolated(payload, image, ["bash", "/cache/offline.sh", mode])


def main():
    from .__main__ import Parser
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--release", required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--fallback", type=Path)
    parser.add_argument("--cosign", default="cosign")
    parser.add_argument("--desktop", action="store_true")
    try:
        smoke(**vars(parser.parse_args()))
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError):
        print("격리 설치 중단 [OFFLINE]", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
