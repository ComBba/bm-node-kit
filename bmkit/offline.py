"""폐기할 새 linux/amd64 컨테이너에 서명과 고정 해시를 검증한 파일만 전달한다."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from .supply import CODEX, NODE, ROOT, release_spec, select, verify
from .validation import require

ARCHIVE = "codex/" + CODEX
RUNTIME = "node/v24.22.3/" + NODE


def inputs(pins):
    files = {name: pin for name, pin in pins.items()
             if name in (ARCHIVE, RUNTIME) or name.startswith("apt/debs/")}
    require({ARCHIVE, RUNTIME} <= files.keys() and len(files) > 2, "OFFLINE_INPUTS")
    return files


def stage(source, dest, pins):
    manifest = []
    for name, (_, digest) in sorted(inputs(pins).items()):
        target = dest / name
        target.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(source / name, target)
        manifest.append(f"{digest}  {name}\n")
    (dest / "files.sha256").write_text("".join(manifest))


def smoke(cache, fallback, release, cosign):
    pins, image = release_spec(release)
    source = select(cache, fallback, lambda root: verify(root, pins, cosign))
    with tempfile.TemporaryDirectory() as tmp:
        payload = Path(tmp).resolve()
        stage(source, payload, pins)
        shutil.copyfile(ROOT / "builder" / "offline.sh", payload / "offline.sh")
        subprocess.run([
            "docker", "run", "--rm", "--pull=never", "--platform=linux/amd64", "--network=none",
            "--cpus=2", "--memory=2g", "--pids-limit=384",
            "--mount", f"type=bind,source={payload},target=/cache,readonly",
            image, "bash", "/cache/offline.sh",
        ], check=True, timeout=1200)


def main():
    from .__main__ import Parser
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--release", required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--fallback", type=Path)
    parser.add_argument("--cosign", default="cosign")
    try:
        smoke(**vars(parser.parse_args()))
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError):
        print("격리 설치 중단 [OFFLINE]", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
