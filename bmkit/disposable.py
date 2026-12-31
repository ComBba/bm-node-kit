"""격리 시험마다 발급한 라벨과 전체 ID를 모두 확인한 리소스만 제거한다."""

from contextlib import contextmanager
from dataclasses import dataclass
import re
import secrets
import subprocess
import sys
import time

from .validation import require

LABEL = "bmkit.disposable="
IDENTIFIER = {"container": r"[0-9a-f]{64}", "image": r"sha256:[0-9a-f]{64}"}


def matches(kind, identity):
    require(kind in IDENTIFIER and re.fullmatch("[a-f0-9]{32}", identity), "RESOURCE")
    result = subprocess.check_output(
        ["docker", kind, "ls", "--all", "--quiet", "--no-trunc",
         "--filter", "label=" + LABEL + identity], timeout=30, stderr=subprocess.PIPE)
    return sorted(set(result.decode("ascii").splitlines()))


def cleanup(kind, identity, known, *, delayed=False):
    def hint():
        print(f"격리 자원 재확인 요청  docker {kind} ls --all --no-trunc"
              f" --filter label={LABEL}{identity}", file=sys.stderr)

    def lookup():
        try:
            return matches(kind, identity)
        except (OSError, subprocess.SubprocessError, UnicodeError):
            if delayed:
                hint()
            raise

    identifiers = lookup()
    if delayed:
        # CLI의 응답 유실 뒤에도 데몬에서 생성 중일 수 있다. 정상 종료는 기다리지 않는다.
        for _ in range(10):
            if identifiers:
                break
            time.sleep(0.5)
            identifiers = lookup()
        if not identifiers:
            hint()
    if not identifiers:
        return
    require(len(identifiers) == 1 and re.fullmatch(IDENTIFIER[kind], identifiers[0])
            and (known is None or known == identifiers[0]), "RESOURCE_MISMATCH")
    option = "--force" if kind == "container" else "--no-prune"
    # --rm과 경합할 수 있다. 반환 코드와 무관하게 남은 라벨을 다시 확인한다.
    subprocess.run(["docker", kind, "rm", option, identifiers[0]], capture_output=True, timeout=90)
    require(not lookup(), "RESOURCE_REMAINS")


@dataclass
class Resource:
    identity: str
    identifier: str | None = None


@contextmanager
def reservation(kind):
    owner = Resource(secrets.token_hex(16))
    try:
        yield owner
    except BaseException:
        cleanup(kind, owner.identity, owner.identifier, delayed=True)
        raise
    else:
        cleanup(kind, owner.identity, owner.identifier)


@contextmanager
def imported(archive):
    with reservation("image") as owner:
        label = "LABEL " + LABEL + owner.identity
        result = subprocess.check_output(
            ["docker", "import", "--platform", "linux/amd64", "--change", label, "-"],
            stdin=archive, timeout=1200)
        identifier = result.strip().decode("ascii")
        require(re.fullmatch(IDENTIFIER["image"], identifier), "IMPORT")
        owner.identifier = identifier
        require(matches("image", owner.identity) == [identifier], "RESOURCE_MISMATCH")
        yield identifier
