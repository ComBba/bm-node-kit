"""합성 작업의 무음 MP4를 검사한다. 전용 임시 보관소와 완료 기록만 쓴다."""

from contextlib import contextmanager
import fcntl
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tempfile

from .supply import external_root
from .validation import Invalid, load, require

WORKERS = ("w01", "w02", "w03")
FOLDERS = (*WORKERS, "archive", "receipts")
SIGNATURES = ("input", "model", "workflow", "post")
LIMITS = {"width": 16384, "height": 16384, "fps": 240, "frames": 864000}
DIRECTORY = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY


def encode(data):
    return json.dumps(data, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def job_id(job):
    require(isinstance(job, dict)
            and set(job) == {"request", *SIGNATURES, *LIMITS}, "FIELDS")
    require(isinstance(job["request"], str)
            and re.fullmatch("[a-z0-9-]{1,64}", job["request"]), "REQUEST")
    for field in SIGNATURES:
        value = job[field]
        require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "SHA256")
    for field, limit in LIMITS.items():
        require(type(job[field]) is int and 0 < job[field] <= limit, "FORMAT")
    return hashlib.sha256(encode(job)).hexdigest()


def validate_probe(job, metadata):
    job_id(job)
    try:
        stream, = metadata["streams"]
        require(stream["codec_type"] == "video"
                and type(stream["width"]) is int and type(stream["height"]) is int
                and stream["width"] == job["width"]
                and stream["height"] == job["height"]
                and stream["nb_read_frames"] == str(job["frames"]), "STREAM")
        fps = stream["avg_frame_rate"]
        require(re.fullmatch(r"\d{1,9}/[1-9]\d{0,8}", fps)
                and Fraction(fps) == job["fps"], "FPS")
        expected = Fraction(job["frames"], job["fps"])
        for section in (metadata["format"], stream):
            duration = section["duration"]
            require(re.fullmatch(r"\d{1,8}(?:\.\d{1,9})?", duration)
                    and abs(Fraction(duration) - expected) <= Fraction(1, 1000), "DURATION")
    except Invalid:
        raise
    except (KeyError, TypeError, ValueError, ZeroDivisionError) as exc:
        raise Invalid("PROBE") from exc


def media(path, job):
    job_id(job)
    flags = ["-v", "error", "-protocol_whitelist", "file", "-f", "mov", "-threads", "1"]
    scan = subprocess.run(["ffprobe", *flags, "-count_frames", "-show_entries",
                           "stream=codec_type,width,height,avg_frame_rate,nb_read_frames,duration:"
                           "format=duration", "-of", "json", str(path)],
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=600)
    require(scan.returncode == 0 and not scan.stderr and len(scan.stdout) <= 65536, "PROBE")
    validate_probe(job, json.loads(scan.stdout))
    check = subprocess.run(["ffmpeg", "-nostdin", "-xerror", "-err_detect", "explode",
                            *flags, "-i", str(path), "-map", "0:v:0", "-f", "null", "-"],
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=600)
    require(check.returncode == 0 and not check.stderr, "DECODE")


def identity(info):
    return [info.st_dev, info.st_ino]


def create(parent):
    root = Path(tempfile.mkdtemp(prefix="bm-queue-lab-", dir=external_root(parent)))
    for name in FOLDERS:
        (root / name).mkdir(mode=0o700)
    record = {name: identity((root / name).lstat()) for name in (*FOLDERS, ".")}
    with (root / "lab.json").open("xb") as f:
        f.write(encode(record))
        f.flush()
        os.fsync(f.fileno())
    return root


@contextmanager
def opened(parent, name, expected):
    fd = os.open(name, DIRECTORY, dir_fd=parent)
    try:
        info = os.fstat(fd)
        require(identity(info) == expected and info.st_uid == os.geteuid()
                and not info.st_mode & 0o077, "FOLDER")
        yield fd
    finally:
        os.close(fd)


def digest(stream, links=1):
    stream.seek(0)
    info = os.fstat(stream.fileno())
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == links and info.st_size > 0, "FILE")
    result = hashlib.file_digest(stream, "sha256").hexdigest()
    after = os.fstat(stream.fileno())
    require((info.st_size, info.st_mtime_ns) == (after.st_size, after.st_mtime_ns), "CHANGED")
    return result


def reader(fd, name):
    return os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=fd), "rb")


def existing(fd, name, expected):
    try:
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    require(stat.S_ISREG(info.st_mode), "FOREIGN")
    if info.st_nlink == 2:
        # link 직후 프로세스가 중단된 경우 같은 inode인 전용 임시명만 회수한다.
        twins = [item for item in os.listdir(fd)
                 if re.fullmatch(r"\.part-[0-9a-f]{32}-" + re.escape(name), item)
                 and os.path.samestat(info, os.stat(item, dir_fd=fd, follow_symlinks=False))]
        require(len(twins) == 1, "FOREIGN")
        with reader(fd, name) as stream:
            require(os.path.samestat(info, os.fstat(stream.fileno()))
                    and digest(stream, links=2) == expected, "CONFLICT")
        os.unlink(twins[0], dir_fd=fd)
        os.fsync(fd)
    with reader(fd, name) as stream:
        require(digest(stream) == expected, "CONFLICT")
    return True


def publish(fd, name, expected, write):
    if existing(fd, name, expected):
        return
    scratch = ".part-" + secrets.token_hex(16) + "-" + name
    handle = os.open(scratch, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
    try:
        with os.fdopen(handle, "w+b") as out:
            write(out)
            out.flush()
            os.fsync(out.fileno())
            require(digest(out) == expected, "TRANSFER")
            os.link(scratch, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    finally:
        os.unlink(scratch, dir_fd=fd)
        os.fsync(fd)
    require(existing(fd, name, expected), "PUBLISH")


def write_receipt(fd, name, data):
    publish(fd, name, hashlib.sha256(data).hexdigest(), lambda out: out.write(data))


def complete(folder, job, worker, *, on_checked=None):
    require(worker in WORKERS, "WORKER")
    root = external_root(folder)
    require(root.name.startswith("bm-queue-lab-"), "LAB_ONLY")
    identity_map = load(root / "lab.json", outside=True)
    require(isinstance(identity_map, dict) and set(identity_map) == {*FOLDERS, "."}, "LAB_ONLY")
    key = job_id(job)
    video = key + ".mp4"
    record = key + ".json"
    with opened(None, root, identity_map["."]) as base, \
         opened(base, worker, identity_map[worker]) as source, \
         reader(source, video) as stream:
        expected = digest(stream)
        media(root / worker / video, job)
        require(os.path.samestat(os.fstat(stream.fileno()),
                                 os.stat(video, dir_fd=source, follow_symlinks=False))
                and digest(stream) == expected, "CHANGED")
        if on_checked is not None:
            on_checked()
        proof = {"job_id": key, "sha256": expected, "bytes": os.fstat(stream.fileno()).st_size}
        data = encode(proof)
        # 3개 디코더는 독립적이다. 최종 전송과 완료 기록 대조만 공통 잠금 아래 둔다.
        fcntl.flock(base, fcntl.LOCK_EX)
        with opened(base, "archive", identity_map["archive"]) as destination, \
             opened(base, "receipts", identity_map["receipts"]) as receipts:
            existing(receipts, record, hashlib.sha256(data).hexdigest())
            stream.seek(0)
            publish(destination, video, expected, lambda out: shutil.copyfileobj(stream, out))
            require(os.path.samestat(os.fstat(destination),
                                     os.stat("archive", dir_fd=base, follow_symlinks=False)), "MOUNT")
            write_receipt(receipts, record, data)
    return proof
