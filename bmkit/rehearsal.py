"""한 번의 합성 큐 시험. 외부 Redis·GPU·계정이나 실물 보관소를 받지 않는다."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import socket
import subprocess
import sys
import tempfile
import time

from . import artifacts, measure
from .supply import LOCK_SHA256, VERSION, external_root
from .validation import Invalid, ROOT, load, require


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def workload():
    names = ["interrupted", "transient", "lost-ack", "permanent",
             *("fixture-" + str(i) for i in range(6))]
    return [{"request": name, "input": sha(name), "model": sha("testsrc2"),
             "workflow": sha("mpeg4-v1"), "post": sha("silent-faststart"),
             "width": 160, "height": 96, "fps": 12, "frames": 24} for name in names]


def stage_inputs(root, jobs):
    directory = root / "inputs"
    directory.mkdir(mode=0o700)
    for row in jobs:
        require(row in workload(), "SYNTHETIC_ONLY")
        with (directory / row["input"]).open("xb") as stream:
            stream.write(row["request"].encode())
            stream.flush()
            os.fsync(stream.fileno())


def inventory(folder):
    require(folder.resolve() == folder and folder.is_dir(), "AOF")
    expected = {"appendonly.aof.manifest", "appendonly.aof.1.base.rdb", "appendonly.aof.1.incr.aof"}
    require({f.name for f in folder.iterdir()} == expected, "AOF_LIST")
    files = {}
    for name in sorted(expected):
        file = folder / name
        info = file.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "AOF_FILE")
        with file.open("rb") as stream:
            files[name] = {"size": info.st_size, "sha256": artifacts.digest(stream)}
    return files


def restore(saved, directory, reference):
    require(inventory(saved) == reference and directory.resolve() == directory, "BACKUP")
    directory.mkdir(mode=0o700)
    destination = directory / "appendonlydir"
    shutil.copytree(saved, destination, symlinks=True)
    require(inventory(destination) == reference, "AOF_COPY")


def epoch():
    return time.time_ns() // 1_000_000


def stamp(value):
    require(type(value) is int and 0 < value < 4102444800000, "CLOCK")
    start = datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (start + timedelta(milliseconds=value)).astimezone(
        timezone(timedelta(hours=9))).isoformat(timespec="milliseconds")


def observe(root, commit, jobs, seed, events, start, end, outage):
    roster = [artifacts.job_id(job) for job in jobs]
    require(set(roster) == set(seed) and jobs == workload(), "SCOPE")
    condition = {k: v for k, v in jobs[0].items() if k not in ("request", "input")}
    config = {"stage": "m7", "source": "synthetic", "start": stamp(start), "end": stamp(end),
              "commit": commit, "release": VERSION, "lock_sha256": LOCK_SHA256,
              "condition": condition,
              "incidents": [{"component": "queue", "start": stamp(outage[0]),
                             "restored": stamp(outage[1])}]}
    rows = {key: {"job": job, "queued": stamp(seed[key]), "attempts": []}
            for key, job in zip(roster, jobs)}
    for event in events:
        require(isinstance(event, dict) and event.get("key") in rows, "EVENT")
        row = rows[event["key"]]
        row["attempts"].append({k: stamp(v) if k in measure.TIMES else v
                                for k, v in event.items() if k != "key"})
    measure.compute(config, rows.values())
    directory = root / "jobs"
    directory.mkdir(mode=0o700)
    for key, row in rows.items():
        with (directory / (key + ".json")).open("xb") as file:
            file.write(artifacts.encode(row))
    with (root / "roster.json").open("xb") as file:
        file.write(artifacts.encode(roster))
    with (root / "run.json").open("xb") as file:
        file.write(artifacts.encode(config))


def render(folder, job, worker, times=None):
    key = artifacts.job_id(job)
    scenarios = workload()
    require(job in scenarios and worker in artifacts.WORKERS, "SYNTHETIC_ONLY")
    root = external_root(folder)
    ids = load(root / "lab.json", outside=True)
    require(root.name.startswith("bm-queue-lab-") and isinstance(ids, dict)
            and set(ids) == {".", *artifacts.FOLDERS}, "LAB")
    for part in (".", *artifacts.WORKERS):
        require((root / part).resolve() == root / part
                and artifacts.identity((root / part).stat()) == ids[part], "SOURCE")
    directory = root / "inputs"
    require(directory.resolve() == directory and directory.is_dir(), "INPUTS")
    with artifacts.opened(None, directory, artifacts.identity(directory.stat())) as fd, \
         artifacts.reader(fd, job["input"]) as file:
        require(artifacts.digest(file) == job["input"], "INPUT_DIGEST")
    def checked():
        if times is not None:
            times["checked"] = epoch()

    name = key + ".mp4"
    for prior in artifacts.WORKERS:
        file = root / prior / name
        if file.exists() or file.is_symlink():
            if times is not None:
                times["rendered"] = times["processed"] = epoch()
            return artifacts.complete(root, job, prior, on_checked=checked)
    directory = root / worker
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        sample = Path(temp) / name
        args = ["ffmpeg", "-nostdin", "-v", "error", "-filter_threads", "1",
                "-filter_complex_threads", "1", "-f", "lavfi", "-i",
                "testsrc2=size=160x96:rate=12", "-frames:v", "24", "-an",
                "-vf", "hue=h=" + str(scenarios.index(job) * 31), "-threads", "1",
                "-c:v", "mpeg4", "-movflags", "+faststart", str(sample)]
        subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=60)
        if times is not None:
            times["rendered"] = times["processed"] = epoch()
        artifacts.media(sample, job)
        with sample.open("rb") as f:
            os.fsync(f.fileno())
        os.link(sample, directory / name)
        sample.unlink()
    with artifacts.opened(None, directory, ids[worker]) as fd:
        os.fsync(fd)
    return artifacts.complete(root, job, worker, on_checked=checked)


def reconcile(root, jobs):
    expected = {artifacts.job_id(row): row for row in jobs if row["request"] != "permanent"}
    for name, extension in (("archive", ".mp4"), ("receipts", ".json")):
        require({p.name for p in (root / name).iterdir()} == {key + extension for key in expected},
                "RECONCILE")
    for key, row in expected.items():
        file = root / "archive" / (key + ".mp4")
        receipt = load(root / "receipts" / (key + ".json"), outside=True)
        require(file.resolve() == file, "FOLDER")
        with file.open("rb") as f:
            actual = artifacts.digest(f)
        require(receipt == {"job_id": key, "sha256": actual, "bytes": file.stat().st_size},
                "RECEIPT")
        artifacts.media(file, row)
        sources = [root / worker / file.name for worker in artifacts.WORKERS
                   if (root / worker / file.name).exists()]
        require(len(sources) == 1 and sources[0].resolve() == sources[0], "DUPLICATE")
        with sources[0].open("rb") as f:
            require(artifacts.digest(f) == actual, "ORIGINAL")
    return len(expected)


def redis_options(directory, endpoint):
    return ["--port", "0", "--daemonize", "no", "--protected-mode", "yes",
            "--unixsocket", str(endpoint), "--unixsocketperm", "700",
            "--dir", str(directory), "--save", "", "--appendonly", "yes",
            "--aof-load-truncated", "no", "--appendfsync", "always",
            "--auto-aof-rewrite-percentage", "0", "--loglevel", "warning",
            "--maxmemory", "96mb", "--maxmemory-policy", "noeviction"]


@contextmanager
def server(binary, directory):
    with tempfile.TemporaryDirectory(prefix="bm-redis-lab-", dir="/tmp") as temp:
        endpoint = Path(temp).resolve() / "queue.sock"
        with subprocess.Popen([binary, *redis_options(directory, endpoint)],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as child:
            try:
                until = time.monotonic() + 30
                while not endpoint.exists():
                    require(child.poll() is None and time.monotonic() < until, "START")
                    time.sleep(0.1)
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.settimeout(30)
                    sock.connect(str(endpoint))
                    sock.sendall(b"*1\r\n$4\r\nPING\r\n")
                    require(sock.makefile("rb").readline(64) == b"+PONG\r\n", "REDIS")
                yield endpoint, child
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=15)


def stage(mode, endpoint, root, jobs, code=0):
    cmd = ["node", "queue/rehearse.cjs", mode, str(endpoint), str(root), sys.executable]
    result = subprocess.run(cmd, cwd=ROOT, input=artifacts.encode(jobs),
                            capture_output=True, timeout=300)
    require(result.returncode == code, "QUEUE_" + mode.upper())
    return json.loads(result.stdout)


def run(parent, binary, commit=None):
    version = subprocess.check_output([binary, "--version"], timeout=15)
    require(b"Redis server v=8.12.2 " in version, "REDIS_VERSION")
    root = artifacts.create(parent)
    jobs = workload()
    stage_inputs(root, jobs)
    database = root / "database"
    database.mkdir()
    start = epoch()
    with server(binary, database) as (endpoint, process):
        seed = stage("seed", endpoint, root, jobs)
        require(seed["waiting"] == len(jobs), "SEED")
        stopped = epoch()
        process.kill()
        require(process.wait(timeout=15) < 0, "INTERRUPT")
    with server(binary, database) as (endpoint, _):
        ready = epoch()
        stall = stage("stall", endpoint, root, jobs, 71)
        require(stall["interrupted"] is True, "STALL")
        work = stage("work", endpoint, root, jobs)
        initial = work["report"]
    backup = root / "backup"
    restored = root / "restored"
    original = database / "appendonlydir"
    reference = inventory(original)
    with (root / "aof.json").open("xb") as manifest:
        manifest.write(artifacts.encode(reference))
        manifest.flush()
        os.fsync(manifest.fileno())
    shutil.copytree(original, backup, symlinks=True)
    restore(backup, restored, reference)
    with server(binary, restored) as (endpoint, _):
        final = stage("verify", endpoint, root, jobs)
    require(initial == final and reconcile(root, jobs) == len(jobs) - 1, "RESTORE")
    output = {"queue": final, "synthetic": True, "physical": False,
              "duration_gate": "BLOCKED", "restore": "PASS"}
    if commit:
        observe(root, commit, jobs, seed["submitted"], [stall["event"], *work["events"]],
                start, epoch(), (stopped, ready))
        output["observation"] = measure.inspect(root)
    print(json.dumps(output))


def main():
    from .__main__ import Parser
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--lab", action="store_true", required=True)
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--redis", type=Path)
    parser.add_argument("--worker", choices=artifacts.WORKERS)
    parser.add_argument("--trace-commit")
    try:
        args = parser.parse_args()
        require(bool(args.redis) != bool(args.worker), "MODE")
        if args.trace_commit is not None:
            require(args.redis and len(args.trace_commit) == 40
                    and all(c in "0123456789abcdef" for c in args.trace_commit), "COMMIT")
        if args.worker:
            body = sys.stdin.buffer.read(1025)
            require(len(body) <= 1024, "SIZE")
            job = json.loads(body)
            require(artifacts.encode(job) == body, "ENCODING")
            times = {}
            output = render(args.folder, job, args.worker, times)
            print(json.dumps({"output": output, "times": times}))
        else:
            run(args.folder, args.redis, args.trace_commit)
    except Invalid as exc:
        print(f"FAIL [{exc}]", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        print("FAIL [REHEARSAL]", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
