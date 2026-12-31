"""관측 구간 전체의 검수 통과율과 지연을 계산한다. 운영 승격 기능은 없다."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta
import json
from pathlib import Path
import re
import stat
import subprocess
import sys

from . import artifacts
from .supply import LOCK_SHA256, VERSION, external_root
from .validation import Invalid, load, require

DAY_MS = 86400000
GOAL = 80
PERIODS = {"m7": (12, 24), "m8": (24, 72)}
TIMES = ("start", "rendered", "processed", "checked", "finish")
PHASES = ("queue", "render", "post", "check", "transfer")
TERMINAL = ("valid", "failed", "rejected")
REASONS = ("queue", "worker", "archive", "network", "gpu", "input", "quality", "other")


def fields(record, names):
    require(isinstance(record, dict) and set(record) == set(names), "FIELDS")


def kst(value):
    require(isinstance(value, str)
            and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                             r"(?:\.[0-9]{3})?\+09:00", value), "KST")
    return datetime.fromisoformat(value)


def millis(begin, end):
    return (end - begin) // timedelta(milliseconds=1)


def seconds(values):
    return {k: v/1000 if v is not None else None for k, v in values.items()}


def no_overlap(activity, code):
    for spans in activity.values():
        spans.sort()
        require(all(left[1] <= right[0] for left, right in zip(spans, spans[1:])), code)


def interval(config):
    fields(config, ("stage", "source", "start", "end", "release", "commit", "lock_sha256",
                    "condition", "incidents"))
    require(isinstance(config["stage"], str) and config["stage"] in PERIODS
            and config["source"] in ("synthetic", "physical-observation")
            and config["release"] == VERSION and config["lock_sha256"] == LOCK_SHA256
            and isinstance(config["commit"], str)
            and re.fullmatch("[a-f0-9]{40}", config["commit"]), "SCOPE")
    fields(config["condition"], ("model", "workflow", "post", *artifacts.LIMITS))
    artifacts.job_id(config["condition"] | {"request": "check", "input": "0"*64})
    start, end = kst(config["start"]), kst(config["end"])
    require(end > start, "WINDOW")
    return start, end


def recoveries(incidents, start, end):
    require(isinstance(incidents, list), "INCIDENTS")
    totals, unresolved = Counter(), 0
    spans = defaultdict(list)
    for row in incidents:
        fields(row, ("component", "start", "restored"))
        require(row["component"] in REASONS, "COMPONENT")
        begin = kst(row["start"])
        if row["restored"] is None:
            unresolved += 1
            finish = end
        else:
            finish = kst(row["restored"])
        require(start <= begin <= finish <= end, "INCIDENT_TIME")
        spans[row["component"]].append((begin, finish))
        totals[row["component"]] += millis(begin, finish)
    no_overlap(spans, "DUPLICATE_OUTAGE")
    return seconds(totals), unresolved


def latency(values):
    if not values:
        return {"p50": None, "p95": None, "max": None}
    ordered = sorted(values)
    return {"p50": ordered[(50*len(ordered)-1)//100],
            "p95": ordered[(95*len(ordered)-1)//100], "max": ordered[-1]}


def rendering(activity, start, end):
    """단일 워커의 겹침을 먼저 검사한다. 같은 시각에 끝나고 시작하면 겹치지 않는다."""
    no_overlap(activity, "OVERLAP")
    changes = Counter()
    busy, gaps = {}, {}
    for worker, spans in activity.items():
        prior, total, longest = start, 0, 0
        for begin, finish in spans:
            if begin == finish:
                continue
            longest = max(longest, millis(prior, begin))
            total += millis(begin, finish)
            changes[begin] += 1
            changes[finish] -= 1
            prior = finish
        busy[worker] = total
        gaps[worker] = max(longest, millis(prior, end))
    peak = active = triple = 0
    prior = start
    for stamp in sorted(changes):
        if active == len(artifacts.WORKERS):
            triple += millis(prior, stamp)
        active += changes[stamp]
        peak = max(peak, active)
        prior = stamp
    return {"render_seconds": seconds(busy), "longest_render_gap_seconds": seconds(gaps),
            "peak_render_workers": peak, "triple_render_seconds": triple / 1000}


def compute(config, rows):
    start, end = interval(config)
    duration = millis(start, end)
    stage = config["stage"]
    lo, hi = PERIODS[stage]
    duration_ok = lo*3600000 <= duration <= hi*3600000
    outages, unresolved = recoveries(config["incidents"], start, end)
    activity = {name: [] for name in artifacts.WORKERS}
    workers = dict.fromkeys(artifacts.WORKERS, 0)
    results, reasons, days = Counter(), Counter(), Counter()
    phases = dict.fromkeys(PHASES, 0)
    seen, ids, elapsed = set(), set(), []
    for row in rows:
        fields(row, ("job", "queued", "attempts"))
        job = row["job"]
        key = artifacts.job_id(job)
        require(key not in ids and job["request"] not in seen, "DUPLICATE")
        require(all(job[k] == value for k, value in config["condition"].items()), "MIXED")
        seen.add(job["request"])
        ids.add(key)
        queued = prior = kst(row["queued"])
        attempts = row["attempts"]
        require(start <= queued < end and isinstance(attempts, list)
                and 1 <= len(attempts) <= 3, "ATTEMPTS")
        for i, attempt in enumerate(attempts):
            fields(attempt, ("worker", *TIMES, "result", "reason"))
            worker = attempt["worker"]
            result = attempt["result"]
            require(worker in artifacts.WORKERS and result in (
                TERMINAL if i+1 == len(attempts) else ("retry", "rework")), "RESULT")
            if result == "valid":
                require(attempt["reason"] is None, "REASON")
            else:
                require(attempt["reason"] in REASONS, "REASON")
                reasons[attempt["reason"]] += 1
            marks = [prior, *(kst(attempt[name]) for name in TIMES)]
            require(marks == sorted(marks) and marks[-1] <= end, "TIMING")
            require(result != "valid" or marks[2] > marks[1], "RENDER_TIME")
            for name, t0, t1 in zip(PHASES, marks, marks[1:]):
                phases[name] += millis(t0, t1)
            activity[worker].append((marks[1], marks[2]))
            prior = marks[-1]
            results[result] += 1
        if result == "valid":
            workers[worker] += 1
            elapsed.append(millis(queued, prior))
            days[(millis(start, prior)-1)//DAY_MS] += 1
    spans = rendering(activity, start, end)
    requested, valid = len(ids), results["valid"]
    whole, partial = divmod(duration, DAY_MS)
    full_days = [days[d] for d in range(whole)]
    goal = stage == "m8" and duration_ok
    return {
        "stage": stage, "source": config["source"], "status": "BLOCKED", "activation": False,
        "window": "PASS" if duration_ok else "FAIL", "interval_seconds": duration/1000,
        "coverage": "PASS" if all(workers.values()) else "FAIL", "workers": workers, **spans,
        "requested": requested, "valid": valid, "failed": results["failed"],
        "rejected": results["rejected"], "retries": results["retry"], "rework": results["rework"],
        "attempts": sum(results.values()), "reasons": dict(reasons),
        "failure_percent": round(100*results["failed"]/requested, 3) if requested else None,
        "unsuccessful_percent": round(100*(requested-valid)/requested, 3) if requested else None,
        "rate_per_day": round(valid*DAY_MS/duration, 3) if duration_ok else None,
        "full_days": full_days, "partial_valid": days[whole] if partial else 0,
        "partial_seconds": partial/1000,
        "average_goal": valid*DAY_MS >= GOAL*duration if goal else None,
        "each_full_day_goal": min(full_days) >= GOAL if goal else None,
        "phase_seconds": seconds(phases), "latency_seconds": seconds(latency(elapsed)),
        "bottlenecks": [k for k, v in phases.items() if v > 0 and v == max(phases.values())],
        "recovery_seconds": outages, "unresolved": unresolved,
    }


def matching(root, name, keys, suffix):
    folder = root / name
    require(folder.resolve() == folder and folder.is_dir()
            and {file.name for file in folder.iterdir()} == {k + suffix for k in keys}, "INVENTORY")
    return folder


def inspect(folder):
    root = external_root(folder)
    config = load(root / "run.json", outside=True)
    roster = load(root / "roster.json", outside=True)
    require(isinstance(roster, list) and all(isinstance(k, str) and re.fullmatch("[0-9a-f]{64}", k)
            for k in roster) and len(set(roster)) == len(roster), "ROSTER")
    jobs = matching(root, "jobs", roster, ".json")
    rows = [load(jobs / (key + ".json"), outside=True) for key in roster]
    report = compute(config, rows)
    approved = {}
    for key, row in zip(roster, rows):
        require(artifacts.job_id(row["job"]) == key, "JOB_ID")
        if row["attempts"][-1]["result"] == "valid":
            approved[key] = row["job"]
    receipts = matching(root, "receipts", approved, ".json")
    archive = matching(root, "archive", approved, ".mp4")
    seen = set()
    for key, job in approved.items():
        receipt = load(receipts / (key + ".json"), outside=True)
        fields(receipt, ("job_id", "sha256", "bytes"))
        video = archive / (key + ".mp4")
        info = video.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and type(receipt["bytes"]) is int and info.st_size == receipt["bytes"], "VIDEO")
        with video.open("rb") as stream:
            digest = artifacts.digest(stream)
        require(receipt["job_id"] == key and digest == receipt["sha256"] and digest not in seen,
                "VIDEO_IDENTITY")
        artifacts.media(video, job)
        again = video.lstat()
        require((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
                == (again.st_dev, again.st_ino, again.st_size, again.st_mtime_ns), "VIDEO_CHANGED")
        seen.add(digest)
    return report


def main():
    from .__main__ import Parser
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--folder", type=Path, required=True)
    try:
        args = parser.parse_args()
    except Invalid:
        print("FAIL [ARGUMENTS]", file=sys.stderr)
        return 2
    try:
        print(json.dumps(inspect(args.folder), sort_keys=True))
        return 3
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
        print("FAIL [MEASUREMENT]", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
