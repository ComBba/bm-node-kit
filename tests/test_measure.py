"""허위 승격을 막기 위한 합성 구간·경계·누락 시험."""

from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from bmkit import artifacts
from bmkit.supply import LOCK_SHA256, VERSION
from bmkit.validation import Invalid


def stamp(seconds):
    origin = datetime.fromisoformat("2026-01-01T00:00:00+09:00")
    return (origin + timedelta(seconds=seconds)).isoformat(timespec="seconds")


def spec(hours=24, stage="m8"):
    return {"stage": stage, "source": "synthetic", "start": stamp(0), "end": stamp(hours*3600),
            "release": VERSION, "commit": "c"*40, "lock_sha256": LOCK_SHA256,
            "condition": {"model": "a"*64, "workflow": "b"*64, "post": "c"*64,
                          "width": 160, "height": 96, "frames": 24, "fps": 12},
            "incidents": []}


def attempt(worker, t, outcome="valid"):
    return {"worker": worker, "start": stamp(t+10), "rendered": stamp(t+60),
            "processed": stamp(t+80), "checked": stamp(t+90), "finish": stamp(t+100),
            "result": outcome, "reason": None if outcome == "valid" else "worker"}


def record(n, t, result="valid"):
    row = spec()["condition"] | {"request": "clip-" + str(n),
                                 "input": hashlib.sha256(str(n).encode()).hexdigest()}
    return {"job": row, "queued": stamp(t), "attempts": [attempt("w0" + str(n%3+1), t, result)]}


class Measure(unittest.TestCase):
    def setUp(self):
        from bmkit import measure
        self.m = measure
        self.rows = [record(n, n*1000) for n in range(80)]

    def test_exactly_80_per_day_without_granting_acceptance(self):
        report = self.m.compute(spec(), self.rows)
        self.assertEqual(report["status"], "BLOCKED")
        self.assertFalse(report["activation"])
        self.assertEqual(report["valid"], 80)
        self.assertEqual(report["interval_seconds"], 86400)
        self.assertEqual(report["rate_per_day"], 80)
        self.assertTrue(report["average_goal"])
        self.assertEqual(report["full_days"], [80])
        self.assertEqual(report["workers"], {"w01": 27, "w02": 27, "w03": 26})
        self.assertEqual(report["latency_seconds"], {"p50": 100, "p95": 100, "max": 100})
        self.assertEqual(report["bottlenecks"], ["render"])
        self.assertEqual(report["phase_seconds"]["post"], 1600)
        self.assertEqual(report["phase_seconds"]["queue"], 800)
        self.assertNotIn("clip-", json.dumps(report))

    def test_short_or_excessive_intervals_do_not_extrapolate_to_a_pass(self):
        for stage, low, high in (("m7", 12, 24), ("m8", 24, 72)):
            for hours in (low, high):
                result = self.m.compute(spec(hours, stage), self.rows[:4])
                self.assertEqual(result["window"], "PASS")
                self.assertIsNone(result["average_goal"]) if stage == "m7" else \
                    self.assertFalse(result["average_goal"])
            for seconds in (low*3600-1, high*3600+1):
                out = self.m.compute(spec(stage=stage) | {"end": stamp(seconds)}, self.rows[:4])
                self.assertEqual(out["window"], "FAIL")
                self.assertIsNone(out["average_goal"])

    def test_average_uses_integer_comparison_and_day_boundary_once(self):
        cfg = spec()
        cfg["end"] = stamp(86401)
        report = self.m.compute(cfg, self.rows)
        self.assertFalse(report["average_goal"])
        self.assertEqual(report["full_days"], [80])
        self.assertEqual(report["partial_valid"], 0)
        rows = self.rows[:79] + [record(79, 86300)] + [record(n+80, 86400+n*1000) for n in range(80)]
        cfg = spec(48)
        self.assertEqual(self.m.compute(cfg, rows)["full_days"], [80, 80])
        rows[79] = record(79, 86500)
        report = self.m.compute(cfg, rows)
        self.assertEqual(report["full_days"], [79, 81])
        self.assertTrue(report["average_goal"])
        self.assertFalse(report["each_full_day_goal"])

    def test_retry_rework_failure_and_quality_rejection_count_separately(self):
        rows = [record(0, 0, "retry"), record(1, 1000, "rework"),
                record(2, 2000, "failed"), record(3, 3000, "rejected")]
        rows[0]["attempts"].append(attempt("w03", 200))
        rows[1]["attempts"].append(attempt("w02", 1200))
        out = self.m.compute(spec(), rows)
        self.assertEqual([out[field] for field in ("requested", "valid", "failed", "rejected",
                                                    "retries", "rework", "attempts")], [4,2,1,1,1,1,6])
        self.assertEqual(out["failure_percent"], 25)
        self.assertEqual(out["unsuccessful_percent"], 50)
        self.assertEqual(out["latency_seconds"]["p95"], 300)
        self.assertEqual(out["phase_seconds"]["queue"], 260)
        self.assertEqual(out["reasons"], {"worker": 4})

    def test_mixed_models_workflows_and_output_contracts_are_rejected(self):
        for name in spec()["condition"]:
            rows = [record(n, n*1000) for n in range(3)]
            current = rows[1]["job"][name]
            rows[1]["job"][name] = current+1 if type(current) is int else "d"*64
            with self.subTest(key=name), self.assertRaises(Invalid):
                self.m.compute(spec(), rows)
        for part in ({"source": "unknown"}, {"lock_sha256": "f"*64}, {"release": "unknown"},
                     {"commit": "main"}, {"extra": True}, {"start": stamp(0).replace("+09:00","Z")}):
            with self.assertRaises(Invalid):
                self.m.compute(spec() | part, self.rows)

    def test_impossible_timing_missing_conclusion_or_overlapping_worker_usage(self):
        for part in ({"worker": "w04"}, {"rendered": stamp(1)}, {"reason": "private-info"},
                     {"start": stamp(-1)}, {"finish": stamp(86401)}, {"result": "retry"}):
            row = record(0, 0)
            row["attempts"][0].update(part)
            with self.assertRaises(Invalid):
                self.m.compute(spec(), [row])
        for rows in ([record(0, 0), record(3, 5)], [record(0, 0), record(0, 600)]):
            with self.assertRaises(Invalid):
                self.m.compute(spec(), rows)
        row = record(0, 0)
        row["attempts"].append(attempt("w01", 300))
        with self.assertRaises(Invalid):
            self.m.compute(spec(), [row])
        row["attempts"] = [attempt("w01", i*100, "retry") for i in range(3)] + [attempt("w01", 400)]
        with self.assertRaises(Invalid):
            self.m.compute(spec(), [row])

    def test_recovery_durations_are_measured_instead_of_excluding_outages(self):
        cfg = spec()
        cfg["incidents"] = [{"component": "archive", "start": stamp(400), "restored": stamp(900)},
                            {"component": "queue", "start": stamp(540), "restored": stamp(1800)}]
        result = self.m.compute(cfg, self.rows)
        self.assertEqual(result["recovery_seconds"], {"archive": 500, "queue": 1260})
        self.assertEqual(result["interval_seconds"], 86400)
        cfg["incidents"][0]["restored"] = None
        self.assertEqual(self.m.compute(cfg, self.rows)["unresolved"], 1)
        cfg["incidents"][0]["restored"] = stamp(300)
        with self.assertRaises(Invalid):
            self.m.compute(cfg, self.rows)

    def test_incomplete_coverage_or_no_jobs_never_means_success(self):
        for rows in ([], [record(0, 0)]):
            report = self.m.compute(spec(), rows)
            self.assertEqual(report["coverage"], "FAIL")
            self.assertEqual(report["status"], "BLOCKED")
            self.assertFalse(report["activation"])
            self.assertNotIn("NaN", json.dumps(report))
        self.assertIsNone(self.m.compute(spec(), [])["failure_percent"])

    def trial(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name).resolve()
        config = spec()
        (folder / "run.json").write_text(json.dumps(config))
        for name in ("jobs", "receipts", "archive"):
            (folder / name).mkdir()
        roster = []
        for n, row in enumerate(self.rows[:3]):
            key = artifacts.job_id(row["job"])
            roster.append(key)
            (folder / "jobs" / (key + ".json")).write_text(json.dumps(row))
            data = ("video" + str(n)).encode()
            (folder / "archive" / (key + ".mp4")).write_bytes(data)
            receipt = {"job_id": key, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
            (folder / "receipts" / (key + ".json")).write_text(json.dumps(receipt))
        (folder / "roster.json").write_text(json.dumps(roster))
        return folder, roster

    def test_report_checks_each_receipt_actual_file_and_roster(self):
        folder, keys = self.trial()
        with patch.object(artifacts, "media") as media:
            self.assertEqual(self.m.inspect(folder)["valid"], 3)
            self.assertEqual(media.call_count, 3)
            for subdir, ext in (("jobs", ".json"), ("archive", ".mp4"), ("receipts", ".json")):
                old = folder / subdir / (keys[0]+ext)
                new = folder / "missing"
                old.rename(new)
                with self.assertRaises(Invalid):
                    self.m.inspect(folder)
                new.rename(old)
            (folder / "archive" / (keys[1]+".mp4")).write_bytes(b"BAD")
            with self.assertRaises(Invalid):
                self.m.inspect(folder)

    def test_doubled_receipt_or_same_bytes_as_different_job_do_not_inflate_output(self):
        folder, keys = self.trial()
        prior = folder / "archive" / (keys[0]+".mp4")
        (folder / "archive" / (keys[1]+".mp4")).write_bytes(prior.read_bytes())
        duplicate = json.loads((folder / "receipts" / (keys[0]+".json")).read_text())
        duplicate["job_id"] = keys[1]
        (folder / "receipts" / (keys[1]+".json")).write_text(json.dumps(duplicate))
        with patch.object(artifacts, "media"), self.assertRaises(Invalid):
            self.m.inspect(folder)

    def test_cli_redacts_inputs_on_fault_and_never_connects(self):
        folder, keys = self.trial()
        marker = "private-synthetic"
        (folder / "roster.json").write_text(json.dumps([marker, *keys]))
        result = subprocess.run([sys.executable, "-B", "-m", "bmkit.measure", "--folder", folder],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(marker, result.stdout + result.stderr)
        self.assertNotIn(str(folder), result.stdout + result.stderr)

    def test_real_subsecond_telemetry_never_rounds_a_short_trial_up(self):
        cfg = spec()
        cfg["end"] = stamp(86400).replace("+09:00", ".001+09:00")
        result = self.m.compute(cfg, self.rows)
        self.assertFalse(result["average_goal"])
        self.assertEqual(result["interval_seconds"], 86400.001)
        cfg["end"] = stamp(1)
        trace = record(0, 0)
        for n, phase in enumerate(self.m.TIMES, 1):
            trace["attempts"][0][phase] = stamp(0).replace("+09:00", f".{n}00+09:00")
        report = self.m.compute(cfg, [trace])
        self.assertEqual(report["latency_seconds"]["max"], 0.5)
        self.assertEqual(report["phase_seconds"]["render"], 0.1)
        self.assertIsNone(report["rate_per_day"])
        self.assertIsNone(report["average_goal"])

    def test_overlapping_outage_of_same_service_is_rejected(self):
        cfg = spec()
        cfg["incidents"] = [{"component": "queue", "start": stamp(400), "restored": None},
                            {"component": "queue", "start": stamp(540), "restored": stamp(1800)}]
        with self.assertRaises(Invalid):
            self.m.compute(cfg, self.rows)

    def test_only_successfully_checked_workers_count_for_coverage(self):
        rows = [record(0, 0), record(1, 200), record(2, 400, "failed")]
        report = self.m.compute(spec(), rows)
        self.assertEqual(report["coverage"], "FAIL")
        self.assertEqual(report["workers"]["w03"], 0)
        self.assertEqual(report["status"], "BLOCKED")

    def test_measure_parallel_rendering_and_idle_intervals_including_edges(self):
        rows = [record(0, 0), record(1, 10), record(2, 20), record(3, 100)]
        result = self.m.compute(spec(), rows)
        self.assertEqual(result["coverage"], "PASS")
        self.assertEqual(result["render_seconds"], {"w01": 100, "w02": 50, "w03": 50})
        self.assertEqual(result["longest_render_gap_seconds"],
                         {"w01": 86240, "w02": 86330, "w03": 86320})
        self.assertEqual(result["peak_render_workers"], 3)
        self.assertEqual(result["triple_render_seconds"], 30)

    def test_adjacent_jobs_and_zero_duration_fault_do_not_create_parallelism(self):
        rows = [record(0, 0), record(1, 50), record(2, 50, "failed")]
        rows[2]["attempts"][0]["rendered"] = stamp(60)
        result = self.m.compute(spec(), rows)
        self.assertEqual(result["peak_render_workers"], 1)
        self.assertEqual(result["triple_render_seconds"], 0)
        self.assertEqual(result["longest_render_gap_seconds"]["w03"], 86400)
        empty = self.m.compute(spec(), [])
        self.assertEqual(empty["peak_render_workers"], 0)
        self.assertEqual(empty["triple_render_seconds"], 0)
