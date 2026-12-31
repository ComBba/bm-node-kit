"""실제 합성 큐가 남긴 사건 시각을 관측 기록으로 묶는다."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bmkit import artifacts, measure, rehearsal
from bmkit.validation import Invalid


class Observation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = artifacts.create(Path(tmp.name).resolve())
        self.jobs = rehearsal.workload()
        self.seed = {artifacts.job_id(row): 1700000000000+i for i, row in enumerate(self.jobs)}
        self.start = 1699999999999
        self.end = self.start+12500
        self.events = []
        self.commit = "a"*40
        for i, (item, queued) in enumerate(self.seed.items()):
            base = queued + 1000 + i*1000
            failed = self.jobs[i]["request"] == "permanent"
            self.events.append({"key": item, "start": base, "rendered": base+30,
                                "processed": base+30, "checked": base+60, "finish": base+100,
                                "worker": "w0"+str(i%3+1), "result": "failed" if failed else "valid",
                                "reason": "worker" if failed else None})
            if not failed:
                video = self.root / self.events[-1]["worker"] / (item+".mp4")
                video.write_bytes(("trial-"+str(i)).encode())
                with patch.object(artifacts, "media"):
                    artifacts.complete(self.root, self.jobs[i], self.events[-1]["worker"])

    def collect(self):
        return rehearsal.observe(self.root, self.commit, self.jobs, self.seed, self.events,
                                 self.start, self.end, (self.start+100, self.start+300))

    def test_preserve_measured_times_without_generating_fictitious_days(self):
        self.collect()
        with patch.object(artifacts, "media"):
            summary = measure.inspect(self.root)
        self.assertEqual(summary["interval_seconds"], 12.5)
        self.assertEqual(summary["phase_seconds"]["render"], 0.3)
        self.assertEqual(summary["phase_seconds"]["post"], 0)
        self.assertEqual(summary["recovery_seconds"], {"queue": 0.2})
        self.assertEqual(summary["valid"], 9)
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(summary["window"], "FAIL")
        self.assertIsNone(summary["rate_per_day"])
        self.assertIsNone(summary["average_goal"])
        self.assertEqual(summary["status"], "BLOCKED")
        metadata = json.loads((self.root / "run.json").read_text())
        self.assertEqual(metadata["source"], "synthetic")
        self.assertEqual(metadata["commit"], self.commit)
        self.assertTrue(metadata["start"].endswith("+09:00"))

    def test_drop_foreign_events_repeated_jobs_missing_jobs_or_time_reversal(self):
        original = self.events
        for rows in (original[:-1], original + [original[0]],
                     original + [original[0] | {"key": "a"*64}],
                     [original[0] | {"start": 1}, *original[1:]]):
            self.events = rows
            with self.assertRaises(Invalid):
                self.collect()
            self.assertFalse((self.root / "run.json").exists())

    def test_summary_cannot_be_rewritten_with_another_identifier(self):
        self.collect()
        config = self.root / "run.json"
        before = config.read_bytes()
        self.commit = "b"*40
        with self.assertRaises((OSError, Invalid)):
            self.collect()
        self.assertEqual(before, config.read_bytes())

    def test_reused_source_is_not_decoded_through_a_link(self):
        row = self.jobs[0]
        key = artifacts.job_id(row)
        rehearse = rehearsal
        rehearse.stage_inputs(self.root, self.jobs)
        item = self.root / "w01" / (key + ".mp4")
        destination = self.root / "retained"
        item.rename(destination)
        item.symlink_to(destination)
        with patch.object(artifacts, "media") as media:
            with self.assertRaises((OSError, Invalid)):
                rehearse.render(self.root, row, "w03", times={})
            media.assert_not_called()
