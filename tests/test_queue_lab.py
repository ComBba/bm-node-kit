"""내부망·실제 서비스·외부 접속 없이 합성 큐의 경계를 시험한다."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from bmkit import artifacts
from bmkit.validation import Invalid, ROOT


class QueueLab(unittest.TestCase):
    def setUp(self):
        from bmkit import rehearsal
        self.lab = rehearsal
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name).resolve()

    def test_no_host_or_public_redis_and_durable_aof(self):
        options = self.lab.redis_options(self.folder, self.folder / "queue.sock")
        pairs = dict(zip(options[::2], options[1::2]))
        self.assertEqual(pairs["--port"], "0")
        self.assertEqual(pairs["--daemonize"], "no")
        self.assertEqual(pairs["--unixsocketperm"], "700")
        self.assertEqual(pairs["--appendfsync"], "always")
        self.assertEqual(pairs["--appendonly"], "yes")
        self.assertEqual(pairs["--aof-load-truncated"], "no")
        self.assertEqual(pairs["--maxmemory-policy"], "noeviction")
        self.assertNotIn("--replicaof", pairs)

    def test_workload_contains_only_generated_inputs_and_specs(self):
        jobs = self.lab.workload()
        self.assertEqual(len(jobs), 10)
        self.assertEqual(len({artifacts.job_id(job) for job in jobs}), len(jobs))
        self.assertTrue(all(len(artifacts.encode(job)) < 1024 for job in jobs))
        for key in ("post", "workflow", "model", "width", "height", "fps", "frames"):
            self.assertEqual(len({job[key] for job in jobs}), 1)
        for row in jobs:
            self.assertEqual(row["input"], hashlib.sha256(row["request"].encode()).hexdigest())

    def test_synthetic_job_identity_cannot_run_arbitrary_command_or_path(self):
        root = artifacts.create(self.folder)
        row = self.lab.workload()[0]
        for invalid, worker in ((row | {"request": "../x"}, "w01"),
                                (row | {"workflow": "a"*64}, "w01"),
                                (row, "other"), (row | {"extra": 1}, "w02")):
            with patch.object(self.lab.subprocess, "run") as run:
                with self.assertRaises(Invalid):
                    self.lab.render(root, invalid, worker)
                run.assert_not_called()

    def test_already_verified_result_prevents_duplicate_render(self):
        root = artifacts.create(self.folder)
        row = self.lab.workload()[0]
        self.lab.stage_inputs(root, [row])
        key = artifacts.job_id(row)
        source = root / "w02" / (key + ".mp4")
        source.write_bytes(b"existing silent test")
        with patch.object(artifacts, "media"):
            done = artifacts.complete(root, row, "w02")
            with patch.object(self.lab.subprocess, "run") as run:
                self.assertEqual(self.lab.render(root, row, "w03"), done)
                run.assert_not_called()
                self.assertFalse((root / "w03" / (key + ".mp4")).exists())

    def test_malformed_or_missing_restoration_is_a_failure(self):
        root = artifacts.create(self.folder)
        jobs = self.lab.workload()
        with self.assertRaises(Invalid):
            self.lab.reconcile(root, jobs)
        for idx, row in enumerate(jobs):
            if row["request"] == "permanent":
                continue
            path = root / "w01" / (artifacts.job_id(row)+".mp4")
            path.write_bytes(b"trial-"+str(idx).encode())
            with patch.object(artifacts, "media"):
                artifacts.complete(root, row, "w01")
        with patch.object(artifacts, "media"):
            self.assertEqual(self.lab.reconcile(root, jobs), 9)
            file = next((root / "archive").glob("*.mp4"))
            file.write_bytes(b"altered")
            with self.assertRaises(Invalid):
                self.lab.reconcile(root, jobs)

    def test_cli_only_accepts_explicit_lab_input_and_redacts_untrusted_arguments(self):
        marker = "private-synthetic-address"
        r = subprocess.run([sys.executable, "-B", "-m", "bmkit.rehearsal",
                            "--redis-url", marker], text=True, capture_output=True)
        self.assertEqual(r.returncode, 2)
        self.assertNotIn(marker, r.stdout + r.stderr)

    def test_node_protocol_has_no_package_install_or_external_connection(self):
        r = subprocess.run(["node", "--test", "tests/queue_spec.cjs"], cwd=ROOT, timeout=30,
                           capture_output=True)
        self.assertEqual(r.returncode, 0)

    def test_lock_is_pinned_to_public_packages(self):
        package = json.loads((ROOT / "queue/package.json").read_bytes())
        lock = json.loads((ROOT / "queue/package-lock.json").read_bytes())
        self.assertTrue(package["private"])
        self.assertNotIn("scripts", package)
        self.assertEqual(package["dependencies"], {"bullmq": "6.9.10", "ioredis": "6.2.0"})
        self.assertEqual(package["dependencies"], lock["packages"][""]["dependencies"])
        for name, info in lock["packages"].items():
            if name:
                self.assertTrue(info["resolved"].startswith("https://registry.npmjs.org/"))
                self.assertRegex(info["integrity"], r"^sha512-[a-zA-Z0-9/+]+=*$")

    def test_fixture_bytes_are_checked_before_rendering_or_using_a_previous_receipt(self):
        root = artifacts.create(self.folder)
        row = self.lab.workload()[0]
        target = root / "inputs" / row["input"]
        self.lab.stage_inputs(root, [row])
        self.assertEqual(target.read_bytes(), row["request"].encode())
        target.write_bytes(b"altered")
        with patch.object(self.lab.subprocess, "run") as run:
            with self.assertRaises(Invalid):
                self.lab.render(root, row, "w01")
            run.assert_not_called()

    def test_snapshot_manifest_detects_missing_extra_linked_and_damaged_members(self):
        folder = self.folder / "aof"
        folder.mkdir()
        for name in ("appendonly.aof.manifest", "appendonly.aof.1.base.rdb",
                     "appendonly.aof.1.incr.aof"):
            (folder / name).write_bytes(name.encode())
        reference = self.lab.inventory(folder)
        self.assertEqual(len(reference), 3)
        copy = self.folder / "out"
        self.lab.restore(folder, copy, reference)
        self.assertEqual(reference, self.lab.inventory(copy / "appendonlydir"))
        for kind in ("replace", "omit", "extra", "link"):
            path = folder / "appendonly.aof.1.base.rdb"
            data = path.read_bytes()
            other = self.folder / "temp"
            path.rename(other)
            if kind == "replace":
                path.write_bytes(b"x"*len(data))
            if kind == "extra":
                path.write_bytes(data)
                (folder / "foreign").write_bytes(b"x")
            if kind == "link":
                path.symlink_to(other)
            dest = self.folder / kind
            with self.assertRaises((OSError, Invalid)):
                self.lab.restore(folder, dest, reference)
            self.assertFalse(dest.exists())
            (folder / "foreign").unlink(missing_ok=True)
            path.unlink(missing_ok=True)
            other.rename(path)

    def test_archive_alias_is_never_written_and_transient_evidence_is_preserved(self):
        original = self.folder / "aof"
        original.mkdir()
        (original / "appendonly.aof.manifest").write_bytes(b"manifest")
        (original / "appendonly.aof.1.base.rdb").write_bytes(b"base")
        (original / "appendonly.aof.1.incr.aof").write_bytes(b"delta")
        saved = self.folder / "saved"
        saved.mkdir()
        (saved / "previous").write_bytes(b"keep")
        dest = self.folder / "alias"
        dest.symlink_to(saved)
        for folder in (dest, saved):
            with self.assertRaises((OSError, Invalid)):
                self.lab.restore(original, folder, self.lab.inventory(original))
        self.assertEqual(list(saved.iterdir()), [saved / "previous"])
        self.assertEqual((saved / "previous").read_bytes(), b"keep")
