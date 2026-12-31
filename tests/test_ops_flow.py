"""관리 PC와 가상 게스트의 파일을 분리한 연속 시험. 네트워크와 실제 도구를 쓰지 않는다."""

import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from bmkit import doctor, managed, ops
from bmkit.__main__ import main


class Workflow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.local, self.home = base / "controller", base / "guest"
        self.folder, self.root = self.local / "run-install", self.home / ".bmkit-lab"
        self.folder.mkdir(parents=True)
        self.home.mkdir()
        self.record = {"manifest": "a"*64, "plan": "b"*64, "image": "c"*64}
        (self.local / "receipt.json").write_text(json.dumps(self.record))
        (self.folder / "spent").write_text(self.record["manifest"] + "\n")
        (self.folder / "known_hosts").write_bytes(b"fixture\n")
        (self.folder / "port").write_bytes(b"10022\n")
        self.history = self.folder / "last-operation.json"
        self.proposal = self.folder / "proposal.json"

        saved = {}
        for name in (".ssh/authorized_keys", "work/existing", ".config/orca/state", ".profile"):
            path = self.home / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(os.urandom(64))
            saved[path] = self.stamp(path)
        self.addCleanup(lambda: self.assertEqual(saved, {p: self.stamp(p) for p in saved}))

        node, codex, mirror = base / "node", base / "codex", base / "mirror.tar.gz"
        node.write_bytes(b"test node")
        codex.write_bytes(b"test codex")
        with tarfile.open(mirror, "w:gz") as archive:
            archive.add(node, "node-v24.22.3-linux-x64/bin/node")

        def digest(file):
            return hashlib.sha256(file.read_bytes()).hexdigest()

        self.enterContext(patch.multiple(managed, NODE_PATH=node, NODE_BIN=digest(node),
                                        NODE_SIZE=node.stat().st_size, CODEX_PATH=codex,
                                        CODEX_BIN=digest(codex), MIRROR=mirror))
        # 공개 공급물 잠금은 그대로 둔다. 게스트의 합성 보관본 검사만 대체한다.
        self.archive_digest = digest(mirror)
        self.enterContext(patch.object(managed, "guest_home", return_value=self.root))
        self.enterContext(patch.object(managed.subprocess, "check_output", side_effect=self.version))
        self.enterContext(patch.object(ops, "connect", return_value=[]))
        self.enterContext(patch.object(ops, "session", side_effect=self.session))
        self.transfer = self.enterContext(patch.object(ops, "roundtrip", return_value=None))
        self.enterContext(patch.object(ops, "remote", side_effect=self.exchange))

    @staticmethod
    def stamp(path):
        info = path.stat()
        return (info.st_ino, info.st_mtime_ns, info.st_mode, path.read_bytes())

    @staticmethod
    def version(args, **_):
        return {"node": b"v24.22.3", "codex": b"codex-cli 0.180.0"}[args[0].name]

    def session(self, config, command):
        if command == doctor.guest_identity("node02"):
            return "OK"
        active = managed.pointer(self.root)
        if active is None:
            self.assertIn("test ! -L", command)
            return "OK"
        self.assertIn('readlink "$d")" = ' + active, command)
        return "v24.22.3\ncodex-cli 0.180.0"

    def exchange(self, config, node, manifest, command, runtime=None, before=None, *, guard=None):
        if guard:
            guard()

        def approve(profile):
            return ops.verify(config, node, profile, guard=guard)

        with patch.object(managed, "follow_up", side_effect=approve), \
             patch.object(managed, "NODE_ARCHIVE", self.archive_digest):
            reply = managed.execute({"node": node, "manifest": manifest, "command": command,
                                     "runtime": runtime, "before": before})
        return None if "pending" in reply else reply["state"]

    def cli(self, action, profile=None, expected=0):
        args = ["bmkit", action, "--lab", "--prepared", str(self.local), "--node", "node02",
                "--release", "noble-r9700-v1", "--sha256", self.record["image"]]
        if profile:
            args.extend(["--runtime", profile])
        with patch.object(sys, "argv", args), patch.object(sys, "stdout", io.StringIO()) as out, \
             patch.object(sys, "stderr", io.StringIO()) as err:
            self.assertEqual(main(), expected, err.getvalue())
        if expected == 2:
            self.assertEqual(out.getvalue(), "")
            return
        result = json.loads(out.getvalue())
        if action in ("apply", "rollback"):
            self.assertEqual(json.loads(self.history.read_bytes())["result"], result)
            self.assertEqual(result["state"], managed.inspect(self.root, self.record["manifest"]))
            self.assertEqual(result["versions"], {"node": "v24.22.3", "codex": "codex-cli 0.180.0"})
        return result

    def test_cli_through_the_guest_switch_and_verified_rollback(self):
        plan = self.cli("plan", "installed")
        self.assertFalse(self.proposal.exists())
        self.assertEqual(self.cli("prepare", "installed")["proposal"], plan)
        self.assertFalse(self.root.exists())
        self.cli("apply", "installed")
        self.cli("prepare", "mirror")
        self.cli("apply", "mirror")
        state = self.root / "state.json"
        saved = self.stamp(state), self.stamp(self.root / "mirror/node")
        self.assertEqual(self.cli("plan", "mirror")["changes"], [])
        self.cli("prepare", "mirror")
        self.cli("apply", "mirror")
        self.assertEqual((self.stamp(state), self.stamp(self.root / "mirror/node")), saved)
        self.assertEqual(self.cli("rollback")["state"], {"current": "installed", "previous": "mirror"})
        self.assertEqual(self.transfer.call_count, 4)
        with patch.object(doctor, "preflight"), \
             patch.object(doctor, "probe", return_value=(dict.fromkeys(doctor.PROBES, True), {})):
            checks = self.cli("doctor", expected=3)["checks"]
            self.assertEqual(checks["fresh_ssh"]["status"], "PASS")
            self.assertEqual(checks["vpn_registration"]["status"], "BLOCKED")

    def test_busy_or_bad_input_does_not_replace_the_previous_proposal(self):
        self.cli("prepare", "installed")
        self.cli("apply", "installed")
        previous = self.stamp(self.proposal), self.stamp(self.history)
        job = self.root / "jobs/running"
        job.write_bytes(b"keep")
        for case in ("queued", "broken archive"):
            with self.subTest(case=case):
                if case == "broken archive":
                    self.assertEqual(job.read_bytes(), b"keep")
                    job.unlink()
                    managed.MIRROR.write_bytes(b"wrong")
                self.cli("prepare", "mirror", expected=2)
                self.assertEqual((self.stamp(self.proposal), self.stamp(self.history)), previous)
                self.assertEqual(managed.pointer(self.root), "installed")
                self.assertFalse((self.root / "mirror").exists())

    def test_busy_apply_failed_sftp_and_retry_preserve_existing_files(self):
        self.cli("prepare", "installed")
        self.cli("apply", "installed")
        self.cli("prepare", "mirror")
        previous = self.stamp(self.history), self.stamp(self.root / "state.json")
        job = self.root / "jobs/running"
        job.write_bytes(b"keep")
        self.cli("apply", "mirror", expected=2)
        self.assertEqual(job.read_bytes(), b"keep")
        self.assertFalse((self.root / "mirror").exists())
        job.unlink()
        self.transfer.side_effect = ConnectionError("synthetic")
        self.cli("apply", "mirror", expected=2)
        self.assertEqual(managed.pointer(self.root), "installed")
        self.assertFalse((self.root / "pending.json").exists())
        self.assertEqual((self.stamp(self.history), self.stamp(self.root / "state.json")), previous)
        self.transfer.side_effect = None
        self.assertEqual(self.cli("apply", "mirror")["state"]["current"], "mirror")

    def test_interrupted_switch_requires_rollback_and_checks_the_restored_version(self):
        self.cli("prepare", "installed")
        self.cli("apply", "installed")
        previous = self.stamp(self.history)
        self.cli("prepare", "mirror")
        # 활성 링크만 바뀌고 확정 파일은 이전 경로인 중단본.
        prior = managed.inspect(self.root, self.record["manifest"])
        with patch.object(managed, "NODE_ARCHIVE", self.archive_digest):
            managed.ensure_tools(self.root, "mirror")
        journal = {"old": prior, "new": {"current": "mirror", "previous": "installed"}}
        managed.persist(self.root / "pending.json", self.record["manifest"], journal)
        managed.switch(self.root, "mirror")
        for action in ("plan", "prepare", "apply"):
            self.cli(action, "mirror", expected=2)
            self.assertEqual(managed.pointer(self.root), "mirror")
            self.assertEqual(self.stamp(self.history), previous)
        self.assertEqual(self.cli("rollback")["action"], "recover")
        self.assertEqual(managed.pointer(self.root), "installed")
        self.assertEqual(self.transfer.call_count, 2)
        self.assertFalse((self.root / "pending.json").exists())
