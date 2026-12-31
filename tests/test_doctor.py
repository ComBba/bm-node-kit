"""합성 응답만 쓰는 진단과 비공개 상태 보존 시험."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from bmkit.validation import Invalid


class Doctor(unittest.TestCase):
    def setUp(self):
        from bmkit import doctor
        self.ops = doctor
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name).resolve()
        self.node = "node02"
        self.manifest = "d"*64
        self.now = "2026-12-31T00:00:00+09:00"
        self.success = dict.fromkeys(self.ops.PROBES, True)

    def test_no_synthetic_result_can_pass_physical_or_account_checks(self):
        report, code = self.ops.report(self.node, self.success, {}, self.now)
        self.assertEqual(code, 3)
        self.assertEqual(report["status"], "BLOCKED")
        self.assertFalse(report["physical"])
        self.assertEqual(report["checks"]["fresh_ssh"]["status"], "PASS")
        self.assertEqual(report["checks"]["sftp"]["last_ok_kst"], self.now)
        for key in ("physical_lan", "vpn_registration", "orca_host", "codex_login", "gpu"):
            self.assertEqual(report["checks"][key]["status"], "BLOCKED")
            self.assertIsNone(report["checks"][key]["last_ok_kst"])

    def test_failures_are_distinct_and_preserve_previous_success(self):
        for name in ("vpn_service", "home_exec", "node_mirror", "forwarding", "codex", "sftp"):
            with self.subTest(name=name):
                previous = "2026-12-30T12:00:00+09:00"
                report, code = self.ops.report(self.node, self.success | {name: False},
                                                {name: previous}, self.now)
                self.assertEqual(code, 1)
                self.assertEqual(report["status"], "FAIL")
                self.assertEqual(report["checks"][name]["last_ok_kst"], previous)
                self.assertEqual(report["checks"][name]["status"], "FAIL")
                self.assertEqual(report["checks"]["fresh_ssh"]["status"], "PASS")
        for bad in ({"unknown": True}, {"codex": "untrusted"}, {"fresh_ssh": 1}):
            with self.assertRaises(Invalid):
                self.ops.report(self.node, bad, {}, self.now)

    def test_untrusted_identity_stops_remote_calls_and_raw_errors_never_reach_output(self):
        marker = "private-synthetic-response"
        with patch.object(self.ops, "connect", side_effect=Invalid(marker)), \
             patch.object(self.ops, "session") as remote, patch.object(self.ops, "roundtrip") as copy:
            results = self.ops.probe(self.folder, self.node, "noble-r9700-v1", "0"*64)
            remote.assert_not_called()
            copy.assert_not_called()
        report, status = self.ops.report(self.node, results, {}, self.now)
        self.assertEqual(status, 1)
        self.assertEqual(report["checks"]["host_id"]["status"], "FAIL")
        self.assertEqual(report["checks"]["fresh_ssh"]["status"], "NOT_RUN")
        self.assertEqual(report["checks"]["sftp"]["status"], "NOT_RUN")
        self.assertNotIn(marker, json.dumps(report))

    def test_guest_mismatch_blocks_file_writes_before_tests(self):
        with patch.object(self.ops, "connect", return_value=[]), \
             patch.object(self.ops, "session", return_value="other") as remote, \
             patch.object(self.ops, "roundtrip") as copy, patch.object(self.ops, "forwarding") as tunnel:
            results = self.ops.probe(self.folder, self.node, "noble-r9700-v1", "0"*64)
            self.assertEqual(results, {"host_id": True, "fresh_ssh": False})
            self.assertEqual(remote.call_count, 1)
            copy.assert_not_called()
            tunnel.assert_not_called()

    def test_transfer_error_never_hides_other_diagnostics_or_leaks_details(self):
        def answer(config, command, **kwargs):
            if "tailscale status" in command:
                return "NeedsLogin"
            return "OK"

        with patch.object(self.ops, "connect", return_value=[]), \
             patch.object(self.ops, "session", side_effect=answer), \
             patch.object(self.ops, "roundtrip", side_effect=subprocess.TimeoutExpired("private", 1)), \
             patch.object(self.ops, "forwarding", return_value=True):
            values = self.ops.probe(self.folder, self.node, "noble-r9700-v1", "0"*64)
        self.assertFalse(values["sftp"])
        self.assertTrue(values["vpn_service"])
        self.assertTrue(values["node_mirror"])
        self.assertTrue(values["codex"])
        self.assertNotIn("private", json.dumps(values))

    def test_last_good_is_private_scoped_validated_and_link_safe(self):
        path = self.folder / "last-good.json"
        self.assertEqual(self.ops.history(path, self.manifest), {})
        report, _ = self.ops.report(self.node, self.success, {}, self.now)
        self.ops.save(path, self.manifest, report)
        self.assertEqual(self.ops.history(path, self.manifest)["sftp"], self.now)
        self.assertEqual(path.stat().st_mode & 0o077, 0)
        with self.assertRaises(Invalid):
            self.ops.history(path, "a"*64)
        raw = path.read_bytes()
        path.write_text(raw.decode().replace(self.now, "sensitive"))
        with self.assertRaises(Invalid):
            self.ops.history(path, self.manifest)
        path.write_bytes(raw)
        link = self.folder / "alias"
        link.symlink_to(path)
        for action in (lambda: self.ops.history(link, self.manifest),
                       lambda: self.ops.save(link, self.manifest, report)):
            with self.assertRaises(Invalid):
                action()
        self.assertEqual(path.read_bytes(), raw)
        with patch("os.replace", side_effect=OSError()):
            with self.assertRaises(OSError):
                self.ops.save(path, self.manifest, report)
        self.assertEqual(path.read_bytes(), raw)

    def test_cli_without_lab_or_unrecognised_host_never_connects(self):
        for extra in ([], ["--lab", "--host", "example.invalid"], ["--lab", "--node", "physical"]):
            p = subprocess.run([sys.executable, "-B", "-m", "bmkit", "doctor", *extra],
                               text=True, capture_output=True)
            self.assertEqual(p.returncode, 2)
            self.assertNotIn("example.invalid", p.stdout + p.stderr)

    def test_vpn_status_emits_only_known_state_and_never_enrolls(self):
        for backend, expected in (("NeedsLogin", True), ("Stopped", False), ("Running", False),
                                  ("Unknown", False), ("NeedsLogin\nprivate", False)):
            def answer(config, command, **kwargs):
                if "tailscale status" in command:
                    self.assertIn("--json", command)
                    return backend
                return "OK"
            with self.subTest(backend=backend), patch.object(self.ops, "connect", return_value=[]), \
                 patch.object(self.ops, "session", side_effect=answer) as remote, \
                 patch.object(self.ops, "roundtrip"), patch.object(self.ops, "forwarding", return_value=True):
                values = self.ops.probe(self.folder, self.node, "noble-r9700-v1", "a"*64)
                self.assertIs(values["vpn_unregistered"], expected)
                self.assertNotIn("private", json.dumps(values))
                calls = [call.args[1] for call in remote.call_args_list]
                for forbidden in ("tailscale up", "tailscale login", "codex login", "sudo ", "ssh-keygen"):
                    self.assertFalse(any(forbidden in cmd for cmd in calls))

    def test_remote_self_test_only_uses_loopback_without_opening_a_listener(self):
        from subprocess import CompletedProcess
        with patch.object(self.ops.subprocess, "run",
                          return_value=CompletedProcess([], 0, b"SSH-2.0-OpenSSH_example\r\n")) as invoke:
            self.assertTrue(self.ops.forwarding([]))
            args = invoke.call_args.args[0]
            self.assertEqual(args[args.index("-W")+1], "127.0.0.1:22")
            self.assertNotIn("-R", args)
            self.assertNotIn("-L", args)
            self.assertNotIn("-D", args)
            invoke.return_value = CompletedProcess([], 0, b"untrusted")
            self.assertFalse(self.ops.forwarding([]))

    def test_mirror_never_asserts_orca_client_or_physical_transport(self):
        checks = self.ops.report(self.node, self.success, {}, self.now)[0]["checks"]
        self.assertEqual(checks["node_mirror"]["status"], "PASS")
        for name in ("orca_runtime", "orca_terminal", "vpn_transport", "queue"):
            with self.subTest(name=name):
                self.assertEqual(checks[name]["status"], "BLOCKED")
                self.assertIsNone(checks[name]["last_ok_kst"])

    def test_legacy_mirror_time_does_not_become_an_orca_connection(self):
        path = self.folder / "last-good.json"
        for names in (["orca_runtime"], ["node_mirror"], ["orca_runtime", "node_mirror"]):
            path.write_text(json.dumps({"manifest": self.manifest,
                                        "success": dict.fromkeys(names, self.now)}))
            original = path.read_bytes()
            if len(names) == 2:
                with self.assertRaises(Invalid):
                    self.ops.history(path, self.manifest)
            else:
                self.assertEqual(self.ops.history(path, self.manifest), {"node_mirror": self.now})
            self.assertEqual(path.read_bytes(), original)

    def test_rejects_impossible_order_and_future_history(self):
        for facts in ({"host_id": False, "fresh_ssh": True}, {"host_id": True, "sftp": True},
                      self.success | {"fresh_ssh": False}, self.success | {"codex": None}):
            with self.subTest(facts=facts), self.assertRaises(Invalid):
                self.ops.report(self.node, facts, {}, self.now)
        with self.assertRaises(Invalid):
            self.ops.report(self.node, self.success, {"sftp": "2027-01-01T00:00:00+09:00"}, self.now)

    def test_workspace_check_only_reads_an_owned_real_directory(self):
        import os
        import shlex
        work = self.folder / "bm-setup"
        def run():
            args = shlex.split(self.ops.WORKDIR)
            self.assertEqual(args[:2], ["python3", "-IB"])
            p = subprocess.run([sys.executable, *args[1:]], capture_output=True, text=True,
                               env={"HOME": str(self.folder)}, check=True)
            self.assertEqual(p.stderr, "")
            return p.stdout.strip()

        self.assertEqual(run(), "MISSING")
        self.assertFalse(work.exists())
        with tempfile.TemporaryDirectory() as other:
            work.symlink_to(other, target_is_directory=True)
            self.assertEqual(run(), "UNSAFE")
            work.unlink()
        work.write_text("untouched")
        self.assertEqual(run(), "UNSAFE")
        self.assertEqual(work.read_text(), "untouched")
        work.unlink()
        work.mkdir(mode=0o700)
        self.assertEqual(run(), "OK")
        self.assertEqual(list(work.iterdir()), [])
        self.assertEqual(work.stat().st_uid, os.getuid())

    def test_workspace_absence_blocks_only_that_check(self):
        for answer, expected, code in (("MISSING", "BLOCKED", 3), ("UNSAFE", "FAIL", 1),
                                       ("OK", "PASS", 3), ("other", "FAIL", 1)):
            def execute(config, cmd):
                if cmd == self.ops.WORKDIR:
                    return answer
                return "NeedsLogin" if "tailscale status" in cmd else "OK"
            with self.subTest(answer=answer), patch.object(self.ops, "connect", return_value=[]), \
                 patch.object(self.ops, "session", side_effect=execute), \
                 patch.object(self.ops, "roundtrip", return_value=None), \
                 patch.object(self.ops, "forwarding", return_value=True):
                facts = self.ops.probe(self.folder, self.node, "noble-r9700-v1", "a"*64)
                report, actual = self.ops.report(self.node, facts, {}, self.now)
                self.assertEqual(report["checks"]["workdir"]["status"], expected)
                self.assertEqual(report["checks"]["codex"]["status"], "PASS")
                self.assertEqual(actual, code)
