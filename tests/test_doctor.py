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
        error = subprocess.CalledProcessError(1, ["ssh-keyscan"], stderr=marker.encode())
        with patch.object(self.ops, "connect", side_effect=error), \
             patch.object(self.ops, "session") as remote, patch.object(self.ops, "roundtrip") as copy:
            results, _ = self.ops.probe(self.folder, self.node, "noble-r9700-v1", "0"*64)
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
            results, _ = self.ops.probe(self.folder, self.node, "noble-r9700-v1", "0"*64)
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
            values, _ = self.ops.probe(self.folder, self.node, "noble-r9700-v1", "0"*64)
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
                values, _ = self.ops.probe(self.folder, self.node, "noble-r9700-v1", "a"*64)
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
            args[3] = args[3].replace('PARENT = Path("/home") / "bluemango"', 'PARENT = Path.home()')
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
        self.assertEqual(run(), "DIFFERENT")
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
                facts, _ = self.ops.probe(self.folder, self.node, "noble-r9700-v1", "a"*64)
                report, actual = self.ops.report(self.node, facts, {}, self.now)
                self.assertEqual(report["checks"]["workdir"]["status"], expected)
                self.assertEqual(report["checks"]["codex"]["status"], "PASS")
                self.assertEqual(actual, code)

    def preparation(self):
        folder = self.folder / "run-install"
        folder.mkdir()
        (self.folder / "receipt.json").write_text(json.dumps({"manifest": self.manifest}))
        return folder / "last-good.json"

    def diagnose(self):
        return self.ops.doctor(self.folder, self.node, "noble-r9700-v1", "a"*64)

    def test_connectivity_failure_classes_and_auth_recovery_use_new_sessions(self):
        from bmkit.labcheck import DEST, options
        path = self.preparation()
        earlier = "2025-07-01T07:00:00+09:00"
        self.ops.save(path, self.manifest, self.ops.report(self.node, self.success, {}, earlier)[0])
        config = options(path.parent, 23234)
        marker = "private-synthetic-detail"

        def failed(message):
            return subprocess.CalledProcessError(255, "ssh", stderr=(marker + "\n" + message).encode())

        for cause, reason in ((failed("Permission denied (publickey)."), "SSH_AUTH"),
                              (failed("Network is unreachable"), "NETWORK"),
                              (failed("Host key verification failed."), "HOST_KEY_MISMATCH"),
                              (subprocess.TimeoutExpired(marker, 9), "SSH_TIMEOUT"),
                              (failed(marker), "CHECK_GUEST")):
            before = path.read_bytes()
            with self.subTest(reason=reason), patch.object(self.ops, "preflight"), \
                 patch.object(self.ops, "connect", return_value=config), \
                 patch.object(subprocess, "run", side_effect=cause) as invoke:
                result, code = self.diagnose()
                self.assertEqual(code, 1)
                self.assertEqual(result["checks"]["fresh_ssh"], {
                    "status": "FAIL", "reason": reason, "last_ok_kst": earlier})
                self.assertNotIn(marker, json.dumps(result))
                self.assertEqual(result["checks"]["sftp"]["status"], "NOT_RUN")
                self.assertEqual(invoke.call_count, 1)
                args = invoke.call_args.args[0]
                self.assertEqual(args[:-1], ["ssh", *config, "-T", DEST])
                for setting in ("StrictHostKeyChecking=yes", "ControlMaster=no", "ControlPath=none",
                                "ForwardAgent=no", "IdentityAgent=none", "BatchMode=yes"):
                    self.assertIn(setting, args)
                self.assertNotIn(marker.encode(), path.read_bytes())
                self.assertEqual(json.loads(before)["success"]["sftp"],
                                 self.ops.history(path, self.manifest)["sftp"])

        def answer(args, **kwargs):
            self.assertEqual(args[:-1], ["ssh", *config, "-T", DEST])
            data = b"NeedsLogin" if "tailscale status" in args[-1] else b"OK"
            return subprocess.CompletedProcess(args, 0, data)
        with patch.object(self.ops, "preflight"), patch.object(self.ops, "connect", return_value=config), \
             patch.object(subprocess, "run", side_effect=answer) as invoke, \
             patch.object(self.ops, "roundtrip", return_value=None), \
             patch.object(self.ops, "forwarding", return_value=True):
            report, code = self.diagnose()
            self.assertEqual(code, 3)
            self.assertGreater(invoke.call_count, 1)
            self.assertEqual(report["checks"]["fresh_ssh"]["status"], "PASS")
            self.assertGreater(self.ops.history(path, self.manifest)["fresh_ssh"], earlier)

    def test_host_key_change_stops_before_any_remote_operation(self):
        path = self.preparation()
        with patch.object(self.ops, "preflight"), patch.object(self.ops, "connect",
             side_effect=Invalid("HOST_ID")), patch.object(subprocess, "run") as remote:
            report, code = self.diagnose()
            remote.assert_not_called()
            self.assertEqual(code, 1)
            self.assertEqual(report["checks"]["host_id"]["reason"], "HOST_KEY_MISMATCH")
            self.assertEqual(report["checks"]["fresh_ssh"]["status"], "NOT_RUN")
            self.assertEqual(self.ops.history(path, self.manifest), {})

    def test_updated_history_during_probe_stops_before_replacement(self):
        path = self.preparation()
        changed = json.dumps({"manifest": "b"*64, "success": {}})
        def connect(*args):
            path.write_text(changed)
            raise Invalid("HOST_ID")
        with patch.object(self.ops, "preflight"), patch.object(self.ops, "connect", side_effect=connect):
            with self.assertRaises(Invalid):
                self.diagnose()
        self.assertEqual(path.read_text(), changed)

    def test_legacy_workdir_future_time_is_rejected_before_migration(self):
        path = self.preparation()
        original = json.dumps({"manifest": self.manifest,
                               "success": {"workdir": "9999-01-01T00:00:00+09:00"}})
        path.write_text(original)
        with (patch.object(self.ops, "preflight"),
              patch.object(self.ops, "probe", return_value=(self.success, {})),
              self.assertRaisesRegex(Invalid, "^HISTORY$")):
            self.diagnose()
        self.assertEqual(path.read_text(), original)

    def test_history_changes_hidden_by_migration_are_preserved(self):
        path = self.preparation()
        empty = {"manifest": self.manifest, "success": {}}
        for before, after in (
            ({"success": {"workdir": "2020-01-01T00:00:00+09:00"}},
             {"success": {"workdir": "2020-01-02T00:00:00+09:00"}}),
            ({}, {"workdir_policy": "access-v1"}),
            ({"success": {"orca_runtime": self.now}}, {"success": {"node_mirror": self.now}}),
        ):
            path.write_text(json.dumps(empty | before))
            changed = json.dumps(empty | after)

            def probe(*args):
                path.write_text(changed)
                return self.success, {}

            with (self.subTest(change=after), patch.object(self.ops, "preflight"),
                  patch.object(self.ops, "probe", side_effect=probe)):
                with self.assertRaisesRegex(Invalid, "^HISTORY_CHANGED$"):
                    self.diagnose()
                self.assertEqual(path.read_text(), changed)

    def test_normal_legacy_migration_excludes_only_old_workdir_success(self):
        path = self.preparation()
        old = "2020-01-01T00:00:00+09:00"
        path.write_text(json.dumps({"manifest": self.manifest,
                                    "success": {"workdir": old, "sftp": old}}))
        with (patch.object(self.ops, "preflight"),
              patch.object(self.ops, "probe", return_value=({"host_id": True, "fresh_ssh": False}, {}))):
            result, code = self.diagnose()
        self.assertEqual(code, 1)
        self.assertIsNone(result["checks"]["workdir"]["last_ok_kst"])
        self.assertEqual(result["checks"]["sftp"]["last_ok_kst"], old)
        self.assertEqual(json.loads(path.read_text())["workdir_policy"], "access-v1")
        self.assertEqual(self.ops.history(path, self.manifest)["sftp"], old)
        self.assertNotIn("workdir", self.ops.history(path, self.manifest))

    def test_busy_diagnosis_stops_without_outbound_attempt_or_history(self):
        import fcntl
        import os
        path = self.preparation()
        lock = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, lock)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with patch.object(self.ops, "preflight"), patch.object(self.ops, "connect",
             side_effect=Invalid("HOST_ID")) as start:
            with self.assertRaisesRegex(Invalid, "DOCTOR_BUSY"):
                self.diagnose()
            start.assert_not_called()
        self.assertFalse(path.exists())

    def test_ssh_and_sftp_share_serial_trust_and_ignore_missing_gpu_and_queue(self):
        import base64
        import hashlib
        from bmkit.labcheck import DEST, authenticate, options
        path = self.preparation()
        config = options(path.parent, 23234)
        raw = b"synthetic-host"
        row = b"[127.0.0.1]:23234 ssh-ed25519 " + base64.b64encode(raw) + b"\n"
        fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
        transfers = []

        def connect(*args):
            return authenticate(path.parent, 23234, fingerprint)

        def respond(args, **kwargs):
            if args[0] == "ssh-keyscan":
                return subprocess.CompletedProcess(args, 0, row)
            self.assertEqual((path.parent / "known_hosts").read_bytes(), row)
            self.assertEqual(args[1:len(config)+1], config)
            if args[0] == "sftp":
                self.assertEqual(args[-3:], ["-b", "-", DEST])
                source = (Path(kwargs["cwd"]) / "input").read_bytes()
                transfers.append(len(source))
                (Path(kwargs["cwd"]) / "output").write_bytes(source if len(transfers) == 1 else b"bad")
                return subprocess.CompletedProcess(args, 0)
            self.assertEqual(args[0], "ssh")
            if "-W" in args:
                return subprocess.CompletedProcess(args, 0, b"SSH-2.0-OpenSSH_test")
            self.assertEqual(args[-2], DEST)
            command = args[-1]
            if command == self.ops.WORKDIR:
                # 공개 프로필 파일 이름만 제외한다. 드라이버나 큐 명령은 여전히 금지한다.
                for name in ("profiles/gpus/r9700.json", "schema/gpu.json",
                             "roles/queue.json", "roles/worker.json"):
                    command = command.replace(name, "")
            self.assertNotRegex(command, "rocm|gpu|queue|worker")
            data = b"NeedsLogin" if "tailscale status" in args[-1] else b"OK"
            return subprocess.CompletedProcess(args, 0, data)

        with patch.object(self.ops, "preflight"), patch.object(self.ops, "connect", side_effect=connect), \
             patch.object(subprocess, "run", side_effect=respond):
            first, code = self.diagnose()
            self.assertEqual(code, 3)
            self.assertEqual(first["checks"]["sftp"]["status"], "PASS")
            second, code = self.diagnose()
            self.assertEqual(code, 1)
            self.assertEqual(second["checks"]["sftp"]["status"], "FAIL")
            self.assertEqual(second["checks"]["sftp"]["last_ok_kst"], first["observed_kst"])
            self.assertEqual(transfers, [16384, 16384])
            for name in ("fresh_ssh", "codex", "forwarding"):
                self.assertEqual(second["checks"][name]["status"], "PASS")
            for name in ("gpu", "queue"):
                self.assertEqual(second["checks"][name]["status"], "BLOCKED")

    def test_missing_or_invalid_local_identity_is_input_error_and_keeps_history(self):
        import io
        from bmkit.__main__ import main
        from bmkit.labcheck import client_identity
        path = self.preparation()
        self.ops.save(path, self.manifest, self.ops.report(self.node, self.success, {}, self.now)[0])
        before = path.read_bytes(), path.stat().st_ino
        args = ["bmkit", "doctor", "--lab", "--prepared", str(self.folder), "--node", self.node,
                "--release", "noble-r9700-v1", "--sha256", "a"*64]
        for condition in ("missing", "empty", "keygen", "invalid"):
            if condition == "empty":
                (self.folder / "lab-key").touch(mode=0o600)
            def local(*unused):
                if condition == "keygen":
                    raise subprocess.CalledProcessError(1, ["ssh-keygen"], stderr=b"private")
                if condition == "invalid":
                    raise Invalid("KEY")
                client_identity(self.folder, {})
            with self.subTest(condition=condition), patch.object(sys, "argv", args), \
                 patch.object(self.ops, "preflight"), patch.object(self.ops, "connect", side_effect=local), \
                 patch.object(subprocess, "run") as remote, \
                 patch.object(sys, "stdout", new_callable=io.StringIO) as out, \
                 patch.object(sys, "stderr", new_callable=io.StringIO) as err:
                self.assertEqual(main(), 2)
                self.assertEqual(out.getvalue(), "")
                self.assertNotIn("private", err.getvalue())
                self.assertNotIn(str(self.folder), err.getvalue())
                self.assertNotIn("BUILDER", err.getvalue())
                remote.assert_not_called()
                self.assertEqual((path.read_bytes(), path.stat().st_ino), before)

    def test_remote_scan_failure_stays_a_diagnostic(self):
        self.preparation()
        for error, reason in ((subprocess.CalledProcessError(1, ["ssh-keyscan"]), "KEYSCAN_FAILED"),
                              (subprocess.TimeoutExpired(["ssh-keyscan"], 1), "SSH_TIMEOUT"),
                              (Invalid("HOST_CHANGED"), "HOST_KEY_MISMATCH")):
            with self.subTest(reason=reason), patch.object(self.ops, "preflight"), \
                 patch.object(self.ops, "connect", side_effect=error), patch.object(self.ops, "session") as call:
                result, code = self.diagnose()
                self.assertEqual(code, 1)
                self.assertEqual(result["checks"]["host_id"]["reason"], reason)
                call.assert_not_called()

    def test_mid_diagnosis_identity_change_stops_all_later_sessions_and_keeps_history(self):
        path = self.preparation()
        earlier = "2000-01-01T00:00:00+09:00"
        good, _ = self.ops.report(self.node, self.success, {}, earlier)
        self.ops.save(path, self.manifest, good)
        before = path.read_bytes(), path.stat().st_ino
        stages = ["fresh_ssh", *self.ops.commands("noble-r9700-v1"), "workdir",
                  "vpn_unregistered", "sftp", "forwarding"]
        self.assertEqual(set(stages), self.ops.PROBES.keys() - {"host_id"})
        message = b"synthetic-private-detail\nHost key verification failed.\r\n"
        for index, name in enumerate(stages):
            calls = []

            def run(args, **kwargs):
                stage = stages[len(calls)]
                calls.append(stage)
                self.assertEqual(args[0], "sftp" if stage == "sftp" else "ssh")
                self.assertEqual("-W" in args, stage == "forwarding")
                self.assertEqual(args[-1] == self.ops.WORKDIR, stage == "workdir")
                if stage == name:
                    # SFTP는 원인이 출력된 뒤 종료 문구가 뒤따를 수 있다.
                    detail = message + (b"Connection closed.\n" if args[0] == "sftp" else b"")
                    failed = subprocess.CompletedProcess(args, 1 if args[0] == "sftp" else 255,
                                                         b"", detail)
                    if kwargs.get("check"):
                        failed.check_returncode()
                    return failed
                if args[0] == "sftp":
                    root = Path(kwargs["cwd"])
                    (root / "output").write_bytes((root / "input").read_bytes())
                output = b"NeedsLogin" if "tailscale status" in args[-1] else b"OK"
                return subprocess.CompletedProcess(args, 0, output)

            with self.subTest(name=name), patch.object(self.ops, "preflight"), \
                 patch.object(self.ops, "connect", return_value=[]), patch.object(subprocess, "run",
                 side_effect=run):
                result, status = self.diagnose()
                self.assertEqual(calls, stages[:index+1])
                self.assertEqual(status, 1)
                for failure in ("host_id", name):
                    self.assertEqual(result["checks"][failure]["status"], "FAIL")
                    self.assertEqual(result["checks"][failure]["reason"], "HOST_KEY_MISMATCH")
                for skipped in stages[index+1:]:
                    self.assertEqual(result["checks"][skipped]["status"], "NOT_RUN")
                self.assertNotIn("synthetic-private", json.dumps(result))
                for key in self.ops.PROBES:
                    self.assertEqual(result["checks"][key]["last_ok_kst"], earlier, key)
                self.assertEqual((path.read_bytes(), path.stat().st_ino), before)

    def test_nonidentity_command_failure_does_not_suppress_independent_probes(self):
        self.preparation()
        def command(config, text):
            if "ssh.service" in text:
                raise subprocess.CalledProcessError(1, "ssh", stderr=b"service inactive")
            return "NeedsLogin" if "tailscale status" in text else "OK"

        with patch.object(self.ops, "preflight"), patch.object(self.ops, "connect", return_value=[]), \
             patch.object(self.ops, "session", side_effect=command), \
             patch.object(self.ops, "roundtrip", return_value=None), \
             patch.object(self.ops, "forwarding", return_value=True):
            result, status = self.diagnose()
            self.assertEqual(status, 1)
            self.assertEqual(result["checks"]["ssh_service"]["reason"], "CHECK_SSH")
            for key in ("host_id", "codex", "sftp", "forwarding"):
                self.assertEqual(result["checks"][key]["status"], "PASS")

    def test_key_warning_and_trailing_sftp_message_do_not_hide_identity_change(self):
        for detail in (b"ssh: Host key verification failed.\r\nConnection closed.\r\n",
                       b"WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n",
                       "Host key verification failed.\n"):
            with self.subTest(detail=detail):
                err = subprocess.CalledProcessError(255, "ssh", stderr=detail)
                self.assertEqual(self.ops.connection_error(err), "HOST_KEY_MISMATCH")
        bad = self.success | {"sftp": False}
        for failures in ({"sftp": "private"}, {"fresh_ssh": "NETWORK"}, ["sftp"]):
            with self.subTest(failures=failures), self.assertRaises(Invalid):
                self.ops.report(self.node, bad, {}, self.now, failures)

    def test_workspace_requires_owner_private_writes_and_full_access(self):
        import os
        import stat
        from types import SimpleNamespace

        # 합성 메타데이터만 바꾼다. 호스트의 소유권·권한을 바꾸거나 관리자 권한에 의존하지 않는다.
        from bmkit import workspace
        work = self.folder / "bm-setup"
        work.mkdir()
        for mode, owner, access, expected in (
            (0o700, 7, True, "OK"), (0o755, 7, True, "OK"),
            (0o775, 7, True, "UNSAFE"), (0o757, 7, True, "UNSAFE"),
            (0o700, 8, True, "UNSAFE"), (0o500, 7, False, "UNSAFE"),
            (0o600, 7, False, "UNSAFE"), (0o700, 7, False, "UNSAFE"),
        ):
            metadata = SimpleNamespace(st_uid=owner, st_mode=stat.S_IFDIR | mode)
            with (self.subTest(mode=oct(mode), owner=owner, access=access),
                  patch.object(Path, "lstat", return_value=metadata),
                  patch.object(os, "geteuid", return_value=7),
                  patch.object(os, "access", return_value=access) as check):
                if expected == "OK":
                    self.assertIs(workspace.directory(work), metadata)
                else:
                    with self.assertRaises(ValueError):
                        workspace.directory(work)
                if owner == 7 and not mode & 0o022:
                    check.assert_called_once_with(work, os.R_OK | os.W_OK | os.X_OK)

    def test_guest_identity_requires_all_lab_markers_before_success(self):
        for node, board in (("node01", "LAB-BOARD-01"), ("node02", "LAB-BOARD-02")):
            with self.subTest(node=node):
                steps = self.ops.guest_identity(node).split(" && ")
                self.assertEqual(steps[-1], "echo OK")
                self.assertCountEqual(steps[:-1], [
                    f'test "$(hostname)" = {node}', 'test "$(id -un)" = bluemango',
                    'test "$(cat /sys/class/dmi/id/sys_vendor)" = QEMU',
                    f'test "$(cat /sys/class/dmi/id/board_name)" = {board}',
                    "test -c /dev/virtio-ports/org.bmkit.lab",
                    "systemctl is-active --quiet bm-firstboot.service",
                ])

    def test_atomic_rejects_shared_history_before_replacement(self):
        history = self.folder / "last-good.json"
        history.write_bytes(b"original")
        alias = self.folder / "another"
        alias.hardlink_to(history)
        with self.assertRaisesRegex(Invalid, "OUTPUT"):
            self.ops.atomic(history, b"replacement")
        self.assertTrue(history.samefile(alias))
        self.assertEqual(alias.read_bytes(), b"original")

    def test_linked_run_directory_is_rejected_before_lock_or_connection(self):
        (self.folder / "receipt.json").write_text(json.dumps({"manifest": self.manifest}))
        other = self.folder / "other"
        other.mkdir()
        (self.folder / "run-install").symlink_to(other, target_is_directory=True)
        with patch.object(self.ops, "preflight"), patch.object(self.ops, "connect") as connect:
            with self.assertRaises((Invalid, OSError)) as failure:
                self.diagnose()
            self.assertIsInstance(failure.exception, Invalid)
            self.assertEqual(str(failure.exception), "PROVENANCE")
            connect.assert_not_called()
        self.assertEqual(list(other.iterdir()), [])

    def test_workspace_comparison_is_independent_of_access_and_stage(self):
        for token, access, match, stage, rc in (
            ("OK", "PASS", "MATCH", False, 3),
            ("OK+STAGED", "PASS", "MATCH", True, 3),
            ("DIFFERENT", "PASS", "DIFFERENT", False, 3),
            ("DIFFERENT+STAGED", "PASS", "DIFFERENT", True, 3),
            ("MISSING+STAGED", "BLOCKED", "NOT_RUN", True, 3),
            ("PARENT_MISSING", "BLOCKED", "NOT_RUN", None, 3),
            ("UNSAFE", "FAIL", "NOT_RUN", None, 1),
        ):
            with self.subTest(token=token), patch.object(self.ops, "session", return_value=token):
                probe = dict(self.ops.checks([], self.node, "noble-r9700-v1"))["workdir"]
                result, actual = self.ops.report(self.node, self.success | {"workdir": probe()}, {}, self.now)
                check = result["checks"]["workdir"]
                self.assertEqual(actual, rc)
                self.assertEqual(check["status"], access)
                self.assertEqual(check["deployment"], match)
                self.assertIs(check["staging_present"], stage)
                if token == "PARENT_MISSING":
                    self.assertEqual(check["reason"], "PARENT_REQUIRED")

    def test_unknown_workdir_status_cannot_be_reported_as_missing(self):
        with self.assertRaisesRegex(Invalid, "^PROBES$"):
            self.ops.report(self.node, self.success | {"workdir": "MISSING+OTHER"}, {}, self.now)

    def test_history_rejects_unknown_policy_even_without_workdir_success(self):
        path = self.folder / "last-good.json"
        value = {"manifest": self.manifest, "success": {"sftp": self.now}, "workdir_policy": "unknown"}
        path.write_text(json.dumps(value))
        with self.assertRaisesRegex(Invalid, "^HISTORY$"):
            self.ops.history(path, self.manifest)
        self.assertEqual(json.loads(path.read_text()), value)

    def test_workdir_history_is_bound_to_the_new_access_policy(self):
        path = self.folder / "last-good.json"
        old = {"manifest": self.manifest, "success": {"sftp": self.now, "workdir": self.now}}
        path.write_text(json.dumps(old))
        self.assertEqual(self.ops.history(path, self.manifest), {"sftp": self.now})
        self.assertEqual(json.loads(path.read_text()), old)
        result, _ = self.ops.report(self.node, self.success, {}, self.now)
        self.ops.save(path, self.manifest, result)
        self.assertEqual(self.ops.history(path, self.manifest)["workdir"], self.now)
