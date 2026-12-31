"""실물이나 등록 계정을 사용하지 않는 운영 명령 회귀 시험."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from bmkit.validation import Invalid


class Ops(unittest.TestCase):
    def setUp(self):
        from bmkit import ops
        self.ops = ops
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.record = dict(manifest="a"*64, image="b"*64, plan="c"*64)
        self.before = {"current": "installed", "previous": None}
        self.node, self.release = "node02", "noble-r9700-v1"

    def bundle(self, root=None):
        root = root or self.root
        folder = root / "run-install"
        folder.mkdir()
        (folder / "known_hosts").write_bytes(b"synthetic host identity\n")
        (folder / "spent").write_text(self.record["manifest"] + "\n")
        (folder / "port").write_bytes(b"10022\n")
        (root / "receipt.json").write_text(json.dumps(self.record))
        return folder

    def preview(self, profile="mirror"):
        return self.ops.preview(self.node, self.release, self.record, self.before, profile)

    def test_plan_has_risk_and_recovery_without_auth_material_or_identifiers(self):
        plan = self.preview()
        self.assertFalse(plan["reboot"])
        self.assertFalse(plan["physical"])
        self.assertTrue(plan["changes"])
        self.assertIn("rollback", plan["recovery"])
        self.assertTrue(plan["risk"])
        self.assertNotIn("a"*64, json.dumps(plan))
        self.assertEqual(self.preview("installed")["changes"], [])
        self.assertNotEqual(plan["id"], self.preview("installed")["id"])

    def test_request_is_bound_to_image_manifest_plan_and_current_revision(self):
        plan = self.preview()
        file = self.root / "proposal.json"
        self.ops.stage(file, plan, self.record)
        self.ops.validate_stage(file, plan)
        for name in ("manifest", "image", "plan"):
            with self.subTest(field=name):
                original = self.record[name]
                self.record[name] = "f"*64
                with self.assertRaises(Invalid):
                    self.ops.validate_stage(file, self.preview())
                self.record[name] = original
        self.before = {"current": "mirror", "previous": "installed"}
        with self.assertRaises(Invalid):
            self.ops.validate_stage(file, self.preview())
        file.write_text(json.dumps(plan | {"dangerous": True}))
        with self.assertRaises(Invalid):
            self.ops.validate_stage(file, plan)

    def test_runtime_rejects_unknown_scope_and_separate_head(self):
        for key, release, profile in (("node03", self.release, "mirror"),
                                      ("node02", "new", "installed"),
                                      ("node02", self.release, "elsewhere")):
            with self.assertRaises(ValueError):
                self.ops.preview(key, release, self.record, self.before, profile)
        with patch.object(self.ops, "source", return_value="changed source"):
            different = self.preview()
        self.assertNotEqual(different["id"], self.preview()["id"])

    def test_guest_program_never_accepts_nonlab_input_or_runs_on_host(self):
        for row in ({"command":"apply", "manifest":"a"*64, "node":"node02", "runtime":"installed"},
                    {"command":"rollback", "host":"not-permitted"}, {"command":"shell"}):
            result = subprocess.run([sys.executable, "-IB", "-c", self.ops.source()],
                                    input=json.dumps(row)+"\n", capture_output=True, text=True,
                                    cwd=self.root, timeout=30)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("not-permitted", result.stdout + result.stderr)
            self.assertFalse(list(self.root.iterdir()))

    def test_new_session_must_validate_target_tool_and_sftp_before_commit(self):
        with patch.object(self.ops, "session", side_effect=["OK", "v24.22.3\ncodex-cli 0.180.0"]) as remote, \
             patch.object(self.ops, "roundtrip") as transfer:
            self.assertTrue(self.ops.verify([], self.node, "mirror"))
            transfer.assert_called_once()
            self.assertGreaterEqual(remote.call_count, 2)
            command = remote.call_args.args[1]
            for text in (".bmkit-lab/active", "codex", "node", "--version", "mirror"):
                self.assertIn(text, command)
            remote.side_effect = None
            remote.return_value = "mismatch"
            self.assertFalse(self.ops.verify([], self.node, "mirror"))
            transfer.assert_called_once()
            remote.side_effect = ["OK", "v24.22.3\ncodex-cli 0.180.0"]
            transfer.side_effect = subprocess.CalledProcessError(1, "sftp")
            self.assertFalse(self.ops.verify([], self.node, "installed"))

    def test_no_action_without_explicit_lab_bundle_or_release(self):
        for action in ("apply", "rollback", "doctor"):
            for extras in ([], ["--lab", "--node", self.node], ["--host", "blocked.invalid"]):
                p = subprocess.run([sys.executable, "-B", "-m", "bmkit", action, *extras],
                                   capture_output=True, text=True)
                self.assertEqual(p.returncode, 2)
                self.assertNotIn("blocked.invalid", p.stderr + p.stdout)

    def test_same_five_commands_keep_install_and_operations_separate(self):
        from bmkit.__main__ import execute
        args = ["--lab", "--node", self.node, "--release", self.release,
                "--prepared", str(self.root), "--sha256", "a"*64]
        for mode in ("plan", "prepare", "apply", "rollback"):
            profile = None if mode == "rollback" else "mirror"
            options = [] if not profile else ["--runtime", profile]
            with self.subTest(mode=mode), patch.object(sys, "argv", ["bmkit", mode, *args, *options]), \
                 patch.object(self.ops, "operation", return_value=({}, 0)) as call:
                self.assertEqual(execute(), ({}, 0))
                call.assert_called_once_with(mode, self.root, self.node, self.release, "a"*64, profile)
        for mode, extras in (("plan", ["--local", "unrelated"]), ("apply", []),
                             ("prepare", ["--cache", "wrong"]), ("rollback", ["--runtime","mirror"]),
                             ("plan", ["--output", "abuse"])):
            with self.subTest(mode=mode), patch.object(sys, "argv", ["bmkit", mode, *args, *extras]), \
                 patch.object(self.ops, "operation") as call, self.assertRaises(Invalid):
                execute()
            call.assert_not_called()

    def test_preview_prepare_apply_rollback_and_pending_recovery_dispatch(self):
        self.bundle()
        args = (self.root, self.node, self.release, self.record["image"])
        active = {"current": "mirror", "previous": "installed"}
        with patch.object(self.ops, "connect", return_value=[]), \
             patch.object(self.ops, "session", return_value="OK"), \
             patch.object(self.ops, "remote") as call:
            call.return_value = self.before
            self.assertEqual(self.ops.operation("plan", *args, "mirror")[0], self.preview())
            self.assertEqual({p.name for p in (self.root / "run-install").iterdir()},
                             {"spent", "port", "known_hosts"})
            with self.assertRaises((Invalid, OSError)):
                self.ops.operation("apply", *args, "mirror")
            self.assertEqual(call.call_args.args[3], "plan")
            self.ops.operation("prepare", *args, "mirror")
            call.side_effect = [self.before, active, active, {"current":"installed","previous":"mirror"}]
            actual = self.ops.operation("apply", *args, "mirror")[0]
            self.assertTrue(actual["reconnected"])
            self.assertEqual(actual["state"], active)
            self.assertEqual(self.ops.operation("rollback", *args, None)[0]["state"]["current"], "installed")
            call.side_effect = [None, None, active, active]
            with self.assertRaisesRegex(Invalid, "PENDING"):
                self.ops.operation("apply", *args, "installed")
            with patch.object(self.ops, "verify", return_value=True):
                self.assertEqual(self.ops.operation("rollback", *args, None)[0]["action"], "recover")
                self.assertEqual([item.args[3] for item in call.call_args_list[-3:]],
                                 ["plan", "recover", "plan"])

    def test_unrecognised_or_untrusted_vm_stops_before_management(self):
        self.bundle()
        with patch.object(self.ops, "connect", return_value=[]), \
             patch.object(self.ops, "session", return_value="wrong"), \
             patch.object(self.ops, "remote") as call, self.assertRaises(Invalid):
            self.ops.operation("apply", self.root, self.node, self.release, self.record["image"], "mirror")
        call.assert_not_called()

    def test_exclusive_run_folder_before_opening_any_connection(self):
        from bmkit import managed
        folder = self.bundle()
        args = (self.root, self.node, self.release, self.record["image"], "mirror")
        with patch.object(self.ops, "connect", return_value=[]) as connect, \
             patch.object(self.ops, "session", return_value="OK"), \
             patch.object(self.ops, "remote", return_value=self.before):
            with managed.exclusive(folder), self.assertRaises((Invalid, BlockingIOError)):
                self.ops.operation("prepare", *args)
            connect.assert_not_called()
            folder.rename(self.root / "other")
            folder.symlink_to(self.root / "other")
            with self.assertRaises(ValueError):
                self.ops.operation("prepare", *args)
            connect.assert_not_called()
            self.assertFalse((folder / "proposal.json").exists())

    def test_evidence_change_after_state_query_prevents_any_action(self):
        folder = self.bundle()
        args = (self.root, self.node, self.release, self.record["image"])
        plan = self.preview()
        proposal = folder / "proposal.json"
        self.ops.stage(proposal, plan, self.record)
        original = proposal.read_bytes()
        for mode in ("prepare", "apply", "rollback"):
            runtime = {"prepare": "installed", "apply": "mirror", "rollback": None}[mode]
            for path in (self.root / "receipt.json", folder / "spent", folder / "known_hosts",
                         folder / "port"):
                content = path.read_bytes()

                def run(*args, **kwargs):
                    self.assertEqual(args[3], "prepare" if mode == "prepare" else "plan")
                    path.write_bytes(b"altered")
                    if mode == "rollback":
                        return {"current": "installed", "previous": "mirror"}
                    return self.before

                with self.subTest(mode=mode, field=path.name), \
                     patch.object(self.ops, "connect", return_value=[]), \
                     patch.object(self.ops, "session", return_value="OK"), \
                     patch.object(self.ops, "remote", side_effect=run) as remote:
                    try:
                        with self.assertRaises((Invalid, ValueError)):
                            self.ops.operation(mode, *args, runtime)
                        self.assertEqual(remote.call_count, 1)
                        self.assertEqual(proposal.read_bytes(), original)
                        self.assertEqual(path.read_bytes(), b"altered")
                    finally:
                        path.write_bytes(content)
                        if proposal.read_bytes() != original:
                            proposal.write_bytes(original)

    def test_each_new_session_requires_unchanged_identity_evidence(self):
        for changed in (0, 1, 2, 3):
            calls = []

            def step(name):
                def check(*args):
                    calls.append(name)
                    if name == "ssh" and "--version" in args[1]:
                        return "v24.22.3\ncodex-cli 0.180.0"
                    return "OK"
                return check

            def guard():
                if len(calls) == changed:
                    raise Invalid("INPUT_CHANGED")

            with self.subTest(after=changed), patch.object(self.ops, "session", side_effect=step("ssh")), \
                 patch.object(self.ops, "roundtrip", side_effect=step("sftp")):
                self.assertFalse(self.ops.verify([], self.node, "mirror", guard=guard))
                self.assertEqual(calls, ["ssh", "ssh", "sftp"][:changed])

    def test_message_dispatch_rechecks_inputs_before_starting_ssh(self):
        with patch.object(self.ops.subprocess, "Popen", side_effect=AssertionError("opened")) as start:
            def changed():
                raise Invalid("INPUT_CHANGED")

            with self.assertRaisesRegex(Invalid, "INPUT_CHANGED"):
                self.ops.remote([], self.node, "a"*64, "apply", "mirror", self.before, guard=changed)
            start.assert_not_called()

    def test_input_change_during_new_session_prevents_commit(self):
        import io
        from unittest.mock import MagicMock

        folder = self.bundle()
        args = (self.root, self.node, self.release, self.record["image"], "mirror")
        proposal = folder / "proposal.json"
        self.ops.stage(proposal, self.preview(), self.record)
        for path in (self.root / "receipt.json", folder / "known_hosts", proposal):
            initial = path.read_bytes()
            first, second = MagicMock(), MagicMock()
            for child in (first, second):
                child.__enter__.return_value = child
                child.stdin = io.BytesIO()
                child.poll.return_value = child.wait.return_value = 0
            replies = [{"state": self.before}, {"verify": "mirror"},
                       {"state": {"current": "mirror", "previous": "installed"}}]
            with self.subTest(field=path.name), patch.object(self.ops, "connect", return_value=[]), \
                 patch.object(self.ops, "session", side_effect=["OK", "OK", "v24.22.3\ncodex-cli 0.180.0"]), \
                 patch.object(self.ops, "roundtrip", side_effect=lambda _: path.write_bytes(b"edited")), \
                 patch.object(self.ops, "receive", side_effect=replies), \
                 patch.object(self.ops.subprocess, "Popen", side_effect=[first, second]):
                try:
                    with self.assertRaises(Invalid):
                        self.ops.operation("apply", *args)
                    self.assertEqual(path.read_bytes(), b"edited")
                    self.assertIn(b"\nRESTORE\n", second.stdin.getvalue())
                    self.assertNotIn(b"\nCOMMIT\n", second.stdin.getvalue())
                finally:
                    path.write_bytes(initial)

    def test_staging_does_not_replace_unrelated_content_or_a_redirect(self):
        path = self.root / "proposal.json"
        path.write_bytes(b"keep")
        with self.assertRaises(Invalid):
            self.ops.stage(path, self.preview(), self.record)
        self.assertEqual(path.read_bytes(), b"keep")
        alias = self.root / "alias"
        alias.symlink_to(path)
        with self.assertRaises(Invalid):
            self.ops.stage(alias, self.preview(), self.record)
        path.unlink()
        self.ops.stage(path, self.preview(), self.record)
        self.ops.stage(path, self.preview("installed"), self.record)
        self.ops.validate_stage(path, self.preview("installed"))

    def test_prepare_does_not_overwrite_an_edited_or_foreign_plan_with_the_same_fields(self):
        folder = self.bundle()
        path = folder / "proposal.json"
        args = (self.root, self.node, self.release, self.record["image"])
        earlier = self.preview()
        with patch.object(self.ops, "connect", return_value=[]), \
             patch.object(self.ops, "session", return_value="OK"), \
             patch.object(self.ops, "remote", return_value=self.before):
            for edit in ({"changes": ["unrelated"]}, {"current": "unregistered"},
                         {"risk": "edited"}, {"id": "f"*64}, {"recovery": "edited"}):
                with self.subTest(field=next(iter(edit))):
                    raw = json.dumps(earlier | edit, sort_keys=True).encode()
                    path.write_bytes(raw)
                    with self.assertRaises(Invalid):
                        self.ops.operation("prepare", *args, "installed")
                    self.assertEqual(path.read_bytes(), raw)
            path.write_bytes(json.dumps(earlier, sort_keys=True).encode() + b"\n")
            with self.assertRaises(Invalid):
                self.ops.operation("prepare", *args, "installed")

    def test_reprepare_does_not_replace_a_proposal_for_different_installation_bytes(self):
        path = self.root / "proposal.json"
        self.ops.stage(path, self.preview(), self.record)
        initial = path.read_bytes()
        other = self.record | {"image": "f"*64}
        foreign = self.ops.preview(self.node, self.release, other, self.before, "installed")
        with self.assertRaises(Invalid):
            self.ops.stage(path, foreign, other)
        with patch.object(self.ops, "source", return_value="modified"), self.assertRaises(Invalid):
            self.ops.stage(path, self.preview("installed"), self.record)
        self.assertEqual(path.read_bytes(), initial)

    def test_repreparing_the_same_plan_keeps_the_verified_file_unchanged(self):
        folder = self.bundle()
        path = folder / "proposal.json"
        args = (self.root, self.node, self.release, self.record["image"])
        with patch.object(self.ops, "connect", return_value=[]), \
             patch.object(self.ops, "session", return_value="OK"), \
             patch.object(self.ops, "remote", return_value=self.before):
            self.ops.operation("prepare", *args, "mirror")
            old = path.stat()
            self.ops.operation("prepare", *args, "mirror")
            self.assertEqual((old.st_ino, old.st_mtime_ns), (path.stat().st_ino, path.stat().st_mtime_ns))
            self.before.update(current="mirror", previous="installed")
            self.ops.operation("prepare", *args, "installed")
            self.ops.validate_stage(path, self.preview("installed"))

    def test_valid_reply_does_not_override_failed_ssh_exit(self):
        from unittest.mock import MagicMock

        child = MagicMock()
        child.__enter__.return_value = child
        child.poll.return_value = child.wait.return_value = 255
        with patch.object(self.ops.subprocess, "Popen", return_value=child), \
             patch.object(self.ops, "receive", return_value={"state": self.before}), \
             self.assertRaisesRegex(Invalid, "REMOTE"):
            self.ops.remote([], self.node, self.record["manifest"], "plan")

    def test_image_mismatch_stops_before_connect(self):
        self.bundle()
        with patch.object(self.ops, "connect", side_effect=AssertionError("connect")), \
             self.assertRaisesRegex(Invalid, "SCOPE"):
            self.ops.operation("plan", self.root, self.node, self.release, "d"*64, "mirror")

    def test_proposal_changed_after_remote_ack_cannot_mark_success(self):
        folder = self.bundle()
        proposal = folder / "proposal.json"
        self.ops.stage(proposal, self.preview(), self.record)

        def reply(*args, **kwargs):
            if args[3] == "plan":
                return self.before
            proposal.write_bytes(b"unrelated")
            return {"current": "mirror", "previous": "installed"}

        with patch.object(self.ops, "connect", return_value=[]), \
             patch.object(self.ops, "session", return_value="OK"), \
             patch.object(self.ops, "remote", side_effect=reply), self.assertRaisesRegex(Invalid, "STAGE"):
            self.ops.operation("apply", self.root, self.node, self.release, self.record["image"], "mirror")
        self.assertEqual(proposal.read_bytes(), b"unrelated")
        self.assertFalse((folder / "last-operation.json").exists())

    def test_complete_runtime_request_still_requires_explicit_lab_flag(self):
        from bmkit.__main__ import execute
        other = ["--node", self.node, "--release", self.release, "--prepared", str(self.root),
                 "--sha256", self.record["image"], "--runtime", "mirror"]
        for mode in ("plan", "prepare"):
            with self.subTest(mode=mode), patch.object(sys, "argv", ["bmkit", mode, *other]), \
                 patch.object(self.ops, "operation", side_effect=AssertionError("dispatched")), \
                 self.assertRaisesRegex(Invalid, "ARGUMENTS"):
                execute()

    def test_recovery_request_needs_a_literal_boolean_pending_response(self):
        from unittest.mock import MagicMock
        child = MagicMock()
        child.__enter__.return_value = child
        child.poll.return_value = child.wait.return_value = 0
        for marker in (1, 1.0, "yes", False):
            with self.subTest(marker=marker), patch.object(self.ops, "receive", return_value={"pending": marker}), \
                 patch.object(self.ops.subprocess, "Popen", return_value=child), self.assertRaises(Invalid):
                self.ops.remote([], self.node, "a"*64, "plan")

    def test_gate_only_commits_after_exact_runtime_and_fresh_connection(self):
        import io
        from unittest.mock import MagicMock
        for outcome in ("match", "wrong", "offline"):
            child = MagicMock()
            child.__enter__.return_value = child
            child.stdin = io.BytesIO()
            child.wait.return_value = 0
            child.poll.return_value = 0
            expected = "installed" if outcome == "wrong" else "mirror"
            messages = [{"verify":expected}, {"state":{"current":"mirror","previous":"installed"}}]
            with self.subTest(outcome=outcome), patch.object(self.ops, "receive", side_effect=messages), \
                 patch.object(self.ops.subprocess, "Popen", return_value=child), \
                 patch.object(self.ops, "verify", return_value=outcome == "match") as fresh:
                def invoke():
                    return self.ops.remote([], self.node, "a"*64, "apply", "mirror", self.before)
                if outcome == "match":
                    self.assertEqual(invoke()["current"], "mirror")
                else:
                    with self.assertRaises(Invalid):
                        invoke()
                sent = child.stdin.getvalue()
                self.assertEqual(b"\nCOMMIT\n" in sent, outcome == "match")
                self.assertEqual(b"\nRESTORE\n" in sent, outcome == "offline")
                self.assertEqual(fresh.call_count, int(outcome != "wrong"))

    def test_apply_rollback_and_recovery_record_only_confirmed_versions(self):
        folder = self.bundle()
        history = folder / "last-operation.json"
        args = (self.root, self.node, self.release, self.record["image"])
        mirror = {"current": "mirror", "previous": "installed"}
        restored = {"current": "installed", "previous": "mirror"}
        empty = {"current": None, "previous": None}
        with patch.object(self.ops, "connect", return_value=[]), \
             patch.object(self.ops, "session", return_value="OK"), \
             patch.object(self.ops, "remote") as remote, \
             patch.object(self.ops, "verify", return_value=True):
            remote.return_value = self.before
            self.ops.operation("prepare", *args, "mirror")
            self.assertFalse(history.exists())
            for call, action, profile, prior, active in (
                ("apply", "apply", "mirror", self.before, mirror),
                ("rollback", "rollback", None, mirror, restored),
                ("rollback", "recover", None, None, restored),
                ("rollback", "recover", None, None, empty),
            ):
                with self.subTest(action=action, profile=active["current"]):
                    remote.side_effect = [prior, active, active] if action == "recover" else [prior, active]
                    result, status = self.ops.operation(call, *args, profile)
                    self.assertEqual(status, 0)
                    self.assertEqual(result["action"], action)
                    self.assertEqual(result["state"], active)
                    versions = {"node": "v24.22.3", "codex": "codex-cli 0.180.0"} if active["current"] else None
                    self.assertEqual(result["versions"], versions)
                    self.assertTrue(result["reconnected"] and result["sftp"])
                    self.assertTrue(result["observed_kst"].endswith("+09:00"))
                    self.assertEqual((result["node"], result["release"]), (self.node, self.release))
                    self.assertEqual(json.loads(history.read_bytes()), self.record | {"result": result})
                    self.assertNotIn(self.record["manifest"], json.dumps(result))

    def test_unknown_or_replaced_history_prevents_changes_and_is_preserved(self):
        folder = self.bundle()
        target = folder / "last-operation.json"
        args = (self.root, self.node, self.release, self.record["image"])
        self.ops.stage(folder / "proposal.json", self.preview(), self.record)
        with patch.object(self.ops, "connect", return_value=[]), \
             patch.object(self.ops, "session", return_value="OK"), \
             patch.object(self.ops, "remote") as remote:
            active = {"current": "mirror", "previous": "installed"}
            remote.side_effect = [self.before, active]
            self.ops.operation("apply", *args, "mirror")
            self.assertTrue(target.exists())
            good = json.loads(target.read_bytes())
            prior = good["result"]
            for changed in ({"unrelated": True}, good | {"manifest": "d"*64},
                            good | {"result": prior | {"versions": {"node": "other"}}},
                            good | {"result": prior | {"sftp": False}},
                            good | {"result": prior | {"observed_kst": "yesterday"}}):
                target.write_text(json.dumps(changed, sort_keys=True))
                with self.subTest(fields=sorted(changed)):
                    remote.reset_mock()
                    remote.side_effect = [active, {"current": "installed", "previous": "mirror"}]
                    with self.assertRaises((ValueError, KeyError)):
                        self.ops.operation("rollback", *args, None)
                    self.assertTrue(all(c.args[3] == "plan" for c in remote.call_args_list))
                    self.assertEqual(json.loads(target.read_bytes()), changed)

    def test_local_write_error_after_ack_requires_a_fresh_plan_without_an_auto_retry(self):
        folder = self.bundle()
        path = folder / "last-operation.json"
        args = (self.root, self.node, self.release, self.record["image"])
        self.ops.stage(folder / "proposal.json", self.preview(), self.record)
        active = {"current": "mirror", "previous": "installed"}
        with patch.object(self.ops, "connect", return_value=[]), \
             patch.object(self.ops, "session", return_value="OK"), \
             patch.object(self.ops, "remote", side_effect=[self.before, active, active]) as remote, \
             patch.object(self.ops, "atomic", side_effect=OSError("synthetic full disk")):
            with self.assertRaisesRegex(Invalid, "RESULT_NOT_RECORDED"):
                self.ops.operation("apply", *args, "mirror")
            self.assertFalse(path.exists())
            current, code = self.ops.operation("plan", *args, "mirror")
            self.assertEqual((current["current"], current["changes"], code), ("mirror", [], 0))
            self.assertEqual([c.args[3] for c in remote.call_args_list], ["plan", "apply", "plan"])

    def test_history_changed_while_applying_survives_acknowledgement(self):
        folder = self.bundle()
        path = folder / "last-operation.json"
        args = (self.root, self.node, self.release, self.record["image"])
        self.ops.stage(folder / "proposal.json", self.preview(), self.record)

        def remote(*args, **kwargs):
            if args[3] == "plan":
                return self.before
            path.write_bytes(b"foreign")
            return {"current": "mirror", "previous": "installed"}

        with patch.object(self.ops, "connect", return_value=[]), \
             patch.object(self.ops, "session", return_value="OK"), \
             patch.object(self.ops, "remote", side_effect=remote), self.assertRaises(Invalid):
            self.ops.operation("apply", *args, "mirror")
        self.assertEqual(path.read_bytes(), b"foreign")

    def test_failed_recovery_or_unexpected_result_cannot_replace_last_success(self):
        folder = self.bundle()
        path = folder / "last-operation.json"
        args = (self.root, self.node, self.release, self.record["image"])
        self.ops.stage(folder / "proposal.json", self.preview(), self.record)
        active = {"current": "mirror", "previous": "installed"}
        with patch.object(self.ops, "connect", return_value=[]), \
             patch.object(self.ops, "session", return_value="OK"), \
             patch.object(self.ops, "remote") as remote, \
             patch.object(self.ops, "verify", return_value=False):
            remote.side_effect = [self.before, active]
            self.ops.operation("apply", *args, "mirror")
            self.assertTrue(path.exists())
            previous = path.read_bytes()
            for start in (active, None):
                remote.side_effect = [start, self.before]
                with self.assertRaises(Invalid):
                    self.ops.operation("rollback", *args, None)
                self.assertEqual(path.read_bytes(), previous)

    def test_version_check_rejects_unconfirmed_or_unexpected_output(self):
        for response in ("OK", "v24.22.3\ncodex-cli 0.180.1", "v24.22.4\ncodex-cli 0.180.0",
                         "v24.22.3\ncodex-cli 0.180.0\nunexpected"):
            with self.subTest(response=response), \
                 patch.object(self.ops, "session", side_effect=["OK", response]), \
                 patch.object(self.ops, "roundtrip") as transfer:
                self.assertFalse(self.ops.verify([], self.node, "installed"))
                transfer.assert_not_called()

    def test_completion_requires_both_expected_target_and_retained_backup(self):
        self.bundle()
        args = (self.root, self.node, self.release, self.record["image"])
        active = {"current": "mirror", "previous": "installed"}
        no_backup = {"current": "mirror", "previous": None}
        reverted = {"current": "installed", "previous": "mirror"}
        for mode, target, start, incorrect, expected in (
            ("apply", "mirror", self.before, no_backup, active),
            ("apply", "mirror", active, no_backup, active),
            ("rollback", None, active, self.before, reverted),
        ):
            with self.subTest(mode=mode, start=start), patch.object(self.ops, "connect", return_value=[]), \
                 patch.object(self.ops, "session", return_value="OK"), \
                 patch.object(self.ops, "remote") as call:
                if mode == "apply":
                    call.return_value = start
                    self.ops.operation("prepare", *args, target)
                call.side_effect = [start, incorrect, start, expected]
                with self.assertRaisesRegex(Invalid, "RESULT"):
                    self.ops.operation(mode, *args, target)
                if mode == "rollback":
                    # 게스트는 확정했지만 첫 응답에서 백업이 누락됐다. 재시도는 조회만 한다.
                    call.reset_mock()
                    call.side_effect = [expected, expected, expected]
                    with patch.object(self.ops, "verify", return_value=True):
                        reply = self.ops.operation(mode, *args, target)[0]
                    self.assertEqual([c.args[3] for c in call.call_args_list], ["plan", "check", "plan"])
                else:
                    reply = self.ops.operation(mode, *args, target)[0]
                self.assertEqual(reply["state"], expected)

    def test_operation_errors_are_not_build_errors_and_do_not_print_auth_details(self):
        from bmkit.__main__ import main
        import io
        args = ["bmkit", "apply", "--lab", "--prepared", str(self.root), "--node", self.node,
                "--release", self.release, "--sha256", self.record["image"], "--runtime", "mirror"]
        private = "synthetic-private-detail"
        for error, reason in (
            (subprocess.TimeoutExpired(private, 1), "SSH_TIMEOUT"),
            (ConnectionRefusedError(private), "NETWORK"),
            (subprocess.CalledProcessError(255, private, stderr=b"Permission denied (publickey)."),
             "SSH_AUTH"),
            (subprocess.CalledProcessError(1, private), "SSH_OPERATION"),
        ):
            with self.subTest(reason=reason), patch.object(sys, "argv", args), \
                 patch.object(self.ops, "operation", side_effect=error), \
                 patch.object(sys, "stderr", new_callable=io.StringIO) as output:
                self.assertEqual(main(), 2)
                self.assertIn("[" + reason + "]", output.getvalue())
                self.assertNotIn(private, output.getvalue())
                self.assertNotIn("BUILDER", output.getvalue())


class Channel(unittest.TestCase):
    def setUp(self):
        from bmkit import managed, ops
        self.managed, self.ops = managed, ops

    def exchange(self, payload, guest=False):
        import concurrent.futures
        import contextlib
        import io
        import os
        import select
        from types import SimpleNamespace

        read, write = os.pipe()
        wait = select.select

        def bounded(sources, outputs, errors, timeout):
            return wait(sources, outputs, errors, min(0.05, timeout))

        def listen():
            if not guest:
                return self.ops.receive(SimpleNamespace(stdout=receiver))
            with patch.object(sys, "stdin", receiver), contextlib.redirect_stdout(io.StringIO()):
                return self.managed.follow_up("mirror")

        # 첫 조각만 보내고 송신 측을 계속 열어 둔다. 회귀 때는 닫아서 독자를 해제한다.
        with os.fdopen(read, "r" if guest else "rb") as receiver, \
             concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool, \
             os.fdopen(write, "wb", buffering=0) as sender, \
             patch("select.select", side_effect=bounded):
            sender.write(payload)
            return pool.submit(listen).result(timeout=1)

    def test_transport_cleanup_is_bounded_and_retains_the_original_error(self):
        from unittest.mock import MagicMock
        for broken in (True, False):
            child = MagicMock()
            child.__enter__.return_value = child
            child.poll.return_value = None
            if broken:
                child.stdin.close.side_effect = BrokenPipeError()
            timeout = subprocess.TimeoutExpired("synthetic", 30)
            child.wait.side_effect = [timeout, timeout, -9]
            with self.subTest(broken=broken), patch.object(self.ops.subprocess, "Popen", return_value=child), \
                 patch.object(self.ops, "receive", side_effect=Invalid("REMOTE_TIMEOUT")):
                with self.assertRaisesRegex(Invalid, "REMOTE_TIMEOUT"):
                    self.ops.remote([], "node02", "a"*64, "plan")
                child.terminate.assert_called_once_with()
                child.kill.assert_called_once_with()
                self.assertEqual(child.wait.call_count, 3)

    def test_only_fixed_guest_codes_are_reported(self):
        for reason in ("QUEUE", "DIGEST", "STALE", "JOURNAL", "VERSION", "LAB_ONLY"):
            with self.subTest(reason=reason):
                packet = {"failed": True, "reason": reason}
                with self.assertRaisesRegex(Invalid, "^" + reason + "$"):
                    self.exchange(json.dumps(packet).encode() + b"\n")
                self.assertEqual(self.managed.failure(ValueError(reason)), packet)
        self.assertEqual(self.managed.failure(ValueError("synthetic-private")), {"failed": True})
        for packet in ({"failed": True, "reason": "synthetic-private"},
                       {"failed": 1, "reason": "QUEUE"}, {"failed": True, "other": True}):
            with self.subTest(keys=sorted(packet)), self.assertRaisesRegex(Invalid, "^REMOTE$"):
                self.exchange(json.dumps(packet).encode() + b"\n")

    def test_duplicate_guest_fields_cannot_choose_the_last_target(self):
        for line in (b'{"verify":"installed","verify":"mirror"}\n',
                     b'{"state":{"previous":null,"current":null,"current":"installed"}}\n'):
            with self.subTest(line=line), self.assertRaises(ValueError):
                self.exchange(line)

    def test_duplicate_request_fields_never_reach_the_guest(self):
        # 실제 원격 실행 진입점에서 요청 중복을 검사한다. 게스트 조회가 시작되면 실패한다.
        import io
        import os
        import runpy
        import socket

        read, write = os.pipe()
        with os.fdopen(write, "wb") as out:
            out.write(b'{"command":"plan","command":"rollback","manifest":"' + b"a"*64 +
                      b'","node":"node02","runtime":null,"before":null}\n')
        with os.fdopen(read, "r") as source, patch.object(sys, "stdin", source), \
             patch.object(sys, "stdout", new_callable=io.StringIO) as output, \
             patch.object(sys, "platform", "linux"), patch.object(os, "geteuid", return_value=1000), \
             patch.object(socket, "gethostname", return_value="synthetic") as host:
            with self.assertRaises(SystemExit) as failure:
                runpy.run_path(self.managed.__file__, run_name="__main__")
            self.assertEqual(failure.exception.code, 2)
            self.assertEqual(output.getvalue(), '{"failed":true}\n')
            host.assert_not_called()

    def test_partial_reply_has_a_deadline_even_with_open_pipe(self):
        with self.assertRaisesRegex(ValueError, "REMOTE_TIMEOUT"):
            self.exchange(b'{"verify":')

    def test_partial_commit_does_not_hold_the_remote_change_open(self):
        with self.assertRaisesRegex(ValueError, "REMOTE_TIMEOUT"):
            self.exchange(b"COMM", guest=True)

    def test_complete_lines_and_limits(self):
        self.assertEqual(self.exchange(b'{"verify":"mirror"}\n'), {"verify": "mirror"})
        self.assertTrue(self.exchange(b"COMMIT\n", guest=True))
        self.assertFalse(self.exchange(b"RESTORE\n", guest=True))
        for raw in (b"1"*4096+b"\n", b"{}\n{}\n", b"{}\ntrailing"):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                self.exchange(raw)

    def test_fragmented_line_keeps_one_deadline(self):
        limits = []

        def ready(sources, _out, _err, seconds):
            limits.append(seconds)
            return (sources, [], [])

        with patch("time.monotonic", side_effect=[10, 90, 200, 251]), \
             patch("select.select", side_effect=ready), \
             patch("os.read", side_effect=[b'{"a"', b":3", b"}\n"]):
            with self.assertRaisesRegex(ValueError, "REMOTE_TIMEOUT"):
                self.managed.read_message(10, 4096)
        self.assertEqual(limits, [160, 50])
