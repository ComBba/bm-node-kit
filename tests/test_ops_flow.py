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
            return err.getvalue()
        result = json.loads(out.getvalue())
        if action in ("apply", "rollback"):
            self.assertEqual(json.loads(self.history.read_bytes())["result"], result)
            self.assertEqual(result["state"], managed.inspect(self.root, self.record["manifest"]))
            self.assertEqual(result["versions"], {"node": "v24.22.3", "codex": "codex-cli 0.180.0"})
        return result

    def test_verified_file_hashes_also_require_exact_versions_and_no_extra_members(self):
        self.cli("prepare", "installed")
        self.cli("apply", "installed")
        folder = self.root / "installed"
        for target in ("codex", "node"):
            def report(args, **kwargs):
                if args[0].name == target:
                    return b"changed"
                return self.version(args, **kwargs)

            with self.subTest(target=target), \
                 patch.object(managed.subprocess, "check_output", side_effect=report), \
                 self.assertRaisesRegex(ValueError, "VERSION"):
                managed.verify_tools(folder, "installed")
        extra = folder / "foreign"
        extra.write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "TOOLS"):
            managed.verify_tools(folder, "installed")
        self.assertEqual(extra.read_bytes(), b"keep")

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

    def test_reconnect_after_rollback_checks_the_saved_state_and_both_tools_every_time(self):
        from bmkit import recovery
        self.cli("prepare", "installed")
        self.cli("apply", "installed")
        self.cli("prepare", "mirror")
        self.cli("apply", "mirror")
        prior = self.cli("rollback")
        history = self.stamp(self.history)
        saved = self.stamp(self.root / "state.json")
        count = self.transfer.call_count

        def unchanged():
            self.assertEqual(self.stamp(self.history), history)
            self.assertEqual(self.stamp(self.root / "state.json"), saved)

        with (patch.object(recovery, "session", return_value="OK") as fresh,
              patch.object(recovery, "roundtrip", self.transfer),
              patch.object(recovery, "remote", side_effect=self.exchange) as check):
            for n in range(3):
                config = [f"connection-{n}"]
                _, observed = recovery.check_access(
                    config, "node02", self.record["manifest"], "installed",
                    guard=unchanged, prior=prior["state"])
                self.assertEqual(observed, {"current": "installed", "previous": "mirror"})
                fresh.assert_any_call(config, doctor.guest_identity("node02"))
                self.transfer.assert_called_with(config)
                self.assertEqual(check.call_args.args[3:], ("check", "installed"))
            self.assertEqual(self.transfer.call_count, count + 3)
            self.assertEqual(check.call_count, 3)
            # 게스트 출력이 정상이더라도 실제 도구가 바뀌면 SFTP와 성공 기록에 이르지 않는다.
            (self.root / "installed/codex").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "DIGEST"):
                recovery.check_access([], "node02", self.record["manifest"], "installed",
                                      guard=unchanged, prior=prior["state"])
            self.assertEqual(self.transfer.call_count, count + 3)
            unchanged()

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

    def committed_with_journal(self):
        self.cli("prepare", "installed")
        self.cli("apply", "installed")
        old = managed.inspect(self.root, self.record["manifest"])
        self.cli("prepare", "mirror")
        active = self.cli("apply", "mirror")["state"]
        managed.persist(self.root / "pending.json", self.record["manifest"], {"old": old, "new": active})
        return active

    def reconnect_failure(self):
        active = self.committed_with_journal()
        before = self.stamp(self.history)
        self.transfer.side_effect = ConnectionError("synthetic")
        reason = self.cli("rollback", expected=2)
        self.assertIn("[RECOVERY]", reason)
        self.assertEqual(self.stamp(self.history), before)
        self.assertFalse((self.root / "pending.json").exists())
        self.assertEqual(managed.inspect(self.root, self.record["manifest"]), active)
        self.transfer.side_effect = None
        return reason

    def test_recovery_error_identifies_the_safe_checks(self):
        message = self.reconnect_failure()
        for text in ("plan", "doctor", "rollback"):
            self.assertIn(text, message)

    def test_recheck_after_recovery_never_switches_to_the_other_version(self):
        self.reconnect_failure()
        saved = self.stamp(self.root / "state.json")
        plan = self.cli("plan", "mirror")
        self.assertEqual((plan["current"], plan["previous"]), ("mirror", "installed"))
        with patch.object(doctor, "preflight"), \
             patch.object(doctor, "probe", return_value=(dict.fromkeys(doctor.PROBES, True), {})):
            self.assertEqual(self.cli("doctor", expected=3)["checks"]["fresh_ssh"]["status"], "PASS")
        reply = self.cli("rollback")
        self.assertEqual(managed.pointer(self.root), "mirror")
        self.assertEqual(self.stamp(self.root / "state.json"), saved)
        self.assertEqual(reply["action"], "recover")
        self.assertTrue(plan["recovery_check_required"])
        self.assertNotIn("recovery_check_required", self.cli("plan", "mirror"))
        self.assertEqual(self.cli("rollback")["state"]["current"], "mirror")

    def test_repeated_failures_and_interrupted_recheck_keep_the_confirmed_tool(self):
        self.reconnect_failure()
        previous = self.stamp(self.history)
        self.transfer.side_effect = ConnectionError("synthetic")
        with patch.object(managed, "switch", side_effect=AssertionError("switched")):
            self.assertIn("[RECOVERY]", self.cli("rollback", expected=2))
            self.cli("prepare", "installed", expected=2)
            self.cli("apply", "installed", expected=2)
            self.assertEqual(self.stamp(self.history), previous)
            self.transfer.side_effect = None
            self.assertEqual(self.cli("rollback")["state"]["current"], "mirror")

    def lose_recovery_reply(self):
        active = self.committed_with_journal()
        previous = self.stamp(self.history)

        def lost(*args, **kwargs):
            result = self.exchange(*args, **kwargs)
            if args[3] == "recover":
                raise ConnectionError("synthetic")
            return result

        with patch.object(ops, "remote", side_effect=lost):
            self.cli("rollback", expected=2)
        self.assertFalse((self.root / "pending.json").exists())
        return active, previous

    def test_lost_recovery_reply_can_only_recheck_the_current_state(self):
        active, previous = self.lose_recovery_reply()
        self.assertTrue(self.cli("plan", "mirror")["recovery_check_required"])
        self.assertEqual(self.stamp(self.history), previous)
        with patch.object(managed, "switch", side_effect=AssertionError("switched")):
            self.assertEqual(self.cli("rollback")["state"], active)

    def test_foreign_recovery_record_or_different_confirmed_state_is_preserved(self):
        self.reconnect_failure()
        retry = self.folder / "recovery-check.json"
        record = json.loads(retry.read_bytes())
        for edited in ({"unrelated": True}, record | {"manifest": "f"*64},
                       record | {"result": {"recheck": {"current": "installed", "previous": "mirror"}}}):
            retry.write_text(json.dumps(edited, sort_keys=True))
            snapshot = self.stamp(retry)
            with patch.object(managed, "switch", side_effect=AssertionError("switched")):
                self.cli("rollback", expected=2)
            self.assertEqual(self.stamp(retry), snapshot)
            self.assertEqual(managed.pointer(self.root), "mirror")

    def test_recheck_plan_explains_that_rollback_only_confirms_the_current_state(self):
        self.reconnect_failure()
        pending = self.cli("plan", "installed")
        self.assertTrue(pending["recovery_check_required"])
        self.assertIn("doctor", pending["recovery"])
        self.assertIn("rollback", pending["recovery"])
        self.assertNotIn("되돌린다", pending["recovery"])

    def test_changed_backup_during_recovery_sftp_does_not_complete_recheck(self):
        self.reconnect_failure()
        before = self.stamp(self.history)
        retry = self.folder / "recovery-check.json"
        marker = self.stamp(retry)
        changed = {"current": "mirror", "previous": None}

        def concurrent_update(config):
            managed.persist(self.root / "state.json", self.record["manifest"], changed)

        self.transfer.side_effect = concurrent_update
        with patch.object(managed, "switch", side_effect=AssertionError("switched")):
            self.assertIn("[RECOVERY_CHANGED]", self.cli("rollback", expected=2))
            self.transfer.side_effect = None
            self.assertIn("[RECOVERY_CHANGED]", self.cli("rollback", expected=2))
        self.assertEqual(self.stamp(self.history), before)
        self.assertEqual(self.stamp(retry), marker)
        self.assertEqual(managed.inspect(self.root, self.record["manifest"]), changed)

    def test_lost_reply_binds_the_first_observed_state_before_retry(self):
        active, before = self.lose_recovery_reply()
        retry = self.folder / "recovery-check.json"
        self.assertEqual(ops.recovery_check(retry, self.record), "requested")
        self.transfer.side_effect = ConnectionError("synthetic")
        self.assertIn("[RECOVERY]", self.cli("rollback", expected=2))
        self.assertEqual(ops.recovery_check(retry, self.record), active)
        self.transfer.side_effect = None
        changed = {"current": active["current"], "previous": None}
        managed.persist(self.root / "state.json", self.record["manifest"], changed)
        self.assertIn("[RECOVERY_CHANGED]", self.cli("rollback", expected=2))
        self.assertEqual(self.stamp(self.history), before)
        self.assertEqual(ops.recovery_check(retry, self.record), active)
        self.assertEqual(managed.inspect(self.root, self.record["manifest"]), changed)

    def test_recheck_blocks_prepare_and_apply_even_if_connection_recovers(self):
        self.reconnect_failure()
        for action in ("prepare", "apply"):
            with self.subTest(action=action):
                self.assertIn("[RECOVERY]", self.cli(action, "mirror", expected=2))

    def test_recheck_requires_exact_backup_in_guest_check_response(self):
        self.reconnect_failure()
        saved = self.stamp(self.history)

        def different(*args, **kwargs):
            answer = self.exchange(*args, **kwargs)
            return answer | {"previous": None} if args[3] == "check" else answer

        with patch.object(ops, "remote", side_effect=different):
            self.assertIn("[RECOVERY_CHANGED]", self.cli("rollback", expected=2))
        self.assertEqual(self.stamp(self.history), saved)

    def test_recheck_marker_change_during_plan_is_detected(self):
        self.reconnect_failure()
        retry = self.folder / "recovery-check.json"

        def changed(*args, **kwargs):
            answer = self.exchange(*args, **kwargs)
            retry.write_bytes(ops.encode_result(self.record, {"recheck": "requested"}))
            return answer

        with patch.object(ops, "remote", side_effect=changed):
            self.assertIn("[RECOVERY_CHANGED]", self.cli("plan", "mirror", expected=2))

    def test_new_pending_cannot_replace_a_bound_recheck(self):
        self.reconnect_failure()
        with patch.object(ops, "remote", return_value=None) as exchange:
            self.assertIn("[RECOVERY_CHANGED]", self.cli("rollback", expected=2))
            self.assertEqual([c.args[3] for c in exchange.call_args_list], ["plan"])

    def pair(self):
        for profile in ("installed", "mirror"):
            self.cli("prepare", profile)
            self.cli("apply", profile)

    def lost_rollback(self, reason="REMOTE", *, dispatched=True):
        self.pair()

        def lost(*args, **kwargs):
            if args[3] != "rollback":
                return self.exchange(*args, **kwargs)
            if dispatched:
                self.exchange(*args, **kwargs)
            raise ops.Invalid(reason)

        with patch.object(ops, "remote", side_effect=lost):
            return self.cli("rollback", expected=2)

    def test_rollback_ack_loss_never_reverses_a_committed_restore(self):
        message = self.lost_rollback()
        self.assertEqual(managed.pointer(self.root), "installed")
        saved = self.stamp(self.root / "state.json")
        self.assertEqual(self.cli("rollback")["state"]["current"], "installed")
        self.assertEqual(self.stamp(self.root / "state.json"), saved)
        for word in ("REMOTE", "plan", "doctor"):
            self.assertIn(word, message)

    def test_timeout_after_commit_is_bound_to_the_restored_pair(self):
        message = self.lost_rollback("REMOTE_TIMEOUT")
        self.assertIn("plan", message)
        plan = self.cli("plan", "mirror")
        self.assertTrue(plan["recovery_check_required"])
        self.assertEqual(plan["rollback_target"], "installed")
        with patch.object(managed, "switch", side_effect=AssertionError("switched")):
            for _ in range(2):
                result = self.cli("rollback")
                self.assertEqual(result["action"], "rollback")
                self.assertEqual(result["state"], {"current": "installed", "previous": "mirror"})
        # 반대 방향 전환은 목표를 명시한 새 제안으로만 요청한다.
        self.cli("prepare", "mirror")
        self.assertEqual(self.cli("apply", "mirror")["state"]["current"], "mirror")

    def test_rollback_not_sent_confirms_original_without_claiming_restore(self):
        self.lost_rollback(dispatched=False)
        with patch.object(managed, "switch", side_effect=AssertionError("switched")):
            result = self.cli("rollback")
        self.assertEqual(result["action"], "recover")
        self.assertEqual(result["state"]["current"], "mirror")
        self.assertEqual(self.cli("rollback")["state"]["current"], "mirror")

    def test_rollback_history_failure_after_commit_does_not_toggle(self):
        self.pair()

        def broken(path, data):
            if path == self.history:
                raise OSError("full")
            doctor.atomic(path, data)

        with patch.object(ops, "atomic", side_effect=broken):
            message = self.cli("rollback", expected=2)
        self.assertIn("[RESULT_NOT_RECORDED]", message)
        self.assertEqual(self.cli("rollback")["state"]["current"], "installed")
        self.assertIn("doctor", message)

    def test_rollback_marker_directory_sync_failure_after_replace(self):
        self.pair()

        def fail_after_clear(path, data):
            doctor.atomic(path, data)
            if json.loads(data)["result"] == {"recheck": None}:
                raise OSError("sync")

        with patch.object(ops, "atomic", side_effect=fail_after_clear):
            self.assertIn("[RESULT_NOT_RECORDED]", self.cli("rollback", expected=2))
        self.assertEqual(self.cli("rollback")["state"]["current"], "installed")

    def test_rollback_retry_rejects_changed_backup_and_keeps_evidence(self):
        self.lost_rollback()
        saved = self.stamp(self.history)
        changed = {"current": "installed", "previous": None}
        managed.persist(self.root / "state.json", self.record["manifest"], changed)
        self.assertIn("[RECOVERY_CHANGED]", self.cli("rollback", expected=2))
        self.assertEqual(self.stamp(self.history), saved)
        self.assertEqual(managed.inspect(self.root, self.record["manifest"]), changed)

    def test_interrupted_rollback_matches_only_its_own_guest_journal(self):
        self.pair()
        before = managed.inspect(self.root, self.record["manifest"])
        goal = {"current": "installed", "previous": "mirror"}
        pending = self.root / "pending.json"

        def interrupted(*args, **kwargs):
            if args[3] != "rollback":
                return self.exchange(*args, **kwargs)
            managed.persist(pending, self.record["manifest"], {"old": before, "new": goal})
            managed.switch(self.root, goal["current"])
            raise TimeoutError

        with patch.object(ops, "remote", side_effect=interrupted):
            self.assertIn("doctor", self.cli("rollback", expected=2))
        managed.persist(pending, self.record["manifest"], {"old": goal, "new": before})
        keep = self.stamp(pending)
        self.cli("rollback", expected=2)
        # 실제 전송 계층은 게스트의 알려진 오류를 Invalid로 변환한다.
        with patch.object(ops, "remote", side_effect=ops.Invalid("JOURNAL")):
            message = self.cli("rollback", expected=2)
        for word in ("[JOURNAL]", "plan", "doctor"):
            self.assertIn(word, message)
        self.assertEqual(self.stamp(pending), keep)
        managed.persist(pending, self.record["manifest"], {"old": before, "new": goal})
        self.assertEqual(self.cli("rollback")["state"], before)
        self.assertEqual(managed.pointer(self.root), "mirror")

    def test_request_must_be_durable_before_guest_rollback(self):
        self.pair()
        with patch.object(ops, "atomic", side_effect=OSError("full")):
            self.cli("rollback", expected=2)
        self.assertEqual(managed.pointer(self.root), "mirror")

    def test_lost_apply_after_rollback_requires_an_explicit_target(self):
        self.pair()
        self.cli("rollback")
        saved = self.stamp(self.history)
        self.cli("prepare", "mirror")

        def lost(*args, **kwargs):
            value = self.exchange(*args, **kwargs)
            if args[3] == "apply":
                raise ConnectionError("lost")
            return value

        with patch.object(ops, "remote", side_effect=lost):
            self.cli("apply", "mirror", expected=2)
        active = self.stamp(self.root / "state.json")
        message = self.cli("rollback", expected=2)
        self.assertEqual(managed.pointer(self.root), "mirror")
        self.assertEqual(self.stamp(self.root / "state.json"), active)
        self.assertEqual(self.stamp(self.history), saved)
        for word in ("RECOVERY_CHANGED", "doctor", "plan --runtime", "prepare", "apply"):
            self.assertIn(word, message)
        plan = self.cli("plan", "installed")
        self.assertNotIn("recovery_check_required", plan)
        self.assertEqual(self.cli("prepare", "installed")["proposal"], plan)
        self.assertEqual(self.cli("apply", "installed")["state"]["current"], "installed")

    def test_pending_plan_identifies_same_folder_recovery_without_a_target(self):
        self.committed_with_journal()
        pending = self.root / "pending.json"
        saved = self.stamp(pending)
        message = self.cli("plan", "mirror", expected=2)
        for word in ("[PENDING]", "doctor", "같은", "rollback"):
            self.assertIn(word, message)
        self.assertNotIn("rollback_target", message)
        self.assertEqual(self.stamp(pending), saved)
        self.assertEqual(self.cli("rollback")["action"], "recover")

    def test_recover_confirmed_before_lost_output_does_not_switch_back(self):
        expected = self.committed_with_journal()
        with patch("builtins.print", side_effect=SystemExit(77)), self.assertRaises(SystemExit):
            self.cli("rollback")
        self.assertEqual(json.loads(self.history.read_bytes())["result"]["action"], "recover")
        self.assertIsNone(ops.recovery_check(self.folder / "recovery-check.json", self.record))
        self.assertFalse((self.root / "pending.json").exists())
        saved = self.stamp(self.root / "state.json")
        for _ in range(2):
            self.assertEqual(self.cli("rollback")["state"], expected)
            self.assertEqual(self.stamp(self.root / "state.json"), saved)
        self.cli("plan", "installed")
        self.cli("prepare", "installed")
        self.assertEqual(self.cli("apply", "installed")["state"]["current"], "installed")

    def test_first_install_has_no_rollback_target_or_new_request(self):
        self.cli("prepare", "installed")
        self.cli("apply", "installed")
        with patch.object(ops, "remote", side_effect=self.exchange) as send:
            message = self.cli("rollback", expected=2)
        self.assertIn("[NO_BACKUP]", message)
        self.assertEqual([c.args[3] for c in send.call_args_list], ["plan"])
        self.assertFalse((self.folder / "recovery-check.json").exists())

    def test_marker_cannot_observe_a_third_pair(self):
        marker = self.folder / "recovery-check.json"
        request = {"rollback_from": {"current": "mirror", "previous": "installed"},
                   "observed": {"current": "installed", "previous": None}}
        marker.write_bytes(ops.encode_result(self.record, {"recheck": request}))
        before = self.stamp(marker)
        with self.assertRaisesRegex(ops.Invalid, "RECOVERY_RECORD"):
            ops.recovery_check(marker, self.record)
        self.assertEqual(self.stamp(marker), before)

    def test_request_changed_during_result_write_is_not_cleared(self):
        self.pair()
        marker = self.folder / "recovery-check.json"
        concurrent = ops.encode_result(self.record, {"recheck": "requested"})

        def replace(path, data):
            doctor.atomic(path, data)
            if path == self.history:
                doctor.atomic(marker, concurrent)

        with patch.object(ops, "atomic", side_effect=replace):
            self.assertIn("[RECOVERY_CHANGED]", self.cli("rollback", expected=2))
        self.assertEqual(marker.read_bytes(), concurrent)

    def test_ordinary_rollback_recheck_blocks_new_preparation_and_application(self):
        self.lost_rollback()
        saved = self.stamp(self.history)
        for action in ("prepare", "apply"):
            self.assertIn("[RECOVERY]", self.cli(action, "mirror", expected=2))
            self.assertEqual(self.stamp(self.history), saved)

    def test_observed_recheck_cannot_consume_a_new_pending_record(self):
        self.lost_rollback()
        self.transfer.side_effect = ConnectionError("synthetic")
        self.assertIn("[RECOVERY]", self.cli("rollback", expected=2))
        self.transfer.side_effect = None
        marker = self.folder / "recovery-check.json"
        request = ops.recovery_check(marker, self.record)
        goal = ops.reversed_pair(request["rollback_from"])
        self.assertEqual(request["observed"], goal)
        pending = self.root / "pending.json"
        managed.persist(pending, self.record["manifest"], {"old": request["rollback_from"], "new": goal})
        saved = self.stamp(pending), self.stamp(marker)
        self.assertIn("[RECOVERY_CHANGED]", self.cli("rollback", expected=2))
        self.assertEqual((self.stamp(pending), self.stamp(marker)), saved)

    def test_changed_history_points_to_both_checks(self):
        self.pair()

        def change(*args, **kwargs):
            result = self.exchange(*args, **kwargs)
            saved = json.loads(self.history.read_bytes())["result"]
            saved["observed_kst"] = "2025-01-01T00:00:00+09:00"
            doctor.atomic(self.history, ops.encode_result(self.record, saved))
            return result

        with patch.object(ops, "remote", side_effect=change):
            message = self.cli("rollback", expected=2)
        for word in ("[HISTORY_CHANGED]", "plan", "doctor"):
            self.assertIn(word, message)

    def test_recovered_pair_changed_by_another_controller_is_not_accepted(self):
        original = self.committed_with_journal()
        self.assertEqual(self.cli("rollback")["action"], "recover")
        marker = self.folder / "recovery-check.json"
        saved = self.stamp(self.history), self.stamp(marker)
        # 다른 관리 PC의 정상 적용을 게스트 경계에서 수행한다.
        changed = self.exchange([], "node02", self.record["manifest"], "apply",
                                "installed", original)
        self.assertEqual(changed, ops.reversed_pair(original))
        state = self.stamp(self.root / "state.json")
        message = self.cli("rollback", expected=2)
        for word in ("[RECOVERY_CHANGED]", "plan", "doctor"):
            self.assertIn(word, message)
        self.assertEqual(self.stamp(self.root / "state.json"), state)
        self.assertEqual((self.stamp(self.history), self.stamp(marker)), saved)
        self.assertEqual(self.cli("plan", "mirror")["current"], "installed")

    def test_plan_explains_repeated_recovery_and_explicit_new_target(self):
        self.committed_with_journal()
        self.assertEqual(self.cli("rollback")["action"], "recover")
        guidance = self.cli("plan", "installed")["recovery"]
        for word in ("직전 복원", "미완료 복구", "rollback", "확인만", "목표", "plan → prepare → apply"):
            self.assertIn(word, guidance)
        self.assertEqual(self.cli("rollback")["state"]["current"], "mirror")
        self.cli("prepare", "installed")
        self.assertEqual(self.cli("apply", "installed")["state"]["current"], "installed")

    def old_proposal(self):
        old = self.cli("plan", "installed")
        old["recovery"] = "기존 연결로 복원한다. 이전 검증본은 rollback으로 복원한다. 직전 복원 반복은 확인만 한다."
        self.proposal.write_bytes(json.dumps(old, sort_keys=True).encode())
        return old

    def test_old_guidance_requires_new_prepare_before_apply(self):
        old = self.old_proposal()
        initial = self.stamp(self.proposal)
        self.assertIn("[STAGE]", self.cli("apply", "installed", expected=2))
        self.assertFalse(self.history.exists())
        self.assertFalse(self.root.exists())
        self.assertEqual(self.stamp(self.proposal), initial)
        plan = self.cli("plan", "installed")
        self.assertNotEqual(plan["recovery"], old["recovery"])
        self.assertEqual(self.cli("prepare", "installed")["proposal"], plan)
        self.assertEqual(json.loads(self.proposal.read_bytes()), plan)
        self.assertEqual(self.cli("apply", "installed")["state"]["current"], "installed")

    def test_old_guidance_does_not_authorize_tampering_or_new_inputs(self):
        old = self.old_proposal()
        for field, changed in (("id", "d"*64), ("target", "mirror"), ("risk", "changed"),
                               ("current", "mirror"), ("recovery", old["recovery"] + " ")):
            with self.subTest(field=field):
                self.proposal.write_bytes(json.dumps(old | {field: changed}, sort_keys=True).encode())
                stamp = self.stamp(self.proposal)
                for action in ("prepare", "apply"):
                    self.cli(action, "installed", expected=2)
                    self.assertEqual(self.stamp(self.proposal), stamp)
        self.old_proposal()
        stamp = self.stamp(self.proposal)
        with patch.object(ops, "source", return_value="other guest code"):
            for action in ("prepare", "apply"):
                self.assertIn("[STAGE]", self.cli(action, "installed", expected=2))
        self.assertEqual(self.stamp(self.proposal), stamp)
        self.assertFalse(self.history.exists())
        self.assertFalse(self.root.exists())
