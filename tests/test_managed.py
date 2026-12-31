"""가상 관리 파일만 만든다. 인증 자료와 기존 사용자 파일은 입력으로도 받지 않는다."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


class Managed(unittest.TestCase):
    def setUp(self):
        from bmkit import managed
        self.m = managed
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.root = self.home / ".bmkit-lab"
        self.manifest = "a"*64
        self.foreign = [self.home / ".ssh/authorized_keys", self.home / "work/output",
                        self.home / ".config/orca/current", self.home / ".profile"]
        for path in self.foreign:
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(os.urandom(32))
        self.baseline = {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in self.foreign}
        self.addCleanup(self.clean)

    def clean(self):
        self.assertEqual({path: (path.read_bytes(), path.stat().st_mtime_ns)
                          for path in self.foreign}, self.baseline)

    def install(self, root, profile):
        folder = root / profile
        if not folder.exists():
            folder.mkdir()
            (folder / "tool").write_text(profile)

    def check_fixture(self, folder, profile):
        if (folder / "tool").read_text() != profile:
            raise ValueError("DIGEST")

    def change(self, profile="installed", approve=True, mode="apply", before=None):
        before = self.state() if before is None else before
        callback = approve if callable(approve) else lambda *_: approve
        with patch.object(self.m, "ensure_tools", side_effect=self.install), \
             patch.object(self.m, "verify_tools", side_effect=self.check_fixture):
            return self.m.change(self.root, self.manifest, mode, profile, before, callback)

    def state(self):
        return self.m.inspect(self.root, self.manifest)

    def test_each_guest_identity_requirement_is_independent(self):
        import pwd
        import socket
        import sys
        from types import SimpleNamespace

        request = {"command": "plan", "manifest": self.manifest, "runtime": None,
                   "before": None, "node": "node02"}
        expected = dict(platform="linux", uid=1000, host="node02", user="bluemango", vendor="QEMU",
                        board="LAB-BOARD-02", port=True, grant=self.manifest, home="/home/bluemango")
        wrong = dict(platform="darwin", uid=0, host="node01", user="other", vendor="other",
                     board="LAB-BOARD-01", port=False, grant="b"*64, home="/other")

        def lookup(values):
            data = {"/sys/class/dmi/id/sys_vendor": values["vendor"],
                    "/sys/class/dmi/id/board_name": values["board"], "/opt/bm/grant": values["grant"]}
            with patch.object(sys, "platform", values["platform"]), \
                 patch.object(os, "geteuid", return_value=values["uid"]), \
                 patch.object(socket, "gethostname", return_value=values["host"]), \
                 patch.object(pwd, "getpwuid", return_value=SimpleNamespace(pw_name=values["user"])), \
                 patch.object(Path, "read_text", autospec=True, side_effect=lambda p: data[str(p)]), \
                 patch.object(Path, "is_char_device", return_value=values["port"]), \
                 patch.object(Path, "home", return_value=Path(values["home"])), \
                 patch.object(self.m, "directory"):
                return self.m.guest_home(request)

        self.assertEqual(lookup(expected), Path(expected["home"]) / ".bmkit-lab")
        for key, value in wrong.items():
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "LAB_ONLY"):
                lookup(expected | {key: value})

    def test_explicit_recovery_refuses_jobs_without_touching_the_journal(self):
        self.change()
        old = self.state()
        new = {"current": "mirror", "previous": "installed"}
        self.install(self.root, "mirror")
        pending = self.root / "pending.json"
        self.m.persist(pending, self.manifest, {"old": old, "new": new})
        self.m.switch(self.root, "mirror")
        job = self.root / "jobs" / "running"
        job.write_bytes(b"keep")
        before = self.stamp(pending)
        with patch.object(self.m, "guest_home", return_value=self.root), \
             patch.object(self.m, "verify_tools", side_effect=self.check_fixture), \
             self.assertRaisesRegex(ValueError, "QUEUE"):
            self.m.execute({"command": "recover", "manifest": self.manifest})
        self.assertEqual(self.stamp(pending), before)
        self.assertEqual(job.read_bytes(), b"keep")
        self.assertEqual(self.m.pointer(self.root), "mirror")

    def test_recovery_needs_the_correct_previous_profile_even_with_valid_states(self):
        self.change()
        old = self.state()
        invalid = {"current": "mirror", "previous": None}
        pending = self.root / "pending.json"
        self.m.persist(pending, self.manifest, {"old": old, "new": invalid})
        before = self.stamp(pending)
        with patch.object(self.m, "verify_tools", side_effect=self.check_fixture), \
             self.assertRaisesRegex(ValueError, "JOURNAL"):
            self.m.recover(self.root, self.manifest)
        self.assertEqual(self.stamp(pending), before)

    def test_link_replaced_during_approval_cannot_be_confirmed(self):
        self.change()
        before = self.stamp(self.root / "state.json")

        def replaced(_):
            self.m.switch(self.root, "installed")
            return True

        with self.assertRaisesRegex(ValueError, "FOREIGN"):
            self.change("mirror", replaced)
        self.assertEqual(self.stamp(self.root / "state.json"), before)
        self.assertEqual(self.state()["current"], "installed")

    def test_precheck_must_repeat_the_state_and_queue_checks_after_verification(self):
        for edit in ("state", "queue"):
            self.root = self.home / edit
            self.change()

            def changed(*_):
                if edit == "state":
                    state = {"current": "installed", "previous": "mirror"}
                    self.m.persist(self.root / "state.json", self.manifest, state)
                else:
                    (self.root / "jobs" / "running").write_text("keep")

            with self.subTest(edit=edit), patch.object(self.m, "verify_tools", side_effect=changed), \
                 self.assertRaisesRegex(ValueError, "STALE" if edit == "state" else "QUEUE"):
                self.m.precheck(self.root, self.manifest, "installed")

    def test_read_only_initial_plan_and_idempotent_apply(self):
        self.assertEqual(self.state(), {"current": None, "previous": None})
        self.assertFalse(self.root.exists())
        self.change()
        self.assertEqual(self.state(), {"current": "installed", "previous": None})
        self.assertEqual(os.readlink(self.root / "active"), "installed")
        before = self.root / "state.json"
        old = (before.stat().st_ino, before.read_bytes(), before.stat().st_mtime_ns)
        self.change()
        self.assertEqual(old, (before.stat().st_ino, before.read_bytes(), before.stat().st_mtime_ns))

    def test_backup_verified_rollback_and_no_deleted_cache(self):
        self.change()
        self.change("mirror")
        self.assertEqual(self.state(), {"current": "mirror", "previous": "installed"})
        self.change(None, mode="rollback")
        self.assertEqual(self.state(), {"current": "installed", "previous": "mirror"})
        self.assertTrue((self.root / "mirror" / "tool").is_file())
        self.assertEqual(os.readlink(self.root / "active"), "installed")

    def test_missing_rollback_and_stale_or_unknown_plan_are_refused_before_writes(self):
        original = self.state()
        for mode, target in (("rollback", None), ("apply", "../work"), ("erase", "mirror")):
            with self.assertRaises(ValueError):
                self.change(target, mode=mode)
            self.assertFalse(self.root.exists())
        self.change()
        with self.assertRaises(ValueError):
            self.change("mirror", before=original)
        self.assertFalse((self.root / "mirror").exists())

    def test_new_session_failure_or_disconnect_restores_previous_via_existing_connection(self):
        self.change()
        for kind in ("rejected", "lost"):
            def reject(*_):
                self.assertEqual(os.readlink(self.root / "active"), "mirror")
                if kind == "lost":
                    raise EOFError()
                return False
            with self.assertRaises((ValueError, EOFError)):
                self.change("mirror", reject)
            self.assertEqual(self.state()["current"], "installed")
            self.assertEqual(os.readlink(self.root / "active"), "installed")
            self.assertFalse((self.root / "pending.json").exists())

    def test_failed_first_activation_returns_to_absence(self):
        with self.assertRaises(ValueError):
            self.change(approve=False)
        self.assertFalse((self.root / "active").is_symlink())
        self.assertEqual(self.state()["current"], None)

    def test_interruption_after_switch_recovers_before_new_work(self):
        self.change()
        old = self.state()
        new = {"current": "mirror", "previous": "installed"}
        self.install(self.root, "mirror")
        self.m.persist(self.root / "pending.json", self.manifest, {"old": old, "new": new})
        self.m.switch(self.root, "mirror")
        with self.assertRaisesRegex(ValueError, "PENDING"):
            self.state()
        with patch.object(self.m, "verify_tools", side_effect=self.check_fixture):
            self.m.recover(self.root, self.manifest)
        self.assertEqual(self.state(), old)
        self.assertEqual(os.readlink(self.root / "active"), "installed")
        self.assertFalse((self.root / "pending.json").exists())

    def test_interruption_after_verified_commit_preserves_new_version(self):
        self.change()
        old = self.state()
        self.change("mirror")
        new = self.state()
        self.m.persist(self.root / "pending.json", self.manifest, {"old": old, "new": new})
        with patch.object(self.m, "verify_tools", side_effect=self.check_fixture):
            self.m.recover(self.root, self.manifest)
        self.assertEqual(self.state(), new)
        self.assertEqual(os.readlink(self.root / "active"), "mirror")

    @staticmethod
    def stamp(path):
        info = path.lstat()
        return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns

    def test_new_pending_record_between_plan_and_lock_requires_explicit_recovery(self):
        from unittest.mock import Mock

        self.change()
        before = self.state()
        after = {"current": "mirror", "previous": "installed"}
        self.install(self.root, "mirror")
        pending = self.root / "pending.json"
        self.m.persist(pending, self.manifest, {"old": before, "new": after})
        self.m.switch(self.root, "mirror")
        files = (self.root / "active", self.root / "state.json", pending)
        snapshot = [self.stamp(p) for p in files]
        probe = Mock(return_value=True)
        with self.assertRaisesRegex(ValueError, "PENDING"):
            self.change("mirror", probe, before=before)
        probe.assert_not_called()
        self.assertEqual(snapshot, [self.stamp(p) for p in files])
        self.assertEqual(self.m.pointer(self.root), "mirror")
        with patch.object(self.m, "guest_home", return_value=self.root), \
             patch.object(self.m, "verify_tools", side_effect=self.check_fixture):
            reply = self.m.execute({"command": "recover", "manifest": self.manifest})
        self.assertEqual(reply, {"state": before})
        self.assertFalse(pending.exists())
        self.assertEqual(self.m.pointer(self.root), "installed")

    def test_late_job_or_changed_record_before_switch_never_activates_the_target(self):
        for name in ("jobs/active", "accepting", "state.json", "pending.json"):
            with self.subTest(name=name):
                self.root = self.home / name.replace("/", "-")
                self.change()
                before = self.state()
                active = self.stamp(self.root / "active")
                path = self.root / name

                def prepare(root, profile):
                    self.install(root, profile)
                    path.write_bytes(b"foreign-data")

                with patch.object(self.m, "ensure_tools", side_effect=prepare), \
                     patch.object(self.m, "verify_tools", side_effect=self.check_fixture), \
                     patch.object(self.m, "switch", wraps=self.m.switch) as switch, \
                     patch.object(self.m, "follow_up", return_value=True) as probe:
                    with self.assertRaises(ValueError):
                        self.m.change(self.root, self.manifest, "apply", "mirror", before, probe)
                    switch.assert_not_called()
                    probe.assert_not_called()
                self.assertEqual(active, self.stamp(self.root / "active"))
                self.assertEqual(path.read_bytes(), b"foreign-data")
                if name != "pending.json":
                    self.assertFalse((self.root / "pending.json").exists())

    def test_running_job_open_queue_and_concurrent_writer_block_changes(self):
        self.change()
        for path in (self.root / "jobs/active", self.root / "accepting"):
            path.touch()
            with self.assertRaises(ValueError):
                self.change("mirror")
            self.assertEqual(self.state()["current"], "installed")
            path.unlink()
        import fcntl
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.change("mirror")
        finally:
            os.close(fd)
        self.assertEqual(self.state()["current"], "installed")

    def test_foreign_install_links_and_unknown_state_are_never_replaced(self):
        self.root.symlink_to(self.home / "work")
        with self.assertRaises(ValueError):
            self.change()
        self.root.unlink()
        self.root.mkdir()
        with self.assertRaises((OSError, ValueError)):
            self.change()
        self.assertEqual(list(self.root.iterdir()), [])
        self.root.rmdir()
        self.change()
        pointer = self.root / "active"
        pointer.unlink()
        pointer.symlink_to(self.home / "work")
        with self.assertRaises(ValueError):
            self.change("mirror")
        self.assertEqual(pointer.resolve(), self.home / "work")
        pointer.unlink()
        pointer.symlink_to("installed")
        state = self.root / "state.json"
        with self.assertRaises(ValueError):
            self.m.inspect(self.root, "b"*64)
        alias = self.home / "link"
        os.link(state, alias)
        with self.assertRaises(ValueError):
            self.change("mirror")
        self.assertEqual(state.read_bytes(), alias.read_bytes())
        alias.unlink()
        raw = json.loads(state.read_text())
        raw["extra"] = "unexpected"
        state.write_text(json.dumps(raw))
        with self.assertRaises(ValueError):
            self.state()

    def test_corrupt_existing_revision_is_never_rebuilt_in_place(self):
        self.change()
        (self.root / "mirror").mkdir()
        path = self.root / "mirror" / "existing"
        path.write_bytes(b"keep")
        with self.assertRaises((ValueError, OSError)):
            self.m.ensure_tools(self.root, "mirror")
        self.assertEqual(path.read_bytes(), b"keep")

    def test_new_apply_needs_a_working_restore_target_before_staging(self):
        self.change()
        old = self.root / "installed/tool"
        old.write_text("damaged")
        with self.assertRaisesRegex(ValueError, "DIGEST"):
            self.change("mirror")
        self.assertFalse((self.root/"mirror").exists())
        self.assertFalse((self.root/"pending.json").exists())
        self.assertEqual(self.state()["current"], "installed")
        self.assertEqual(old.read_text(), "damaged")

    def test_restore_target_changed_during_reconnection_keeps_pending_record(self):
        self.change()
        old = self.root / "installed/tool"
        before = (self.root/"state.json").read_bytes()
        def break_restore(_):
            old.write_text("damaged")
            return True
        with self.assertRaisesRegex(ValueError, "DIGEST"):
            self.change("mirror", break_restore)
        self.assertEqual((self.root/"state.json").read_bytes(), before)
        self.assertTrue((self.root/"pending.json").is_file())
        self.assertEqual(old.read_text(), "damaged")
        self.assertNotEqual(self.m.pointer(self.root), "installed")
        with self.assertRaisesRegex(ValueError, "PENDING"):
            self.state()

    def test_explicit_rollback_can_leave_a_broken_active_tool_for_a_verified_copy(self):
        self.change()
        self.change("mirror")
        old = self.root / "mirror/tool"
        old.write_text("damaged")
        self.change(None, mode="rollback")
        self.assertEqual(self.state()["current"], "installed")
        self.assertEqual(old.read_text(), "damaged")
        with self.assertRaisesRegex(ValueError, "DIGEST"):
            self.change(None, mode="rollback")
        self.assertEqual(self.state()["current"], "installed")
        self.assertEqual(old.read_text(), "damaged")

    def test_no_rollback_if_verified_previous_tools_are_missing(self):
        self.change()
        self.change("mirror")
        (self.root / "installed" / "tool").unlink()
        (self.root / "installed").rmdir()
        with self.assertRaises(ValueError):
            self.change(None, mode="rollback")
        self.assertFalse((self.root / "installed").exists())
        self.assertEqual(self.state()["current"], "mirror")

    def test_work_arriving_during_followup_check_rolls_back_but_never_loses_it(self):
        self.change()
        job = self.root / "jobs/new"
        def job_arrived(*_):
            job.write_bytes(b"work")
            return True
        with self.assertRaises(ValueError):
            self.change("mirror", job_arrived)
        self.assertEqual(job.read_bytes(), b"work")
        self.assertEqual(self.state()["current"], "installed")

    def test_mirror_is_pinned_and_only_named_node_is_copied(self):
        from bmkit.supply import NODE, release_files
        import io
        import tarfile
        import hashlib
        pin = release_files("noble-r9700-v1")["node/v24.22.3/" + NODE][1]
        self.assertEqual(self.m.NODE_ARCHIVE, pin)
        archive = self.home / "fake-archive"
        binary = b"synthetic binary"
        with tarfile.open(archive, "w:gz") as output:
            for name in ("../escaped", "node-v24.22.3-linux-x64/bin/node"):
                data = tarfile.TarInfo(name)
                data.size = len(binary)
                output.addfile(data, io.BytesIO(binary))
        target = self.home / "runtime"
        with patch.object(self.m, "MIRROR", archive):
            with self.assertRaisesRegex(ValueError, "DIGEST"):
                self.m.restore_node(target)
            self.assertFalse(target.exists())
            with patch.object(self.m, "NODE_ARCHIVE", hashlib.sha256(archive.read_bytes()).hexdigest()), \
                 patch.object(self.m, "NODE_SIZE", len(binary)):
                self.m.restore_node(target)
                self.assertEqual(target.read_bytes(), binary)
                self.assertFalse((self.home / "escaped").exists())
                with self.assertRaises(FileExistsError):
                    self.m.restore_node(target)

    def test_same_version_text_cannot_accept_a_changed_executable(self):
        import hashlib
        codex = self.home / "codex"
        node = self.home / "node"
        codex.write_bytes(b"original")
        node.write_bytes(b"other")
        folder = self.home / "staged"
        folder.mkdir()
        (folder / "codex").symlink_to(codex)
        (folder / "node").symlink_to(node)
        with patch.object(self.m, "CODEX_PATH", codex), patch.object(self.m, "NODE_PATH", node), \
             patch.object(self.m, "NODE_BIN", hashlib.sha256(b"other").hexdigest()), \
             patch.object(self.m.subprocess, "check_output",
                          side_effect=[b"v24.22.3", b"codex-cli 0.180.0"]) as launch:
            with self.assertRaisesRegex(ValueError, "DIGEST"):
                self.m.verify_tools(folder, "installed")
            launch.assert_not_called()

    def test_reboot_probe_rechecks_bytes_without_installing_or_changing_state(self):
        self.change()
        prior = self.state()
        packet = {"command": "check", "manifest": self.manifest, "node": "node02",
                  "runtime": "installed", "before": None}
        with patch.object(self.m, "guest_home", return_value=self.root), \
             patch.object(self.m, "verify_tools") as verify, \
             patch.object(self.m, "ensure_tools") as install:
            self.assertEqual(self.m.execute(packet), {"state": prior})
            verify.assert_called_once_with(self.root / "installed", "installed")
            verify.side_effect = ValueError("DIGEST")
            with self.assertRaisesRegex(ValueError, "DIGEST"):
                self.m.execute(packet)
            with self.assertRaisesRegex(ValueError, "PROFILE"):
                self.m.execute(packet | {"runtime": "mirror"})
            self.assertEqual(self.state(), prior)
            install.assert_not_called()

    def test_changed_bytes_during_remote_probe_cannot_be_committed(self):
        self.change()
        prior = self.state()
        def replaced(profile):
            (self.root / profile / "tool").write_text("modified")
            return True
        with self.assertRaisesRegex(ValueError, "DIGEST"):
            self.change("mirror", replaced)
        self.assertEqual(self.state(), prior)
        self.assertEqual(os.readlink(self.root / "active"), "installed")
        self.assertEqual((self.root / "mirror/tool").read_text(), "modified")

    def test_corrupted_pending_restore_retains_evidence_and_never_selects_bad_copy(self):
        self.change()
        old = self.state()
        new = {"current": "mirror", "previous": "installed"}
        self.install(self.root, "mirror")
        journal = self.root / "pending.json"
        self.m.persist(journal, self.manifest, {"old": old, "new": new})
        self.m.switch(self.root, "mirror")
        (self.root / "installed/tool").write_text("modified")
        prior = journal.read_bytes()
        with patch.object(self.m, "verify_tools", side_effect=self.check_fixture), \
             self.assertRaisesRegex(ValueError, "DIGEST"):
            self.m.recover(self.root, self.manifest)
        self.assertEqual(journal.read_bytes(), prior)
        self.assertEqual(os.readlink(self.root / "active"), "mirror")
        with self.assertRaisesRegex(ValueError, "PENDING"):
            self.state()

    def test_noop_apply_still_checks_changed_bytes_and_active_jobs_after_probe(self):
        self.change()
        def arriving(profile):
            (self.root / "jobs/new").write_text("work")
            return True
        with self.assertRaisesRegex(ValueError, "QUEUE"):
            self.change(approve=arriving)
        self.assertEqual((self.root / "jobs/new").read_text(), "work")
        (self.root / "jobs/new").unlink()
        def changed(profile):
            (self.root / profile / "tool").write_text("modified")
            return True
        with self.assertRaisesRegex(ValueError, "DIGEST"):
            self.change(approve=changed)
        self.assertEqual((self.root / "installed/tool").read_text(), "modified")

    def test_different_journal_or_state_during_probe_is_preserved(self):
        for name in ("pending.json", "state.json"):
            with self.subTest(name=name):
                self.root = self.home / ("lab-" + name)
                self.change()
                destination = self.root / name
                def substitute(*_):
                    destination.write_bytes(b"foreign-data")
                    return True
                with self.assertRaises(ValueError):
                    self.change("mirror", substitute)
                self.assertEqual(destination.read_bytes(), b"foreign-data")
                self.assertTrue((self.root / "pending.json").is_file())
