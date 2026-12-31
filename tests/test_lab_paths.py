"""게스트의 설치 결정과 호스트의 실행 경로. 합성 자료와 전용 소켓만 사용한다."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import Mock, patch

from bmkit import lab, labguard, monitor, nvme, prepare
from bmkit.validation import Invalid


class Early(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.cd = self.root / "cdrom"
        self.live = self.root / "autoinstall.yaml"
        self.marker = self.root / "run/bm-lab-grant"
        self.marker.parent.mkdir()
        self.port = self.root / "dev/virtio-ports/org.bmkit.lab"
        self.target = labguard.expected("node02")
        self.origin = json.dumps(prepare.config("node02")).encode()
        self.live.write_bytes(self.origin)
        self.payload = self.cd / "bm/kit/item"
        self.listing = self.cd / "bm/kit/files.sha256"
        for name, data in (("autoinstall.yaml", self.origin), ("bm/labguard.py", b"guard"),
                           ("bm/late.sh", b"script"), ("boot/grub/grub.cfg", b"menu"),
                           ("bm/kit/item", b"sample")):
            file = self.cd / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
        self.manifest(labguard.checksum(self.payload))
        cmdline = self.root / "proc/cmdline"
        cmdline.parent.mkdir()
        boot = next(s for s in prepare.GRUB.splitlines() if s.strip().startswith("linux "))
        cmdline.write_text(" ".join(boot.split()[2:]))
        self.channel = Mock()
        self.serial = []

    def manifest(self, digest):
        self.listing.write_text(digest + "  item\n")
        path = self.cd / "bm/manifest.json"
        path.unlink(missing_ok=True)
        data = json.dumps(prepare.manifest(self.cd, "node02")).encode()
        path.write_bytes(data)
        self.digest = hashlib.sha256(data).hexdigest()

    def invoke(self, *, mount="/dev/sr0 iso9660 ro", first=None, last=None):
        self.channel.readline.return_value = f"ALLOW {self.digest}\n".encode()
        original = Path.open

        def paths(name):
            p = Path(name)
            return self.root / p.relative_to("/") if p.is_absolute() else p

        def scoped(path, *args, **kwargs):
            if path == self.port:
                return contextlib.nullcontext(self.channel)
            self.assertTrue(path.is_relative_to(self.root))
            return original(path, *args, **kwargs)

        with patch.object(labguard, "Path", paths), patch.object(Path, "open", scoped), \
             patch.object(Path, "is_char_device", lambda p: p == self.port), \
             patch.object(labguard, "command", return_value=mount), \
             patch.object(labguard, "serial", self.serial.append), \
             patch.object(labguard.signal, "alarm"), \
             patch.object(labguard, "observe", side_effect=[first or self.target, last or self.target]):
            labguard.early()

    def refuse(self, reason, **kwargs):
        with self.assertRaisesRegex(ValueError, "^" + reason + "$"):
            self.invoke(**kwargs)
        self.assertEqual(self.live.read_bytes(), self.origin)
        self.assertFalse((self.root / "autoinstall.bm.pending").exists())
        self.assertFalse(self.marker.exists())
        self.assertNotIn("GRANT_CONSUMED", self.serial)

    def test_read_only_boot_source_before_device_or_grant(self):
        self.refuse("MEDIA_MOUNT", mount="/dev/sr0 iso9660 rw")
        self.assertEqual(self.serial, [])
        self.channel.write.assert_not_called()

    def test_first_mismatch_never_sends_a_request(self):
        self.refuse("MISMATCH_BOARD", first=self.target | {"board": "other"})
        self.assertEqual(self.serial, [])
        self.channel.write.assert_not_called()

    def test_ambiguous_account_never_requests_permission(self):
        for key, value in (("identity", prepare.config("node02")["autoinstall"]["identity"] | {"username": "bmlab"}),
                           ("user-data", {"users": [{"name": "bluemango"}]})):
            with self.subTest(field=key):
                cfg = prepare.config("node02")
                cfg["autoinstall"][key] = value
                self.origin = json.dumps(cfg).encode()
                self.live.write_bytes(self.origin)
                (self.cd / "autoinstall.yaml").write_bytes(self.origin)
                self.manifest(labguard.checksum(self.payload))
                self.refuse("ACCOUNT")
                self.channel.write.assert_not_called()

    def test_wrong_item_stops_before_a_request(self):
        self.payload.write_bytes(b"changed")
        self.refuse("PAYLOAD")
        self.assertEqual(self.serial, ["PROBE_OK"])
        self.channel.write.assert_not_called()

    def test_invalid_listing_with_matching_manifest_still_blocks(self):
        self.manifest("0"*64)
        self.refuse("KIT_DIGEST")
        self.assertEqual(self.serial, ["PROBE_OK"])
        self.channel.write.assert_not_called()

    def test_identity_changes_after_reply_leave_storage_and_marker_alone(self):
        self.refuse("MISMATCH_NIC", last=self.target | {"nic": ["other"]})
        self.assertEqual(self.serial, ["PROBE_OK", "PAYLOAD_OK"])
        self.channel.write.assert_called_once()
        self.channel.readline.assert_called_once()

    def test_only_consume_after_two_matching_observations(self):
        self.invoke()
        self.channel.write.assert_called_once()
        self.assertEqual(json.loads(self.channel.write.call_args.args[0]),
                         {"hardware": self.target, "manifest": self.digest})
        self.assertEqual(self.serial, ["PROBE_OK", "PAYLOAD_OK", "GRANT_CONSUMED"])
        self.assertEqual(self.marker.read_text(), self.digest + "\n")
        spec = json.loads(self.live.read_bytes())["autoinstall"]["storage"]["config"]
        self.assertEqual(spec[0]["match"], {"serial": self.target["serial"]})


class Host(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.folder = self.root / "run-missing"
        self.folder.mkdir()
        self.target = labguard.expected("node02")
        self.digest = "d"*64
        self.zero = {"target": dict.fromkeys(monitor.WRITES, 0)}
        self.output = io.StringIO()
        self.log = b"Secure boot enabled\nBM_STOP_NO_GRANT\nBM_INSTALL_ERROR\n"
        self.capacity = Mock(free=16*1024**3)
        self.client, self.server = socket.socketpair()
        self.addCleanup(self.client.close)
        self.addCleanup(self.server.close)
        self.client.settimeout(2)
        self.client.sendall(json.dumps({"hardware": self.target,
                                        "manifest": self.digest}).encode() + b"\n")
        self.listener = Mock()
        self.listener.accept.return_value = self.server, None

    def test_late_input_change_refuses_grant_before_consuming_it(self):
        lab.new_disk(self.folder, self.target)
        qmp = Mock()
        qmp.state.return_value = "paused"
        qmp.snapshot.return_value = self.zero
        confirm = Mock(side_effect=Invalid("INPUT_CHANGED"))
        with contextlib.redirect_stdout(self.output):
            result = lab.serve(qmp, self.listener, self.folder, self.target, self.digest,
                               "install", confirm)
        self.assertFalse(result)
        confirm.assert_called_once_with()
        self.assertEqual(self.client.recv(128), b"DENY\n")
        self.assertFalse((self.folder / "spent").exists())
        self.assertFalse((self.folder / "install.before-grant.json").exists())
        self.assertEqual(self.output.getvalue(), "")

    def test_no_grant_if_trace_is_incomplete_at_pause(self):
        lab.new_disk(self.folder, self.target)
        qmp = Mock()
        qmp.state.return_value = "paused"
        qmp.snapshot.return_value = self.zero
        qmp.checkpoint.side_effect = Invalid("TRACE_INCOMPLETE")
        with contextlib.redirect_stdout(self.output):
            accepted = lab.serve(qmp, self.listener, self.folder, self.target, self.digest,
                                 "install", lambda: None)
        self.assertFalse(accepted)
        self.assertEqual(self.client.recv(128), b"DENY\n")
        self.assertFalse((self.folder / "spent").exists())
        self.assertNotIn("GRANTED", self.output.getvalue())

    def execute(self, case="missing", *, writes=0, change=False, state="paused", data=b"A"):
        if case != "missing":
            self.folder = self.folder.rename(self.root / ("run-" + case))
        disk = self.folder / "blank.raw"
        disk.write_bytes(data)
        info = disk.stat()
        (self.root / "receipt.json").write_text(json.dumps({"manifest": self.digest}))
        (self.folder / (case + ".log")).write_bytes(self.log)

        def shutdown(*_):
            if change:
                disk.write_bytes(b"B")
                os.utime(disk, ns=(info.st_atime_ns, info.st_mtime_ns))

        qmp = Mock()
        qmp.state.side_effect = ["prelaunch", "paused", state]

        def checkpoint(path, phase):
            self.assertEqual(path, self.folder / (case + ".trace"))
            with path.open("ab") as out:
                if phase == "start":
                    out.write(nvme.CHECK + nvme.CONTINUE)
                    out.write(b"pci_nvme_identify_ctrl identify controller\n"
                              b"pci_nvme_io_cmd cid 2 nsid 0x1 sqid 1 opc 0x2 opname 'NVME_NVM_CMD_READ'\n")
                elif phase == "before":
                    out.write(nvme.CHECK)
                    if case != "interrupt":
                        out.write(nvme.CONTINUE)
                else:
                    self.assertEqual(phase, "end")
                    out.write(nvme.CHECK + nvme.QUIT)

        qmp.checkpoint.side_effect = checkpoint
        qmp.snapshot.side_effect = [self.zero,
                                    {"target": self.zero["target"] | {"wr_operations": writes}}]
        probe = Mock()
        probe.getsockname.return_value = ("127.0.0.1", 2222)
        child = Mock()
        child.wait.return_value = child.poll.return_value = 0
        sockets = [contextlib.nullcontext(s) for s in (probe, self.listener)]
        with patch.object(lab.shutil, "disk_usage", return_value=self.capacity), \
             patch.object(lab, "preflight", return_value=self.target), patch.object(lab, "recheck"), \
             patch.object(lab, "confirm_metadata"), patch.object(lab, "provision", return_value=self.folder), \
             patch.object(lab.socket, "socket", side_effect=sockets), \
             patch.object(lab.subprocess, "Popen", return_value=contextlib.nullcontext(child)) as launch, \
             patch.object(lab, "Monitor", return_value=qmp), \
             patch.object(lab, "wait_for_shutdown", side_effect=shutdown), \
             contextlib.redirect_stdout(self.output):
            self.launch = launch
            lab.run(self.root, self.root, "node02", self.target["release"], "a"*64, case)
        args = launch.call_args.args[0]
        self.assertEqual(args[-len(nvme.arguments()):], nvme.arguments())

    def test_expected_denial_still_checks_zeroes_and_full_disk(self):
        self.execute()
        self.assertEqual(self.client.recv(128), b"DENY\n")
        self.assertIn("PASS missing", self.output.getvalue())
        self.assertIn("deallocate=0", self.output.getvalue())
        self.assertEqual(nvme.review(self.folder, "missing", self.digest)["read"], 1)
        self.assertFalse((self.folder / "spent").exists())
        self.assertEqual(json.loads((self.folder / "missing.writes.json").read_bytes()),
                         [self.zero, self.zero])
        before, after = json.loads((self.folder / "missing.comparison.json").read_bytes())
        self.assertEqual(before, after)

    def test_run_rejects_wrong_denial(self):
        self.log = self.log.replace(b"NO_GRANT", b"DISK_USED")
        with self.assertRaisesRegex(Invalid, "^NO_STOP$"):
            self.execute()
        self.assertNotIn("PASS", self.output.getvalue())

    def test_run_interrupt_requires_spent(self):
        self.log = b"Secure boot enabled\nBM_PAYLOAD_OK\n"
        with patch.object(lab, "grant", return_value=b"unused") as grant, \
             self.assertRaisesRegex(Invalid, "^INTERRUPT$"):
            self.execute("interrupt")
        grant.assert_called_once()
        self.assertFalse((self.folder / "spent").exists())
        self.assertEqual(self.client.recv(128), b"")
        self.assertNotIn("PASS", self.output.getvalue())

    def test_run_interrupt_requires_payload_even_with_spent(self):
        self.log = b"Secure boot enabled\n"
        with patch.object(lab, "untouched"), self.assertRaisesRegex(Invalid, "^INTERRUPT$"):
            self.execute("interrupt")
        self.assertEqual((self.folder / "spent").read_text(), self.digest + "\n")
        self.assertNotIn("PASS", self.output.getvalue())

    def test_run_interrupt_requires_paused(self):
        self.log = b"Secure boot enabled\nBM_PAYLOAD_OK\n"
        with patch.object(lab, "untouched"), self.assertRaisesRegex(Invalid, "^INTERRUPT$"):
            self.execute("interrupt", state="running")
        self.assertEqual((self.folder / "spent").read_text(), self.digest + "\n")
        self.assertFalse((self.folder / "interrupt.writes.json").exists())
        self.assertNotIn("PASS", self.output.getvalue())

    def test_run_accepts_stopped_interrupt_with_payload_and_spent(self):
        self.log = b"Secure boot enabled\nBM_PAYLOAD_OK\n"
        with patch.object(lab, "untouched"):
            self.execute("interrupt")
        self.assertEqual((self.folder / "spent").read_text(), self.digest + "\n")
        self.assertEqual(self.client.recv(128), b"")
        self.assertIn("PASS interrupt", self.output.getvalue())

    def test_run_accepts_existing_with_last_byte_intact(self):
        self.execute("existing", data=b"-x")
        self.assertIn("PASS existing", self.output.getvalue())
        self.assertEqual(self.client.recv(128), b"DENY\n")

    def test_run_existing_requires_last_byte(self):
        # 전후 내용과 계수는 같지만 기존 데이터 시험의 마지막 표식이 없다.
        with self.assertRaisesRegex(Invalid, "^DATA$"):
            self.execute("existing", data=b"x-")
        self.assertNotIn("PASS", self.output.getvalue())

    def test_run_rechecks_space_after_snapshot(self):
        snapshot = lab.snapshot

        def consume_space(folder):
            before = snapshot(folder)
            self.capacity.free = 0
            return before

        with patch.object(lab, "snapshot", side_effect=consume_space) as read, \
             self.assertRaisesRegex(Invalid, "^SPACE$"):
            self.execute()
        read.assert_called_once_with(self.folder)
        self.launch.assert_not_called()
        self.assertFalse((self.folder / "missing.trace").exists())
        self.assertNotIn("PASS", self.output.getvalue())

    def test_qmp_write_fails_even_if_contents_match(self):
        with self.assertRaisesRegex(Invalid, "^WRITES$"):
            self.execute(writes=1)
        self.assertNotIn("PASS", self.output.getvalue())

    def test_secure_boot_is_mandatory_even_with_no_writes(self):
        self.log = self.log.replace(b"Secure boot enabled\n", b"")
        with self.assertRaisesRegex(Invalid, "^SECURE_BOOT$"):
            self.execute()
        self.assertNotIn("PASS", self.output.getvalue())

    def test_byte_change_fails_even_with_zero_qmp_and_same_stat(self):
        with self.assertRaisesRegex(Invalid, "^WROTE$"):
            self.execute(change=True)
        before, after = json.loads((self.folder / "missing.comparison.json").read_bytes())
        self.assertEqual(before["blank.raw"][:-1], after["blank.raw"][:-1])
        self.assertNotEqual(before["blank.raw"][-1], after["blank.raw"][-1])
        self.assertNotIn("PASS", self.output.getvalue())

    def delayed(self, case):
        folder = self.root / ("run-interrupt" if case == "replay" else "run-" + case)
        folder.mkdir()
        disk = lab.new_disk(folder, self.target)
        if case == "existing":
            with disk.open("r+b") as f:
                f.seek(-1, os.SEEK_END)
                f.write(b"x")
        if case == "replay":
            (folder / "spent").write_text(self.digest + "\n")
        clock = {"paused": False, "guest": 0}
        qmp = Mock()
        qmp.state.side_effect = lambda: "paused" if clock["paused"] else "running"

        def operation(name):
            self.assertIn(name, ("stop", "cont"))
            clock["paused"] = name == "stop"

        def wait():
            if not clock["paused"]:
                clock["guest"] += 61
            self.assertLess(clock["guest"], 60, "guest timer expired during host verification")

        qmp.call.side_effect = operation
        confirmed = Mock(side_effect=wait)
        allowed = lab.serve(qmp, self.listener, folder, self.target, self.digest, case, confirmed)
        confirmed.assert_called_once_with()
        qmp.checkpoint.assert_called_once_with(folder / (case + ".trace"), "before")
        self.assertFalse(allowed)
        self.assertEqual(clock["paused"], case == "interrupt")
        self.assertEqual(self.client.recv(128), b"" if case == "interrupt" else b"DENY\n")
        if case == "existing":
            self.assertFalse((folder / "spent").exists())
            with disk.open("rb") as f:
                f.seek(-1, os.SEEK_END)
                self.assertEqual(f.read(), b"x")
        else:
            self.assertEqual((folder / "spent").read_text(), self.digest + "\n")

    def test_existing_stays_paused_for_slow_input_verification(self):
        self.delayed("existing")

    def test_replay_stays_paused_for_slow_input_verification(self):
        self.delayed("replay")

    def test_interrupt_stays_paused_until_exit_without_a_reply(self):
        self.delayed("interrupt")

    def test_rejection_cannot_spend_a_valid_grant_even_given_an_empty_disk(self):
        for case in lab.DENIALS:
            folder = self.root / ("rejected-" + case)
            folder.mkdir()
            lab.new_disk(folder, self.target)
            with self.subTest(case=case), self.assertRaisesRegex(Invalid, "^NO_GRANT$"):
                lab.grant(folder, self.target, self.digest,
                          {"hardware": self.target, "manifest": self.digest}, case=case)
            self.assertFalse((folder / "spent").exists())

    def test_normal_space_reserve_is_not_relaxed_for_an_installation(self):
        with patch.object(lab.sys, "platform", "darwin"), \
             patch.object(lab.shutil, "disk_usage") as usage:
            usage.return_value.free = 8*1024**3
            for case in ("interrupt", *lab.DENIALS):
                with self.subTest(case=case):
                    lab.check_space(self.root, case=case)
            for case in ("install", "other", None):
                with self.assertRaises(Invalid):
                    lab.check_space(self.root, case=case)
            usage.return_value.free -= 1
            for case in lab.CASES:
                with self.assertRaises(Invalid):
                    lab.check_space(self.root, case=case)
        with patch.object(lab.sys, "platform", "linux"), \
             patch.object(lab.shutil, "disk_usage") as usage:
            usage.return_value.free = 16*1024**3-1
            for case in lab.CASES:
                with self.assertRaises(Invalid):
                    lab.check_space(self.root, case=case)

    def input_trial(self, cause):
        self.assertIn("changed", lab.DENIALS)
        folder = self.root / "run-changed"
        folder.mkdir()
        lab.new_disk(folder, self.target)
        qmp = Mock()
        qmp.state.return_value = "paused"
        confirm = Mock(side_effect=cause)
        allowed = lab.serve(qmp, self.listener, folder, self.target, self.digest, "changed", confirm)
        self.assertFalse(allowed)
        self.assertEqual(self.client.recv(128), b"DENY\n")
        self.assertFalse((folder / "spent").exists())
        confirm.assert_called_once_with()
        qmp.checkpoint.assert_called_once_with(folder / "changed.trace", "before")
        return folder

    def test_changed_evidence_requires_the_specific_input_error(self):
        folder = self.input_trial(Invalid("INPUT_CHANGED"))
        self.assertEqual((folder / "changed.reason").read_bytes(), b"INPUT_CHANGED\n")

    def test_clean_input_in_a_negative_test_never_permits_an_install(self):
        folder = self.input_trial(None)
        self.assertFalse((folder / "changed.reason").exists())

    def test_an_unrelated_failure_is_not_the_input_change_test(self):
        folder = self.input_trial(Invalid("PLAN"))
        self.assertFalse((folder / "changed.reason").exists())

    def test_second_reuse_trial_accepts_only_a_separate_matching_prepared_folder(self):
        other = self.root / "separate"
        other.mkdir()
        (other / "receipt.json").write_text("{}")
        output = self.root / "output"
        output.mkdir()
        link = self.root / "alias"
        link.symlink_to(other)
        args = (output, "reuse", {}, "node02", self.target["release"], self.digest)
        with patch.object(lab, "preflight") as verify, patch.object(lab, "confirm_metadata") as menu:
            for case in set(lab.CASES) - {"reuse"}:
                with self.subTest(case=case), self.assertRaises(Invalid):
                    lab.installed_source(other, output, case, *args[2:])
            for wrong in (output, self.root, link, output / ".." / "separate" / "receipt.json"):
                with self.subTest(name=wrong.name), self.assertRaises(Invalid):
                    lab.installed_source(wrong, *args)
            verify.assert_not_called()
            self.assertEqual(lab.installed_source(other, *args), other)
            verify.assert_called_once_with(other, *args[2:])
            menu.assert_called_once_with(other, {})
            (other / "receipt.json").write_text('{"plan":"mismatch"}')
            with self.assertRaisesRegex(Invalid, "INPUT_CHANGED"):
                lab.installed_source(other, *args)
            self.assertEqual(verify.call_count, 1)

    def test_foreign_source_is_never_allowed_for_install(self):
        (self.root / "receipt.json").write_text("{}")
        src = self.root / "other"
        src.mkdir()
        with patch.object(lab, "preflight", return_value=self.target), \
             patch.object(lab, "confirm_metadata"), patch.object(lab, "provision") as create:
            with self.assertRaises(Invalid):
                lab.run(self.root, self.root, "node02", self.target["release"], self.digest,
                        "install", installed=src)
            create.assert_not_called()
