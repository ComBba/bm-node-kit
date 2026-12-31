"""재기동은 설치가 끝난 전용 사본과 별도 직렬 확인만 쓴다."""

import base64
from contextlib import ExitStack, nullcontext
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bmkit.validation import Invalid


class Budget(unittest.TestCase):
    def test_macos_requires_normal_pressure_and_room_for_the_guest(self):
        from bmkit import recovery as r
        for pressure, gib, percent, ok in (
                (1, 64, 32, True), (1, 64, 31, False), (2, 64, 99, False),
                (1, 8, 74, False), (1, 8, 75, True), (1, 64, 110, False)):
            with self.subTest(pressure=pressure, gib=gib, percent=percent), \
                 patch.object(r.sys, "platform", "darwin"), \
                 patch.object(r.subprocess, "check_output", side_effect=[
                     f"{pressure}\n{gib*1024**3}\n".encode(),
                     f"System-wide memory free percentage: {percent}%\n".encode()]) as capture:
                if ok:
                    r.memory()
                else:
                    with self.assertRaisesRegex(Invalid, "MEMORY"):
                        r.memory()
                self.assertEqual(capture.call_args_list[0].args[0],
                                 ["/usr/sbin/sysctl", "-n", "kern.memorystatus_vm_pressure_level", "hw.memsize"])
                self.assertEqual(capture.call_args_list[1].args[0], ["/usr/bin/memory_pressure", "-Q"])
        for status, data in ((b"", b"free"), (b"1\n1024\n", b"100%")):
            with patch.object(r.sys, "platform", "darwin"), \
                 patch.object(r.subprocess, "check_output", side_effect=[status, data]), \
                 self.assertRaisesRegex(Invalid, "MEMORY"):
                r.memory()

    def test_darwin_copy_reserves_working_space_above_eight_gib(self):
        from bmkit import recovery as r
        with patch.object(r.sys, "platform", "darwin"), patch.object(r, "memory", create=True) as ram, \
             patch("shutil.disk_usage") as usage:
            usage.return_value.free = 8 * 1024**3 + 256 * 1024**2 - 1
            with self.assertRaisesRegex(Invalid, "SPACE"):
                r.resources(Path.cwd())
            ram.assert_not_called()
            usage.return_value.free += 1
            r.resources(Path.cwd())
            ram.assert_called_once_with()

    def test_linux_does_not_assume_low_pressure_or_a_small_apfs_reserve(self):
        from bmkit import recovery as r
        with patch.object(r.sys, "platform", "linux"), patch("shutil.disk_usage") as usage, \
             patch.object(Path, "read_bytes") as data:
            usage.return_value.free = 16 * 1024**3 - 1
            with self.assertRaisesRegex(Invalid, "SPACE"):
                r.resources(Path.cwd())
            data.assert_not_called()
            usage.return_value.free += 1
            for invalid in (b"", b"MemFree: 9999999 kB", b"MemAvailable: 6291455 kB\n"):
                data.return_value = invalid
                with self.assertRaisesRegex(Invalid, "MEMORY"):
                    r.resources(Path.cwd())
            data.return_value = b"MemFree: 12 kB\nMemAvailable:  6291456 kB\n"
            r.resources(Path.cwd())

    def test_check_space_before_reading_media_or_client_keys(self):
        from bmkit import recovery as r
        with tempfile.TemporaryDirectory() as tmp, patch.object(r, "load", return_value={}), \
             patch.object(r, "preflight", return_value=r.expected("node02")) as check, \
             patch.object(r, "client_identity") as keys, patch.object(r, "confirm_metadata"), \
             patch.object(r, "check_space", side_effect=Invalid("SPACE")), \
             self.assertRaisesRegex(Invalid, "SPACE"):
            try:
                r.run(Path(tmp).resolve(), "node02", "noble-r9700-v1", "c"*64)
            finally:
                check.assert_not_called()
                keys.assert_not_called()


class Recovery(unittest.TestCase):
    def setUp(self):
        from bmkit import recovery
        self.recovery = recovery
        self.enterContext(patch.object(recovery, "memory", create=True))
        self.target = recovery.expected("node02")
        self.key = "SHA256:" + base64.b64encode(hashlib.sha256(b"test").digest()).decode().rstrip("=")
        self.log = b"BM_FIRSTBOOT_PRELOGIN\nBM_HOST_ID " + self.key.encode() + b"\nBM_FIRSTBOOT_SSH_OK\n"

    def prior(self, root):
        installed = root / "run-install"
        installed.mkdir()
        (installed / "install.log").write_bytes(self.log)
        (installed / "port").write_bytes(b"23456\n")
        from bmkit.lab import snapshot
        (installed / "spent").write_text("b"*64 + "\n")
        (installed / "blank.raw").write_bytes(b"preserved")
        for name in self.recovery.FIRMWARE:
            (installed / name).write_bytes(b"original")
        saved = snapshot(installed)
        empty = {"blank.raw": saved["blank.raw"][:2] + [0, 1, "0"*64]}
        (installed / "install.comparison.json").write_text(json.dumps([empty, saved]))
        record = installed / "known_hosts"
        record.write_bytes(b"[127.0.0.1]:23456 ssh-ed25519 " + base64.b64encode(b"test") + b"\n")
        return record

    def test_controller_history_and_unfinished_recovery_block_the_wrong_runtime_before_copy(self):
        from bmkit import managed, ops
        r = self.recovery
        record = {"manifest": "b"*64, "plan": "a"*64, "image": "f"*64}
        node, release = "node02", "noble-r9700-v1"
        state = {"current": "installed", "previous": "mirror"}
        saved = ops.confirmed("rollback", node, release, state, "2026-12-31T01:23:45+09:00")
        for case in ("wrong", "omitted", "stale", "pending", "busy", "edited"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                prior = self.prior(root).parent
                bound = record if case != "stale" else record | {"manifest": "0"*64}
                history = prior / "last-operation.json"
                raw = ops.encode_result(bound, saved)
                history.write_bytes(raw)
                if case == "pending":
                    (prior / "recovery-check.json").write_bytes(ops.encode_result(record, {"recheck": state}))
                if case == "edited":
                    history.write_bytes(raw.replace(b"0.180.0", b"0.170.0"))
                runtime = {"wrong": "mirror", "omitted": None}.get(case, "installed")
                contents = history.read_bytes()
                with (patch.object(r, "preflight", return_value=self.target),
                      patch.object(r, "load", return_value=record),
                      patch.object(r, "client_identity"), patch.object(r, "confirm_metadata"),
                      patch.object(r, "check_space"), patch.object(r, "clone") as clone,
                      patch.object(r, "copy_identity"),
                      patch.object(r, "boot", return_value={"within_5_minutes_after_marker": True}) as boot,
                      managed.exclusive(prior) if case == "busy" else nullcontext()):
                    with self.assertRaises((Invalid, BlockingIOError)):
                        r.run(root, node, release, record["image"], runtime)
                    clone.assert_not_called()
                    boot.assert_not_called()
                    self.assertEqual(history.read_bytes(), contents)

    def test_changed_original_during_copy_or_after_last_boot_never_passes(self):
        r = self.recovery
        for when in ("clone", "last"):
            with self.subTest(when=when), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                source = self.prior(root).parent
                raw = source / "blank.raw"

                def replace():
                    data = raw.read_bytes()
                    raw.rename(source / "preserved")
                    raw.write_bytes(data)

                def make(*args):
                    if when == "clone":
                        replace()
                    return root / ("run-recovery-" + "a"*16)

                def cycle(*args):
                    if when == "last" and args[3] == 3:
                        replace()
                    return {"within_5_minutes_after_marker": True,
                            "verified_state": {"current": None, "previous": None}}

                with (patch.object(r, "preflight", return_value=self.target),
                      patch.object(r, "load", return_value={"manifest": "b"*64}),
                      patch.object(r, "client_identity"), patch.object(r, "confirm_metadata"),
                      patch.object(r, "clone", side_effect=make),
                      patch.object(r, "copy_identity", return_value=(1, 2)),
                      patch.object(r, "check_space"), patch.object(r, "boot", side_effect=cycle) as boot):
                    with self.assertRaisesRegex(Invalid, "ORIGINAL"):
                        r.run(root, "node02", "noble-r9700-v1", "f"*64)
                    self.assertEqual(boot.call_count, 0 if when == "clone" else 3)

    def test_runtime_verification_matches_the_previous_profile_and_stops_on_changed_trust(self):
        r = self.recovery
        current = {"current": "installed", "previous": "mirror"}
        with (patch.object(r, "session", return_value="OK") as session,
              patch.object(r, "roundtrip") as transfer,
              patch.object(r, "remote", return_value=current | {"previous": None}) as check):
            with self.assertRaisesRegex(Invalid, "RUNTIME"):
                r.check_access([], "node02", "a"*64, "installed", guard=lambda: None, prior=current)
            transfer.assert_not_called()
            check.reset_mock()
            session.reset_mock()
            from unittest.mock import Mock
            stop = Mock(side_effect=[None, Invalid("HOST_CHANGED")])
            with self.assertRaisesRegex(Invalid, "HOST_CHANGED"):
                r.check_access([], "node02", "a"*64, "installed", guard=stop, prior=current)
            session.assert_called_once()
            check.assert_not_called()
            transfer.assert_not_called()

    def test_first_observed_backup_is_pinned_when_the_old_install_has_no_history(self):
        r = self.recovery
        first = {"current": "installed", "previous": "mirror"}
        observed = []

        def cycle(*args):
            observed.append(args[-1])
            return {"verified_state": first, "within_5_minutes_after_marker": True}

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            self.prior(root)
            with (patch.object(r, "preflight", return_value=self.target),
                  patch.object(r, "load", return_value={"manifest": "b"*64}),
                  patch.object(r, "client_identity"), patch.object(r, "confirm_metadata"),
                  patch.object(r, "clone", return_value=root / ("run-recovery-" + "a"*16)),
                  patch.object(r, "copy_identity", return_value=(1, 2)),
                  patch.object(r, "check_space"), patch.object(r, "boot", side_effect=cycle)):
                r.run(root, "node02", "noble-r9700-v1", "f"*64, "installed")
        self.assertEqual(observed, [None, first, first])

    def test_reboot_is_bound_to_the_same_inputs_and_final_installation_snapshot(self):
        from bmkit import ops
        r = self.recovery
        target = "node02"
        release = "noble-r9700-v1"
        record = {"manifest": "b"*64, "plan": "a"*64, "image": "f"*64}
        state = {"current": "installed", "previous": "mirror"}
        saved = ops.confirmed("rollback", target, release, state, "2026-12-31T02:00:00+09:00")
        failures = {"target": "SCOPE", "key": "KEY_PAIR", "history": "HISTORY_CHANGED",
                    "receipt": "PROVENANCE", "disk": "POST_INSTALL", "late": "TIMING"}
        for case, reason in failures.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                source = self.prior(root).parent
                receipt = root / "receipt.json"
                receipt.write_text(json.dumps(record))
                if case == "disk":
                    # 복제 단계를 대신하므로 종료 직후의 마지막 내용 대조만 실패시킨다.
                    (source / "blank.raw").write_bytes(b"different")

                def copy(*args):
                    if case == "history":
                        (source / "last-operation.json").write_bytes(ops.encode_result(record, saved))
                    if case == "receipt":
                        receipt.write_text(json.dumps(record | {"image": "c"*64}))
                    return root / ("run-recovery-" + "a"*16)

                def boot(*args):
                    return {"verified_state": state, "within_5_minutes_after_marker":
                            not (case == "late" and args[3] == 2)}

                hardware = r.expected("node01") if case == "target" else self.target
                with (patch.object(r, "preflight", return_value=hardware), patch.object(r, "confirm_metadata"),
                      patch.object(r, "client_identity", side_effect=[None, Invalid("KEY_PAIR")]
                                   if case == "key" else None),
                      patch.object(r, "check_space"), patch.object(r, "copy_identity"),
                      patch.object(r, "clone", side_effect=copy) as clone,
                      patch.object(r, "boot", side_effect=boot) as started):
                    with self.assertRaisesRegex(Invalid, reason):
                        r.run(root, target, release, record["image"], "installed")
                    self.assertEqual(clone.call_count, int(case != "target"))
                    self.assertEqual(started.call_count, 3 if case in ("disk", "late") else 0)

    def test_replica_space_before_clone_and_again_before_every_reboot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            self.prior(root)
            with patch.object(self.recovery, "external_root", return_value=root), \
                 patch.object(self.recovery, "load", return_value={"manifest": "b"*64}), \
                 patch.object(self.recovery, "preflight", return_value=self.target), \
                 patch.object(self.recovery, "client_identity"), \
                 patch.object(self.recovery, "confirm_metadata"), \
                 patch.object(self.recovery.sys, "platform", "darwin"), \
                 patch("shutil.disk_usage") as usage, \
                 patch.object(self.recovery, "clone", return_value=root/"run-recovery") as clone, \
                 patch.object(self.recovery, "copy_identity", return_value=(1, 2)), \
                 patch.object(self.recovery, "boot") as boot:
                usage.return_value.free = 8 * 1024**3 - 1
                with self.assertRaisesRegex(Invalid, "SPACE"):
                    self.recovery.run(root, "node02", "noble-r9700-v1", "f"*64)
                clone.assert_not_called()
                usage.return_value.free += 1 + 256 * 1024**2
                def first(*args):
                    usage.return_value.free -= 1
                    return {"within_5_minutes_after_marker": True,
                            "verified_state": {"current": None, "previous": None}}
                boot.side_effect = first
                with self.assertRaisesRegex(Invalid, "SPACE"):
                    self.recovery.run(root, "node02", "noble-r9700-v1", "f"*64)
                clone.assert_called_once()
                boot.assert_called_once()

    def test_replaced_disk_or_firmware_blocks_later_boot(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            copied = root / "run-recovery"
            copied.mkdir()
            sizes = {"blank.raw": self.target["size"]}
            sizes.update({key: size for key, (size, _) in self.recovery.FIRMWARE.items()})
            for name, size in sizes.items():
                with (copied / name).open("xb") as stream:
                    stream.truncate(size)
            reference = self.recovery.copy_identity(copied)
            for name, size in sizes.items():
                with self.subTest(name=name):
                    file = copied / name
                    other = root / "other"
                    file.rename(other)
                    with file.open("xb") as stream:
                        stream.truncate(size)
                    self.assertNotEqual(reference, self.recovery.copy_identity(copied))
                    file.unlink()
                    file.symlink_to(other)
                    with self.assertRaises(Invalid):
                        self.recovery.copy_identity(copied)
                    file.unlink()
                    os.link(other, file)
                    with self.assertRaises(Invalid):
                        self.recovery.copy_identity(copied)
                    file.unlink()
                    other.rename(file)
                    self.assertEqual(reference, self.recovery.copy_identity(copied))

    def test_do_not_report_a_cycle_as_success_when_the_copy_changed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            self.prior(root)
            with patch.object(self.recovery, "external_root", return_value=root), \
                 patch.object(self.recovery, "load", return_value={"manifest": "b"*64}), \
                 patch.object(self.recovery, "preflight", return_value=self.target), \
                 patch.object(self.recovery, "client_identity"), \
                 patch.object(self.recovery, "confirm_metadata"), \
                 patch.object(self.recovery, "check_space"), \
                 patch.object(self.recovery, "clone", return_value=root/"run-recovery"), \
                 patch.object(self.recovery, "copy_identity",
                              side_effect=[1, 1, 2, 2, 2, 2, 2]) as identity, \
                 patch.object(self.recovery, "boot", return_value={"within_5_minutes_after_marker": True}) as boot:
                with self.assertRaisesRegex(Invalid, "REPLACED"):
                    self.recovery.run(root, "node02", "noble-r9700-v1", "f"*64)
                boot.assert_called_once()
                self.assertEqual(identity.call_count, 3)

    def test_qemu_lifetime_is_bound_to_the_recovery_runner(self):
        for cycle in (1, 2, 3):
            with self.subTest(cycle=cycle):
                args = self.recovery.command(self.target, 23456, cycle)
                self.assertEqual(args.count("-run-with"), 1)
                self.assertEqual(args[args.index("-run-with")+1], "exit-with-parent=on")
                self.assertNotIn("-daemonize", args)
        installer = self.recovery.qemu(self.target, "/tmp/gate.sock", "install", 23456)
        self.assertNotIn("-run-with", installer)

    def test_disk_only_boot_has_no_install_media_or_grant_channel(self):
        for cycle in (1, 2, 3):
            cmd = self.recovery.command(self.target, 23456, cycle)
            text = " ".join(cmd)
            for token in ("restrict=on", "127.0.0.1:23456-:22", "secure,value=on",
                          "file=blank.raw", "order=c", "-no-reboot", "null,id=control",
                          f"file:restart-{cycle}.log"):
                self.assertIn(token, text)
            for token in ("socket,id=control", "lab.iso", "cdrom", "/dev/", "once=d", "bridge="):
                self.assertNotIn(token, text)
        for invalid in (0, 4, True, "1", "../file"):
            with self.assertRaises(ValueError):
                self.recovery.command(self.target, 23456, invalid)
        with self.assertRaises(ValueError):
            self.recovery.command(self.target | {"vendor": "other"}, 23456, 1)

    def test_serial_proof_requires_same_host_and_never_a_second_install(self):
        self.recovery.confirm(self.log, self.key)
        for wrong in (b"", self.log+self.log, self.log.replace(b"BM_FIRSTBOOT_PRELOGIN", b"none"),
                      self.log.replace(b"BM_FIRSTBOOT_SSH_OK", b"BM_FIRSTBOOT_FAIL"),
                      b"BM_GRANT_CONSUMED\n" + self.log, b"BM_LATE_OK\n" + self.log,
                      self.log + b"BM_INSTALL_ERROR", self.log.replace(b"SSH_OK", b"SSH_OK_PENDING"),
                      self.log.replace(b"PRELOGIN", b"PRELOGIN_EXTRA"), b"BM_HOST_ID other\n" + self.log):
            with self.assertRaises(Invalid):
                self.recovery.confirm(wrong, self.key)
        with self.assertRaises(Invalid):
            self.recovery.confirm(self.log, "SHA256:" + "a"*43)

    def test_measured_intervals_are_ordered_and_never_real_world_acceptance(self):
        result = self.recovery.measure(1, 10, 610, 620)
        self.assertEqual(result["boot_seconds"], 600)
        self.assertEqual(result["ssh_seconds"], 10)
        self.assertFalse(result["physical"])
        self.assertTrue(result["within_5_minutes_after_marker"])
        self.assertFalse(self.recovery.measure(2, 0, 5, 306)["within_5_minutes_after_marker"])
        for bad in ((1, 11, 4, 5), (1, 0, 10, 9), (3, 1, 2, float("inf"))):
            with self.assertRaises(Invalid):
                self.recovery.measure(*bad)

    def test_reconnect_rechecks_guest_before_other_commands(self):
        r = self.recovery
        for rows, reason in ((["bad", "OK"], "IDENTITY"), (["OK", "bad"], "TOOLS")):
            with self.subTest(reason=reason), patch.object(r, "session", side_effect=rows) as ssh, \
                 patch.object(r, "roundtrip") as copy, patch.object(r, "remote") as verify:
                with self.assertRaisesRegex(Invalid, reason):
                    r.check_access([], "node02", "a"*64, "installed", guard=lambda: None, prior=None)
                self.assertEqual(ssh.call_count, 1 if reason == "IDENTITY" else 2)
                verify.assert_not_called()
                copy.assert_not_called()

    def test_recovery_must_refuse_unfinished_install_before_copying(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root/"run-install").mkdir()
            with patch.object(self.recovery, "copy_installed") as create, \
                 self.assertRaises((ValueError, OSError)):
                self.recovery.clone(root, "b"*64)
            create.assert_not_called()
            self.assertFalse((root/"run-recovery").exists())

    def test_expected_runtime_must_survive_new_boot_with_same_manifest(self):
        old = {"current": "installed", "previous": "mirror"}
        with patch.object(self.recovery, "session", return_value="OK"), \
             patch.object(self.recovery, "roundtrip") as transfer, \
             patch.object(self.recovery, "remote", return_value=old) as verify:
            def ready():
                return None
            self.recovery.check_access([], "node02", "f"*64, "installed", guard=ready, prior=None)
            verify.assert_called_once_with([], "node02", "f"*64, "check", "installed", guard=ready)
            transfer.assert_called_once()
            verify.return_value = old | {"current": "mirror"}
            transfer.reset_mock()
            with self.assertRaises(Invalid):
                self.recovery.check_access([], "node02", "f"*64, "installed", guard=ready, prior=None)
            transfer.assert_not_called()

    def test_new_run_preserves_previous_directories_and_rejects_name_collisions(self):
        import secrets
        r = self.recovery
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source = root / "run-install"
            source.mkdir()
            for name in ("run-recovery", "reconnect-1", "reconnect-2", "reconnect-3"):
                (root / name).mkdir()
                (root / name / "preserved").write_bytes(b"saved")
            old = {p: p.read_bytes() for p in root.glob("*/preserved")}
            with (source / "blank.raw").open("xb") as f:
                f.truncate(self.target["size"])
            code, variables = list(r.FIRMWARE)
            (source / code).write_bytes(b"code")
            (source / variables).write_bytes(b"vars")
            pins = {code: (4, hashlib.sha256(b"code").hexdigest()), variables: (4, "")}
            with (patch.object(r, "load", return_value=[{}, {}]), patch.object(r, "compare"),
                  patch.object(r, "FIRMWARE", pins), patch.object(r, "copy_installed") as clone,
                  patch.object(secrets, "token_hex", return_value="a"*16)):
                dest = r.clone(root, "b"*64)
                self.assertEqual(dest, root / ("run-recovery-" + "a"*16))
                clone.assert_called_once_with(root, dest, "b"*64, guard=r.resources)
                for name in pins:
                    self.assertEqual((source/name).read_bytes(), (dest/name).read_bytes())
                    self.assertFalse((source/name).samefile(dest/name))
                with self.assertRaises(FileExistsError):
                    r.clone(root, "b"*64)
                clone.assert_called_once()
            self.assertEqual({p: p.read_bytes() for p in root.glob("*/preserved")}, old)

    def test_firmware_target_is_exclusive_even_when_a_link_appears_after_copy(self):
        r = self.recovery
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source = root / "run-install"
            source.mkdir()
            with (source / "blank.raw").open("xb") as f:
                f.truncate(self.target["size"])
            code, variables = list(r.FIRMWARE)
            (source / code).write_bytes(b"code")
            (source / variables).write_bytes(b"vars")
            pins = {code: (4, hashlib.sha256(b"code").hexdigest()), variables: (4, "")}
            keep = root / "untouched"
            keep.write_bytes(b"keep")

            def insert(_, destination, *args, **kwargs):
                (destination / code).symlink_to(keep)

            with patch.object(r, "load", return_value=[{}, {}]), patch.object(r, "compare"), \
                 patch.object(r, "FIRMWARE", pins), patch.object(r, "copy_installed", side_effect=insert), \
                 self.assertRaises((Invalid, FileExistsError)):
                r.clone(root, "b"*64)
            self.assertEqual(keep.read_bytes(), b"keep")

    def test_previous_or_outside_recovery_folder_is_never_a_write_target(self):
        r = self.recovery
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            trial = root / "trial"
            trial.mkdir()
            for name in ("run-recovery", "run-recovery-ABCD", "run-recovery-" + "a"*17,
                         "run-recovery-" + "g"*16, "../run-recovery-" + "a"*16):
                with self.subTest(name=name):
                    dst = (trial / name).resolve()
                    dst.mkdir()
                    with self.assertRaisesRegex(Invalid, "REUSE"):
                        r.copy_installed(trial, dst, "b"*64)
                    self.assertEqual(list(dst.iterdir()), [])

    def test_restart_never_chooses_a_different_installation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            dst = root / ("run-recovery-" + "f"*16)
            dst.mkdir()
            with self.assertRaisesRegex(Invalid, "REUSE"):
                self.recovery.copy_installed(root, dst, "b"*64, installed=root / "other")
            self.assertEqual(list(dst.iterdir()), [])

    def test_ordered_request_clock_is_distinct_from_qmp_and_physical_power(self):
        for cycle in (True, 0, 4, 1.5):
            with self.subTest(cycle=cycle), self.assertRaises(Invalid):
                self.recovery.measure(cycle, 9, 10, 12)
        for requested in (11, float("nan"), float("inf"), False):
            with self.subTest(requested=requested), self.assertRaises(Invalid):
                self.recovery.measure(1, 9, 10, 12, requested=requested)
        row = self.recovery.measure(2, 9, 10, 310, requested=1.25)
        self.assertEqual(row["request_to_ssh_seconds"], 308.75)
        self.assertEqual(row["cont_to_ssh_seconds"], 301)
        self.assertEqual(row["ssh_seconds"], 300)
        self.assertTrue(row["within_5_minutes_after_marker"])
        self.assertIsNone(row["power_on_to_ssh_seconds"])
        late = self.recovery.measure(3, 9, 10, 310.0001)
        self.assertFalse(late["within_5_minutes_after_marker"])
        self.assertIsNone(late["request_to_ssh_seconds"])

    def test_guest_cleanup_targets_only_the_child_and_reaps_an_ignored_stop(self):
        from unittest.mock import Mock
        import subprocess
        for status in (None, 2):
            with self.subTest(status=status):
                child = Mock()
                child.poll.return_value = status
                child.wait.side_effect = [subprocess.TimeoutExpired("guest", 30), -9]
                self.recovery.stop_child(child)
                if status is None:
                    child.terminate.assert_called_once_with()
                    child.kill.assert_called_once_with()
                    self.assertEqual(child.wait.call_count, 2)
                    self.assertTrue(all(0 < c.kwargs["timeout"] <= 30 for c in child.wait.call_args_list))
                else:
                    child.terminate.assert_not_called()
                    child.kill.assert_not_called()

    def test_cli_rejects_incomplete_scope_and_never_echoes_local_arguments(self):
        import io
        r = self.recovery
        good = ["--lab", "--node", "node02", "--sha256", "b"*64, "--release", "noble-r9700-v1",
                "--prepared", "private-synthetic"]
        for args in (good[1:], good + ["--runtime", "wrong"], good + ["--device", "invalid"]):
            with self.subTest(args=args), patch.object(r.sys, "argv", ["recovery", *args]), \
                 patch.object(r.sys, "stderr", io.StringIO()) as err, patch.object(r, "run") as run:
                self.assertEqual(r.main(), 2)
                self.assertIn("ARGUMENTS", err.getvalue())
                self.assertNotIn("private-synthetic", err.getvalue())
                run.assert_not_called()

    def test_clone_requires_install_writes_before_disk_inspection(self):
        from bmkit.monitor import WRITES
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            self.prior(root)
            idle = {"target": dict.fromkeys(WRITES, 0)}
            (root / "run-install/install.writes.json").write_text(json.dumps([idle, idle]))
            with self.assertRaisesRegex(Invalid, "NO_IO"):
                self.recovery.clone(root, "b"*64)

    def test_serial_replacement_stops_before_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "serial"
            path.write_bytes(self.log)
            other = path.with_name("other")
            other.write_bytes(self.log)
            with patch("os.open", side_effect=AssertionError("opened")) as read, self.assertRaisesRegex(Invalid, "SERIAL"):
                self.recovery.serial_bytes(path, other.lstat())
            read.assert_not_called()

    def test_restart_markers_must_bracket_host_identity(self):
        prelogin, host, ready = self.log.splitlines(keepends=True)
        for data in (prelogin + ready + host, host + prelogin + ready):
            with self.subTest(data=data), self.assertRaisesRegex(Invalid, "REBOOT"):
                self.recovery.confirm(data, self.key)

    def test_virtual_boot_protocol_records_real_boundaries_only_for_unchanged_copy(self):
        import io
        import json
        import time
        from unittest.mock import MagicMock
        from bmkit.monitor import WRITES

        failures = {"prelaunch": "REPLACED", "space": "SPACE", "shutdown": "REPLACED",
                    "before-cont": "SPACE", "pre-io": "INITIAL_IO", "serial": "SERIAL",
                    "access": "HOST_ID", "firmware": "DIGEST", "before-launch": "REPLACED",
                    "monitor": "QMP", "late-install": "REINSTALL", "exit": "QEMU_EXIT",
                    "final-key": "HOST_ID", "paused": "TIMEOUT", "failed": "FIRSTBOOT",
                    "final-io": "NO_IO", "trust": "ORIGINAL", "spent": "PROVENANCE"}
        for replace in (*failures, None):
            with self.subTest(replace=replace), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.prior(root)
                folder = root / ("run-recovery-" + "a"*16)
                folder.mkdir()
                if replace == "spent":
                    (root / "run-install/spent").write_text("f"*64 + "\n")
                children = []
                copies = [1]
                calls = []
                before = {"target": dict.fromkeys(WRITES, 0)}
                after = {"target": before["target"] | {"wr_operations": 2, "wr_bytes": 1024}}
                epoch = time.monotonic() - 100
                times = [(epoch + offset, f"2026-12-31T01:0{cycle}:{offset:02}.000+09:00")
                         for cycle in range(1, 4) for offset in (1, 2, 9, 14)]

                def start(args, **kwargs):
                    self.assertNotIn("lab.iso", " ".join(args))
                    self.assertEqual(args.count("-run-with"), 1)
                    self.assertEqual(args[args.index("-run-with")+1], "exit-with-parent=on")
                    log = args[args.index("-serial")+1].removeprefix("file:")
                    if replace == "serial" and log == "restart-2.log":
                        path = folder / log
                        if path.exists():
                            path.rename(folder / "old-log")
                        path.symlink_to(folder / "restart-1.log")
                    else:
                        data = b"BM_FIRSTBOOT_FAIL\n" if replace == "failed" else self.log
                        (folder / log).write_bytes(data)
                    child = MagicMock()
                    child.__enter__.return_value = child
                    children.append(child)
                    child.poll.return_value = None if replace == "monitor" else 0
                    child.wait.return_value = 7 if replace == "exit" else 0
                    if replace == "prelaunch":
                        copies[0] += 1
                    return child

                def monitor(child):
                    instance = MagicMock()
                    initial = "running" if replace == "monitor" else "prelaunch"
                    running = "paused" if replace == "paused" else "running"
                    instance.state.side_effect = [initial, running, "running", "shutdown"]
                    if replace == "trust":
                        (root / "run-install/spent").write_bytes(b"changed")
                    instance.snapshot.side_effect = [
                        after if replace == "pre-io" else before,
                        before if replace == "final-io" else after]
                    def execute(command):
                        calls.append(command)
                        if command == "quit":
                            if replace == "shutdown":
                                copies[0] += 1
                            if replace == "late-install":
                                with (folder / "restart-1.log").open("ab") as f:
                                    f.write(b"BM_INSTALL_ERROR\n")
                            if replace == "final-key":
                                record = next(root.glob("reconnect-*/known_hosts"))
                                record.write_bytes(record.read_bytes().replace(b"dGVzdA==", b"b3RoZXI="))
                    instance.call.side_effect = execute
                    return instance

                def capacity(path, *, replica, extra=0):
                    self.assertTrue(replica)
                    if path == folder and replace == "before-launch" and not launch.called:
                        copies[0] += 1
                    if path == folder and (replace == "space" or (replace == "before-cont" and launch.called)):
                        raise Invalid("SPACE")

                def authenticate(path, port, expected):
                    self.assertEqual(expected, self.key)
                    data = (root / "run-install/known_hosts").read_bytes()
                    if replace == "access" and path.name.endswith("-2"):
                        data = data.replace(b"dGVzdA==", b"b3RoZXI=")
                    (path / "known_hosts").write_bytes(data)
                    return []

                r = self.recovery
                with ExitStack() as stack:
                    def stub(name, **kwargs):
                        return stack.enter_context(patch.object(r, name, **kwargs))

                    stub("preflight", return_value=self.target)
                    stub("load", return_value={"manifest": "b"*64})
                    stub("client_identity")
                    stub("confirm_metadata")
                    stub("clone", return_value=folder)
                    stub("check_blob", side_effect=Invalid("DIGEST") if replace == "firmware" else None)
                    stub("copy_identity", side_effect=lambda path: copies[0])
                    stub("check_space", side_effect=capacity)
                    stub("Monitor", side_effect=monitor)
                    stack.enter_context(patch.object(r.time, "sleep", side_effect=lambda n: calls.append(("wait", n))))
                    sock = stack.enter_context(patch.object(r.socket, "socket"))
                    launch = stack.enter_context(patch.object(r.subprocess, "Popen", side_effect=start))
                    stub("authenticate", side_effect=authenticate)
                    stub("remote", return_value={"current": None, "previous": None})
                    stub("session", return_value="OK")
                    sftp = stub("roundtrip")
                    stub("stamp", side_effect=times)
                    output = stack.enter_context(patch.object(r.sys, "stdout", new_callable=io.StringIO))
                    sock.return_value.__enter__.return_value.getsockname.return_value = ("127.0.0.1", 23456)
                    if replace:
                        with self.assertRaisesRegex(Invalid, failures[replace]):
                            r.run(root, "node02", "noble-r9700-v1", "f"*64)
                        if replace == "monitor":
                            children[0].terminate.assert_called_once_with()
                            children[0].wait.assert_called_once_with(timeout=30)
                        if replace in ("failed", "paused"):
                            sftp.assert_not_called()
                        if replace in ("serial", "access"):
                            self.assertEqual(launch.call_count, 2)
                            self.assertEqual(sftp.call_count, 1)
                            self.assertEqual(json.loads(output.getvalue())["cycle"], 1)
                            self.assertEqual(list(folder.glob("*.json")), [folder / "restart-1.json"])
                            self.assertFalse((folder / "restart-3.log").exists())
                            continue
                        if replace in ("space", "firmware", "before-launch", "spent"):
                            launch.assert_not_called()
                        if replace in ("space", "prelaunch", "before-cont", "pre-io", "monitor", "trust"):
                            self.assertNotIn("cont", calls)
                            sftp.assert_not_called()
                        self.assertEqual(output.getvalue(), "")
                        self.assertFalse(list(folder.glob("*.json")))
                        continue
                    r.run(root, "node02", "noble-r9700-v1", "f"*64)
                    self.assertEqual(sftp.call_count, 3)
                    self.assertEqual(sorted(p.name for p in root.glob("reconnect-*")),
                                     ["reconnect-" + "a"*16 + f"-{i}" for i in (1, 2, 3)])
                    for child in children:
                        child.wait.assert_called_once_with(timeout=30)
                    self.assertEqual(calls, ["cont", "system_powerdown", ("wait", 2), "quit"] * 3)
                    outputs = [json.loads(row) for row in output.getvalue().splitlines()]
                    self.assertEqual([row["cycle"] for row in outputs], [1, 2, 3])
                    for n, row in enumerate(outputs):
                        self.assertEqual(row["request_to_ssh_seconds"], 13)
                        self.assertEqual(row["cont_to_ssh_seconds"], 12)
                        self.assertEqual(row["ssh_seconds"], 5)
                        self.assertEqual([row[key] for key in ("requested_kst", "cont_kst",
                                         "marker_observed_kst", "ssh_completed_kst")],
                                         [at for _, at in times[n*4:n*4+4]])
                        saved = json.loads((folder / f"restart-{n+1}.json").read_bytes())
                        self.assertEqual(saved, {"result": row, "counters": [before, after]})

    def test_previous_serial_and_saved_key_must_agree_before_copy_or_boot(self):
        import os
        r = self.recovery
        for variant in ("missing", "changed", "link", "port", "during-copy"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                record = self.prior(root)
                if variant == "missing":
                    record.unlink()
                elif variant == "changed":
                    record.write_bytes(record.read_bytes().replace(b"dGVzdA==", b"b3RoZXI="))
                elif variant == "link":
                    os.link(record, root / "shared")
                elif variant == "port":
                    (record.parent / "port").write_bytes(b"12345\n")

                def clone(*args):
                    if variant == "during-copy":
                        record.write_bytes(b"changed")
                    return root / "run-recovery"

                with (patch.object(r, "preflight", return_value=self.target),
                      patch.object(r, "load", return_value={"manifest": "b"*64}),
                      patch.object(r, "client_identity"), patch.object(r, "confirm_metadata"),
                      patch.object(r, "clone", side_effect=clone) as create,
                      patch.object(r, "copy_identity", return_value=(1, 2)),
                      patch.object(r, "check_space"),
                      patch.object(r, "boot", return_value={"within_5_minutes_after_marker": True,
                                                           "verified_state": {"current": None, "previous": None}}) as boot):
                    with self.assertRaises((Invalid, OSError)):
                        r.run(root, "node02", "noble-r9700-v1", "f"*64)
                    self.assertEqual(create.call_count, int(variant == "during-copy"))
                    boot.assert_not_called()
                    if variant == "missing":
                        self.assertFalse(record.exists())
