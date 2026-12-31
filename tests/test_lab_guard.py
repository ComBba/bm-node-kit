"""합성 승인만 쓴다. 장치 파일을 열지 않는다."""

import copy
import hashlib
import os
from pathlib import Path
import tempfile
import unittest


class LabGuard(unittest.TestCase):
    def setUp(self):
        from bmkit import labguard
        self.guard = labguard
        self.sample = labguard.expected("node02")
        self.report = copy.deepcopy(self.sample)

    def test_always_reject_absent_approval_first(self):
        with self.assertRaisesRegex(ValueError, "NO_GRANT"):
            self.guard.validate(None, {})

    def test_each_field_independently_blocks(self):
        self.guard.validate(self.sample, self.report)
        for key in ("node", "release", "board", "vendor", "cpu", "nic", "model", "serial",
                    "short", "size", "secure", "blank", "disk_count", "transport"):
            with self.subTest(field=key):
                for value in (None, "?", 0, [], True if key not in ("secure", "blank") else 1):
                    with self.assertRaises(ValueError):
                        self.guard.validate(self.sample, self.report | {key: value})
        with self.assertRaises(ValueError):
            self.guard.validate(self.sample, self.report | {"extra": "field"})

    def test_cannot_promote_nonlab_values_even_if_both_match(self):
        for key, value in (("board", "independent"), ("release", "new"), ("serial", "*"),
                           ("size", 0), ("node", "node03"), ("secure", False), ("blank", False),
                           ("disk_count", 2), ("nic", []), ("model", "other")):
            with self.subTest(field=key), self.assertRaises(ValueError):
                item = self.report | {key: value}
                self.guard.validate(item, item)
        other = self.guard.expected("node01")
        with self.assertRaises(ValueError):
            self.guard.validate(other, self.sample)
        self.assertNotEqual(other["short"], self.sample["short"])

    def test_child_mounts_partitions_extra_disks_and_signatures_block(self):
        d = dict(name="nvme0n1", type="disk", size=self.sample["size"], ro=False,
                 model=self.sample["model"], serial=self.sample["short"], tran="nvme",
                 fstype=None, mountpoints=[None])
        optical = dict(name="sr0", type="rom", ro=True)
        loop = dict(name="loop0", type="loop", ro=True)
        self.assertEqual(self.guard.single_disk([optical, d, loop]), d)
        for bad in ([], [d, d], [d, {"type":"disk","name":"sda"}],
                    [d, {"type":"mpath"}], [dict(d, children=[{"type":"part"}])],
                    [dict(d, mountpoints=["/"])], [dict(d, fstype="ext4")],
                    [dict(d, tran="sata")], [dict(d, ro=True)], [dict(d, name="../x")],
                    [dict(d, name="sda")], [d, dict(loop, ro=False)]):
            with self.subTest(case=bad), self.assertRaises(ValueError):
                self.guard.single_disk(bad)
        with self.assertRaises(ValueError):
            self.guard.blanks({"signatures": [{"offset": "512"}]})
        for bad in ({}, {"signatures": None}):
            with self.assertRaises(ValueError):
                self.guard.blanks(bad)
        self.guard.blanks({"signatures": []})

    def test_storage_only_after_matching_real_udev_id_and_one_shot_grant(self):
        for permit in (None, b"NO\n", b"", b"GO\n", b"ALLOW wrong\n"):
            with self.assertRaises(ValueError):
                self.guard.storage(self.report, "a"*64, permit)
        permit = b"ALLOW " + b"a"*64 + b"\n"
        items = self.guard.storage(self.report, "a"*64, permit)["config"]
        self.assertEqual(items[0]["match"], {"serial": self.report["serial"]})
        self.assertNotIn("path", items[0])
        self.assertEqual(items[0]["ptable"], "gpt")
        self.assertEqual([c["path"] for c in items if c["type"] == "mount"], ["/", "/boot/efi"])
        for bad in ("*", "a?", "foo[0]", self.report["short"], self.report["serial"].lower()):
            with self.assertRaises(ValueError):
                self.guard.storage(self.report | {"serial": bad}, "a"*64, permit)


class Permit(unittest.TestCase):
    def setUp(self):
        from bmkit import lab, labguard
        self.lab = lab
        self.expected = labguard.expected("node02")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.disk = lab.new_disk(self.base, self.expected)
        self.manifest = hashlib.sha256(b"test").hexdigest()
        self.message = {"hardware": self.expected, "manifest": self.manifest}

    def ask(self, request=None):
        return self.lab.grant(self.base, self.expected, self.manifest,
                              self.message if request is None else request)

    def request_install(self, counters, *, state="paused"):
        import contextlib
        import io
        import json
        import socket
        from unittest.mock import Mock

        monitor = Mock()
        monitor.state.return_value = state
        monitor.snapshot.return_value = counters
        client, server = socket.socketpair()
        with client, server:
            client.settimeout(2)
            client.sendall(json.dumps(self.message).encode() + b"\n")
            listener = Mock()
            listener.accept.return_value = (server, None)
            # 실제 QEMU 실행의 허가 표식과 합성 CI 출력을 구분한다.
            with contextlib.redirect_stdout(io.StringIO()) as events:
                result = self.lab.serve(monitor, listener, self.base, self.expected,
                                        self.manifest, "install", lambda: None)
            self.assertEqual(events.getvalue(), "BM_LAB_GRANTED\n" if result else "")
            return result, client.recv(128), monitor

    def test_grant_requires_persisted_zero_activity_after_pausing_the_guest(self):
        import json
        from unittest.mock import call
        from bmkit.monitor import WRITES
        zero = {"target": dict.fromkeys(WRITES, 0)}
        result, reply, monitor = self.request_install(zero)
        self.assertTrue(result)
        self.assertEqual(reply, b"ALLOW " + self.manifest.encode() + b"\n")
        self.assertEqual(monitor.method_calls,
                         [call.call("stop"), call.state(),
                          call.checkpoint(self.base / "install.trace", "before"),
                          call.snapshot("install"), call.call("cont")])
        self.assertEqual(json.loads((self.base/"install.before-grant.json").read_bytes()), zero)
        self.assertTrue((self.base / "spent").is_file())

    def test_pregrant_activity_and_incomplete_counters_block_even_with_an_empty_disk(self):
        from bmkit.monitor import WRITES
        zero = dict.fromkeys(WRITES, 0)
        for bad in [zero | {name: 1} for name in WRITES] + [{}, zero | {"wr_bytes": False}]:
            with self.subTest(counters=bad):
                result, reply, monitor = self.request_install({"target": bad})
                self.assertFalse(result)
                self.assertEqual(reply, b"DENY\n")
                monitor.call.assert_called_with("cont")
                self.assertFalse((self.base/"spent").exists())
                self.assertEqual(self.disk.stat().st_blocks, 0)
                (self.base/"install.before-grant.json").unlink(missing_ok=True)

    def test_running_guest_cannot_consume_a_grant(self):
        from bmkit.monitor import WRITES
        with self.assertRaisesRegex(ValueError, "NOT_PAUSED"):
            self.request_install({"target": dict.fromkeys(WRITES, 0)}, state="running")
        self.assertFalse((self.base/"spent").exists())

    def test_pregrant_record_is_exclusive(self):
        from bmkit.monitor import WRITES
        proof = self.base/"install.before-grant.json"
        proof.write_bytes(b"preserved")
        result, reply, monitor = self.request_install({"target": dict.fromkeys(WRITES, 0)})
        self.assertFalse(result)
        self.assertEqual(reply, b"DENY\n")
        self.assertEqual(proof.read_bytes(), b"preserved")
        self.assertFalse((self.base/"spent").exists())

    def test_atomically_consume_before_guest_can_write(self):
        self.assertEqual(self.ask(), b"ALLOW " + self.manifest.encode() + b"\n")
        self.assertTrue((self.base / "spent").is_file())
        self.assertEqual(self.disk.stat().st_blocks, 0)
        with self.assertRaises((ValueError, FileExistsError)):
            self.ask()
        with self.assertRaises((ValueError, FileExistsError)):
            self.lab.new_disk(self.base, self.expected)

    def test_interrupt_before_reply_cannot_replay(self):
        (self.base / "spent").touch()
        with self.assertRaises((ValueError, FileExistsError)):
            self.ask()
        self.assertEqual(self.disk.stat().st_blocks, 0)

    def test_reject_unrecognised_request_without_touching_disk(self):
        for bad in ({}, self.message | {"manifest": "0"*64},
                    self.message | {"hardware": self.expected | {"blank": False}},
                    self.message | {"extra": False}):
            with self.assertRaises(ValueError):
                self.ask(bad)
        self.assertEqual(self.disk.stat().st_blocks, 0)
        self.assertFalse((self.base / "spent").exists())

    def test_nonzero_byte_at_end_even_without_signature(self):
        with self.disk.open("r+b") as stream:
            stream.seek(-1, os.SEEK_END)
            stream.write(b"x")
        before = self.disk.stat()
        with self.assertRaises(ValueError):
            self.ask()
        self.assertEqual(before.st_mtime_ns, self.disk.stat().st_mtime_ns)

    def test_alias_and_changed_size_are_not_blank(self):
        alias = self.base / "link"
        os.link(self.disk, alias)
        with self.assertRaises(ValueError):
            self.ask()
        self.disk.unlink()
        self.disk.symlink_to(alias)
        with self.assertRaises(ValueError):
            self.ask()
        self.disk.unlink()
        self.disk.write_bytes(b"")
        with self.assertRaises(ValueError):
            self.ask()


class Launch(unittest.TestCase):
    def setUp(self):
        from bmkit import lab, labguard
        self.lab = lab
        self.target = labguard.expected("node02")

    def test_limited_vm_command_has_no_host_devices_or_public_network(self):
        cmd = self.lab.qemu(self.target, "/tmp/gate.sock", "install", 23456)
        joined = " ".join(cmd)
        for value in ("q35,smm=on", "tcg", "restrict=on", "127.0.0.1:23456-:22",
                      "file=blank.raw", "readonly=on", "org.bmkit.lab", "once=d"):
            self.assertIn(value, joined)
        for forbidden in ("/dev/", "host_device", "0.0.0.0", "usb-host", "vfio", "bridge=",
                          "virtfs", "cdrom=/", "hostfwd=tcp::"):
            self.assertNotIn(forbidden, joined)
        self.assertEqual(joined.count("nvme,drive="), 1)
        extra = self.lab.qemu(self.target, "/tmp/gate.sock", "extra", 23456)
        self.assertEqual(" ".join(extra).count("nvme,drive="), 2)
        self.assertNotIn("hostfwd", " ".join(extra))

    def test_host_independently_binds_image_release_and_node(self):
        from bmkit.prepare import manifest
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            image = root / "lab.iso"
            image.write_bytes(b"synthetic")
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            receipt = {"hardware": self.target, "plan": manifest(root, "node02")["plan"],
                       "image": digest, "bytes": image.stat().st_size, "manifest": "b"*64,
                       "efi": "f"*64}
            for bad in (receipt | {"plan": "f"*64}, receipt | {"bytes": 0},
                        receipt | {"image": "0"*64}, receipt | {"manifest": "extra"}):
                with self.assertRaises(ValueError):
                    self.lab.preflight(root, bad, "node02", "noble-r9700-v1", digest)
            self.lab.preflight(root, receipt, "node02", "noble-r9700-v1", digest)
            image.write_bytes(b"Synthetic")
            with self.assertRaises(ValueError):
                self.lab.preflight(root, receipt, "node02", "noble-r9700-v1", digest)

    def test_no_other_machine_or_extra_nic_on_same_approval(self):
        for bad in (self.target | {"serial": "other"}, self.target | {"board": "hardware"},
                    self.target | {"nic": self.target["nic"] * 2}):
            with self.assertRaises(ValueError):
                self.lab.qemu(bad, "/tmp/gate.sock", "install", 23456)

    def test_compare_each_disk_content_even_when_size_allocation_and_mtime_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, extra = root / "blank.raw", root / "extra.raw"
            target.write_bytes(b"original")
            extra.write_bytes(b"untouched")
            before = self.lab.snapshot(root)
            original = target.stat()
            target.write_bytes(b"modified")
            os.utime(target, ns=(original.st_atime_ns, original.st_mtime_ns))
            after = self.lab.snapshot(root)
            self.assertNotEqual(before["blank.raw"], after["blank.raw"])
            self.assertEqual(before["extra.raw"], after["extra.raw"])
            self.assertIn(hashlib.sha256(b"original").hexdigest(), before["blank.raw"])
            self.assertIn(hashlib.sha256(b"modified").hexdigest(), after["blank.raw"])

    def test_snapshot_rejects_substitution_and_unexpected_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target = root / "blank.raw"
            other = root / "unrelated"
            other.write_bytes(b"keep")
            os.link(other, target)
            with self.assertRaises((ValueError, OSError)):
                self.lab.snapshot(root)
            target.unlink()
            target.symlink_to(other)
            with self.assertRaises((ValueError, OSError)):
                self.lab.snapshot(root)
            target.unlink()
            target.touch()
            (root / "unexpected.raw").touch()
            with self.assertRaises((ValueError, OSError)):
                self.lab.snapshot(root)
            self.assertEqual(other.read_bytes(), b"keep")

    def test_approval_cannot_outlive_a_changed_input(self):
        from bmkit.prepare import manifest
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            image = root / "lab.iso"
            image.write_bytes(b"synthetic")
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            receipt = {"hardware": self.target, "plan": manifest(root, "node02")["plan"],
                       "image": digest, "bytes": image.stat().st_size, "manifest": "b"*64,
                       "efi": "f"*64}
            path = root / "receipt.json"
            path.write_text(json.dumps(receipt))
            self.lab.recheck(root, receipt, "node02", "noble-r9700-v1", digest)
            for key in ("efi", "plan", "manifest"):
                path.write_text(json.dumps(receipt | {key: "0"*64}))
                with self.assertRaises(ValueError):
                    self.lab.recheck(root, receipt, "node02", "noble-r9700-v1", digest)
            path.write_text(json.dumps(receipt))
            image.write_bytes(b"changed!!")
            with self.assertRaises(ValueError):
                self.lab.recheck(root, receipt, "node02", "noble-r9700-v1", digest)

    def test_replay_never_accepts_a_redirected_log(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            folder = root / "run-interrupt"
            folder.mkdir()
            (folder / "spent").write_text("a"*64 + "\n")
            disk = self.lab.new_disk(folder, self.target)
            self.assertEqual(json.loads((folder / "created").read_text())[1], disk.stat().st_ino)
            (folder / "replay.log").symlink_to(root / "outside")
            from unittest.mock import patch
            (folder / "OVMF_VARS_4M.ms.fd").touch()
            with patch("bmkit.lab.check_blob"), self.assertRaises(ValueError):
                self.lab.provision(root, root, self.target, "replay")
            self.assertFalse((root / "outside").exists())

    def test_wrong_hardware_cases_vary_only_the_emulated_device(self):
        for mode, flag, value, reason in [
            ("wrong-cpu", "-cpu", "model-id=OTHER", "MISMATCH_CPU"),
            ("wrong-nic", "-device", "e1000,netdev=net0", "MISMATCH_NIC"),
            ("wrong-model", "-device", "model=OTHER", "MISMATCH_MODEL"),
            ("wrong-disk", "-device", "serial=WRONG", "MISMATCH_SERIAL"),
            ("wrong-board", "-smbios", "product=WRONG", "MISMATCH_BOARD"),
            ("wrong-size", "-drive", "file=blank.raw", "MISMATCH_SIZE"),
            ("reuse", "-drive", "file=blank.raw", "DISK_USED")]:
            with self.subTest(mode=mode):
                cmd = self.lab.qemu(self.target, "/tmp/gate.sock", mode, 12345)
                self.assertTrue(any(value in cmd[i+1] for i, option in enumerate(cmd) if option == flag))
                self.assertNotIn("hostfwd", " ".join(cmd))
                log = ("BM_STOP_" + reason + "\nBM_INSTALL_ERROR\n").encode("ascii")
                self.lab.denial(mode, log)
                for invalid in (b"BM_STOP_NO_GRANT\nBM_INSTALL_ERROR\n", log+log,
                                log+b"BM_GRANT_CONSUMED\n", log.splitlines()[0]):
                    with self.assertRaises(ValueError):
                        self.lab.denial(mode, invalid)

    def test_repeat_preserves_incomplete_output_even_if_free_space_has_fallen(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            run = root / "run-install"
            run.mkdir()
            old = run / "blank.raw"
            old.write_bytes(b"keep the incomplete disk")
            with patch.object(self.lab, "load", return_value={}), \
                 patch.object(self.lab, "preflight", return_value=self.target), \
                 patch.object(self.lab, "confirm_metadata"), \
                 patch.object(self.lab, "check_space", side_effect=ValueError("SPACE")) as space, \
                 patch.object(self.lab, "provision") as create:
                args = root, root, "node02", "noble-r9700-v1", "b"*64, "install"
                with self.assertRaises(FileExistsError):
                    self.lab.run(*args)
                self.assertEqual(old.read_bytes(), b"keep the incomplete disk")
                run.rename(root / "saved")
                run.symlink_to(root / "absent")
                with self.assertRaises(FileExistsError):
                    self.lab.run(*args)
                create.assert_not_called()
                space.assert_not_called()

    def test_cli_reports_output_collision_without_exposing_local_path(self):
        import contextlib
        import io
        from unittest.mock import patch
        argv = ["lab", "--prepared", "folder", "--firmware", "firmware", "--node", "node02",
                "--release", "noble-r9700-v1", "--sha256", "e"*64, "--case", "install"]
        stderr = io.StringIO()
        with patch.object(self.lab.sys, "argv", argv), contextlib.redirect_stderr(stderr), \
             patch.object(self.lab, "run", side_effect=FileExistsError("private-sample")):
            self.assertEqual(self.lab.main(), 2)
        self.assertIn("OUTPUT_EXISTS", stderr.getvalue())
        self.assertNotIn("private-sample", stderr.getvalue())

    def test_existing_install_is_never_the_target_of_another_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "run-install").mkdir()
            old = root / "run-install" / "blank.raw"
            old.write_bytes(b"keep")
            with self.assertRaises(FileExistsError):
                self.lab.provision(root, root, self.target, "install")
            self.assertEqual(old.read_bytes(), b"keep")

    def test_space_floor_depends_on_mandatory_mac_clone_and_not_new_installs(self):
        from unittest.mock import patch
        gib = 1024**3
        for platform, replica, needed in (("darwin", False, 16), ("linux", False, 16),
                                          ("darwin", True, 8), ("linux", True, 16)):
            with self.subTest(platform=platform, replica=replica), \
                 patch.object(self.lab.sys, "platform", platform), \
                 patch.object(self.lab.shutil, "disk_usage") as usage:
                usage.return_value.free = gib * needed - 1
                with self.assertRaisesRegex(ValueError, "SPACE"):
                    self.lab.check_space(Path("."), replica=replica)
                usage.return_value.free += 1
                self.lab.check_space(Path("."), replica=replica)

    def test_mac_clone_refuses_unsupported_filesystem_and_never_falls_back_to_cp(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            original = root / "verified.raw"
            original.write_bytes(b"verified data")
            dest = root / "copy.raw"
            with patch.object(self.lab.sys, "platform", "darwin"), \
                 patch.object(self.lab.shutil, "disk_usage") as usage, \
                 patch("ctypes.CDLL") as library, patch.object(self.lab.subprocess, "run") as cp:
                # 호스트의 실제 여유 공간과 무관하게 두 중단 지점을 각각 확인한다.
                usage.return_value.free = 8 * 1024**3 - 1
                with self.assertRaisesRegex(ValueError, "SPACE"):
                    self.lab.copy_disk(original, dest)
                library.assert_not_called()
                self.assertFalse(dest.exists())

                usage.return_value.free += 1
                library.return_value.fclonefileat.return_value = -1
                with self.assertRaisesRegex(ValueError, "CLONE"):
                    self.lab.copy_disk(original, dest)
                library.return_value.fclonefileat.assert_called_once()
                cp.assert_not_called()
                self.assertFalse(dest.exists())
                self.assertEqual(original.read_bytes(), b"verified data")

    def test_linux_sparse_fallback_budget_and_existing_file_are_checked_before_copy(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            original = root / "original.raw"
            original.write_bytes(b"original" * 1024)
            dest = root / "copy.raw"
            with patch.object(self.lab.sys, "platform", "linux"), \
                 patch.object(self.lab.shutil, "disk_usage") as usage, \
                 patch.object(self.lab.subprocess, "run") as cp:
                usage.return_value.free = 16 * 1024**3 + original.stat().st_blocks * 512 - 1
                with self.assertRaisesRegex(ValueError, "SPACE"):
                    self.lab.copy_disk(original, dest)
                cp.assert_not_called()
                usage.return_value.free += 1
                dest.write_bytes(b"keep")
                with self.assertRaisesRegex(ValueError, "COPY"):
                    self.lab.copy_disk(original, dest)
                cp.assert_not_called()
                self.assertEqual(dest.read_bytes(), b"keep")

    def test_copy_reserves_space_on_both_sides_of_the_operation(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            original = root / "verified.raw"
            dest = root / "copy.raw"
            original.write_bytes(b"original")
            with patch.object(self.lab, "check_space", side_effect=ValueError("SPACE")):
                with self.assertRaisesRegex(ValueError, "SPACE"):
                    self.lab.copy_disk(original, dest)
                self.assertFalse(dest.exists())
            with patch.object(self.lab, "check_space", side_effect=[None, ValueError("SPACE")]):
                with self.assertRaisesRegex(ValueError, "SPACE"):
                    self.lab.copy_disk(original, dest)
                self.assertEqual(dest.read_bytes(), b"original")
                self.assertFalse(dest.samefile(original))

    def test_reuse_requires_closed_verified_install_and_independent_byte_copy(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source = root / "run-install"
            source.mkdir()
            destination = root / "run-reuse"
            destination.mkdir()
            original = source / "blank.raw"
            original.write_bytes(b"verified host")
            digest = "d"*64
            snapshot = self.lab.snapshot(source)
            metadata = source / "install.comparison.json"
            metadata.write_text(json.dumps([{}, snapshot]))
            (source / "spent").write_text(digest + "\n")
            with self.assertRaises((ValueError, OSError)):
                self.lab.copy_installed(root, destination, digest)
            self.assertFalse((destination / "blank.raw").exists())
            (source / "install.log").write_bytes(b"BM_GRANT_CONSUMED\nBM_LATE_OK\n"
                b"BM_FIRSTBOOT_PRELOGIN\nBM_HOST_ID synthetic\nBM_FIRSTBOOT_SSH_OK\n")
            with self.assertRaises(ValueError):
                self.lab.copy_installed(root, destination, "f"*64)
            self.assertFalse((destination / "blank.raw").exists())
            before = copy.deepcopy(snapshot)
            before["blank.raw"][2] = 0
            before["blank.raw"][-1] = hashlib.sha256(b"\x00"*len(original.read_bytes())).hexdigest()
            metadata.write_text(json.dumps([before, snapshot]))
            with self.assertRaises((ValueError, OSError)):
                self.lab.copy_installed(root, destination, digest)
            self.assertFalse((destination / "blank.raw").exists())
            from bmkit.monitor import WRITES
            counters = dict.fromkeys(WRITES, 0)
            (source / "install.writes.json").write_text(json.dumps([
                {"target": counters}, {"target": counters | {"wr_bytes": 4096, "wr_operations": 1}}]))
            metadata.write_text(json.dumps([before, snapshot]))
            with self.assertRaises((ValueError, OSError)):
                self.lab.copy_installed(root, destination, digest)
            self.assertFalse((destination / "blank.raw").exists())
            (source / "install.before-grant.json").write_text(json.dumps({"target": counters}))
            for invalid in ([{}, snapshot], [before, {"blank.raw": []}]):
                metadata.write_text(json.dumps(invalid))
                with self.assertRaises(ValueError):
                    self.lab.copy_installed(root, destination, digest)
                self.assertFalse((destination / "blank.raw").exists())
            for field in (0, 1, 2, 4):
                bad = copy.deepcopy(before)
                bad["blank.raw"][field] = (snapshot["blank.raw"][field] if field in (2, 4)
                                           else before["blank.raw"][field]+1)
                metadata.write_text(json.dumps([bad, snapshot]))
                with self.subTest(field=field), self.assertRaises(ValueError):
                    self.lab.copy_installed(root, destination, digest)
                self.assertFalse((destination / "blank.raw").exists())
            metadata.write_text(json.dumps([before, snapshot]))
            from unittest.mock import patch
            with patch.object(self.lab, "check_space"):
                self.lab.copy_installed(root, destination, digest)
            copied = destination / "blank.raw"
            # 재부팅 사본에서만 호출자가 추가한 메모리와 쓰기 여유도 앞뒤로 강제한다.
            replica = root / ("run-recovery-" + "a"*16)
            replica.mkdir()
            phases = []
            def extra(path):
                self.assertEqual(path, replica)
                phases.append((replica / "blank.raw").exists())
                if phases[-1]:
                    raise ValueError("MEMORY")

            with patch.object(self.lab, "check_space"), self.assertRaisesRegex(ValueError, "MEMORY"):
                self.lab.copy_installed(root, replica, digest, guard=extra)
            self.assertEqual(phases, [False, True])
            self.assertFalse((replica / "blank.raw").samefile(original))
            self.assertEqual((replica / "blank.raw").read_bytes(), b"verified host")
            self.assertNotEqual(copied.stat().st_ino, original.stat().st_ino)
            self.assertEqual(copied.read_bytes(), original.read_bytes())
            copied.write_bytes(b"disposable")
            self.assertEqual(original.read_bytes(), b"verified host")
            self.assertFalse((destination / "created").exists())
            with self.assertRaises((ValueError, FileExistsError)):
                self.lab.copy_installed(root, destination, digest)
            self.assertEqual(copied.read_bytes(), b"disposable")
            isolated = root / "trial"
            dst = isolated / "run-reuse"
            dst.mkdir(parents=True)
            with patch.object(self.lab, "check_space"):
                self.lab.copy_installed(isolated, dst, digest, installed=root)
            self.assertEqual((dst / "blank.raw").read_bytes(), original.read_bytes())
            self.assertFalse((dst / "blank.raw").samefile(original))
            self.assertEqual(copied.read_bytes(), b"disposable")
            self.assertFalse((dst / "created").exists())

    def test_preflight_must_compare_receipt_to_iso_manifest_and_efi(self):
        from unittest.mock import patch
        import json
        from bmkit.prepare import GRUB
        boot = "boot/grub/grub.cfg"
        actual = GRUB.encode()
        manifest = {"hardware": self.target, "plan": "a"*64,
                    "files": {boot: hashlib.sha256(actual).hexdigest()}}
        body = json.dumps(manifest, sort_keys=True).encode()
        receipt = {"hardware": self.target, "plan": manifest["plan"],
                   "manifest": hashlib.sha256(body).hexdigest(),
                   "efi": "056ff3b6fb3beebdf108b207ff727ba569088f3e26848bbd93849037f2f4f051"}

        def extract(*args):
            self.assertEqual(args[-2], "/bm/manifest.json")
            args[-1].write_bytes(body)
            if "/" + boot in args:
                args[args.index("/" + boot)+1].write_bytes(actual)

        with tempfile.TemporaryDirectory() as tmp, patch("bmkit.lab.xorriso", side_effect=extract), \
             patch("bmkit.lab.efi", return_value=receipt["efi"]) as partition:
            root = Path(tmp).resolve()
            self.lab.confirm_metadata(root, receipt)
            actual = b"stale boot menu"
            with self.assertRaises(ValueError):
                self.lab.confirm_metadata(root, receipt)
            actual = GRUB.encode()
            good = body
            manifest["files"][boot] = "0"*64
            body = json.dumps(manifest, sort_keys=True).encode()
            with self.assertRaises(ValueError):
                self.lab.confirm_metadata(root, receipt | {"manifest": hashlib.sha256(body).hexdigest()})
            body = good
            for changes in ({"efi": "c"*64}, {"manifest": "c"*64}, {"plan": "c"*64},
                            {"hardware": self.target | {"blank": False}}):
                with self.assertRaises(ValueError):
                    self.lab.confirm_metadata(root, receipt | changes)
            partition.return_value = "d"*64
            with self.assertRaises(ValueError):
                self.lab.confirm_metadata(root, receipt | {"efi": "d"*64})


class RestartGuards(unittest.TestCase):
    def test_restart_forbids_grant_channel(self):
        from bmkit import lab, labguard
        with self.assertRaisesRegex(ValueError, "CYCLE"):
            lab.qemu(labguard.expected("node02"), "/tmp/gate.sock", "install", 23456, restart=1)

    def test_nonempty_replica_stops_before_source_reads(self):
        from bmkit import lab
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "run-install").mkdir()
            for name in ("spent", "install.log", "install.comparison.json"):
                (root / "run-install" / name).write_bytes(b"invalid")
            dest = root / ("run-recovery-" + "a"*16)
            dest.mkdir()
            (dest / "kept").write_bytes(b"saved")
            with self.assertRaisesRegex(ValueError, "REUSE"):
                lab.copy_installed(root, dest, "a"*64)
            self.assertEqual((dest / "kept").read_bytes(), b"saved")
