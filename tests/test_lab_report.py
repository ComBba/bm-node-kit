"""저장한 시험의 읽기 전용 재검증. 작은 합성 파일만 사용한다."""

import base64
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from bmkit import labguard, monitor
from bmkit.validation import Invalid


class Report(unittest.TestCase):
    def setUp(self):
        from bmkit import labreport
        self.report = labreport
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.digest = "d"*64
        self.size = labguard.expected("node02")["size"]
        self.empty = {"blank.raw": [10, self.size, 0, 111, "e"*64]}
        self.used = {"blank.raw": [10, self.size, 10, 222, "f"*64]}
        self.zero = {"target": dict.fromkeys(monitor.WRITES, 0)}
        self.written = {"target": self.zero["target"] | {"wr_bytes": 8192, "wr_operations": 2}}
        self.prefix = b"Secure boot enabled\nBM_PROBE_OK\nBM_PAYLOAD_OK\n"
        self.denied = self.prefix + b"BM_STOP_NO_GRANT\nBM_INSTALL_ERROR\n"
        self.installed = (self.prefix + b"BM_GRANT_CONSUMED\nBM_LATE_START\nBM_LATE_OK\n"
                          b"BM_FIRSTBOOT_PRELOGIN\nBM_HOST_ID SHA256:"
                          + base64.b64encode(bytes(32)).rstrip(b"=") + b"\nBM_FIRSTBOOT_SSH_OK\n")

    def save(self, case, log, counts, changed, spent=False):
        folder = self.root / ("run-interrupt" if case == "replay" else "run-" + case)
        folder.mkdir(exist_ok=True)
        (folder/(case+".log")).write_bytes(log)
        (folder/(case+".writes.json")).write_text(json.dumps(counts))
        (folder/(case+".comparison.json")).write_text(json.dumps(changed))
        if case == "install":
            (folder/"install.before-grant.json").write_text(json.dumps(self.zero))
        if spent:
            (folder/"spent").write_text(self.digest+"\n")
        return folder

    def read(self, case, snapshot):
        with patch.object(self.report, "snapshot", return_value=snapshot), \
             patch("subprocess.Popen", side_effect=AssertionError("NO_VM")):
            return self.report.review(self.root, case, self.digest, self.size)

    def test_old_qmp_zeroes_and_intact_bytes_do_not_count_nvme_commands(self):
        self.save("missing", self.denied, [self.zero]*2, [self.empty]*2)
        self.save("install", self.installed, [self.zero, self.written],
                  [self.empty, self.used], spent=True)
        for case, disk in (("missing", self.empty), ("install", self.used)):
            with self.subTest(case=case):
                result = self.read(case, disk)
                self.assertEqual(result["disks"]["target"]["unmap_operations"], 0)
                self.assertEqual(result["nvme"], {"status": "NOT_RUN", "scope": "vm"})
                self.assertNotIn("deallocate", result["nvme"])
                self.assertNotIn("write_zeroes", result["nvme"])

    def test_change_case_is_not_satisfied_by_an_ordinary_denial(self):
        folder = self.save("changed", self.denied, [self.zero]*2, [self.empty]*2)
        for contents in (None, b"PLAN\n", b"INPUT_CHANGED\n"):
            if contents:
                (folder / "changed.reason").write_bytes(contents)
            with self.subTest(contents=contents), self.assertRaises((Invalid, OSError)):
                self.read("changed", self.empty)

    def test_new_observation_has_vm_scope_and_partial_evidence_is_rejected(self):
        from bmkit import nvme
        folder = self.save("missing", self.denied, [self.zero]*2, [self.empty]*2)
        path = folder / "missing.trace"
        path.write_bytes(b"qmp_enter_query_name {}\nqmp_enter_cont {}\n"
                         b"pci_nvme_identify_ctrl identify controller\n"
                         b"pci_nvme_io_cmd cid 3 nsid 0x1 sqid 1 opc 0x2 opname 'NVME_NVM_CMD_READ'\n"
                         b"qmp_enter_query_name {}\nqmp_enter_quit {}\n")
        with self.assertRaises((Invalid, OSError)):
            self.read("missing", self.empty)
        nvme.finish(folder, "missing", self.digest)
        result = self.read("missing", self.empty)
        self.assertEqual(result["nvme"]["status"], "PASS")
        self.assertEqual(result["nvme"]["scope"], "vm")
        self.assertEqual(result["nvme"]["deallocate"], 0)
        self.assertNotIn("deallocate", result["disks"]["target"])
        path.unlink()
        with self.assertRaises((Invalid, OSError)):
            self.read("missing", self.empty)

    def test_install_requires_complete_boot_and_changed_bytes_without_printing_identity(self):
        folder = self.save("install", self.installed, [self.zero, self.written],
                           [self.empty, self.used], spent=True)
        item = self.read("install", self.used)
        self.assertEqual(item["reason"], "INSTALLED")
        self.assertEqual(item["disks"]["target"]["wr_operations"], 2)
        self.assertFalse(item["unchanged"])
        output = json.dumps(item)
        for value in (self.digest, self.used["blank.raw"][-1], "SHA256", "blank.raw"):
            self.assertNotIn(value, output)
        for bad in (self.prefix, self.installed.replace(b"Secure boot enabled", b""),
                    self.installed.replace(b"BM_LATE_START", b"")):
            (folder/"install.log").write_bytes(bad)
            with self.assertRaises(Invalid):
                self.read("install", self.used)

    def test_install_without_clean_pregrant_counters_is_not_verified(self):
        folder = self.save("install", self.installed, [self.zero, self.written],
                           [self.empty, self.used], spent=True)
        proof = folder/"install.before-grant.json"
        proof.unlink()
        with self.assertRaises((Invalid, OSError)):
            self.read("install", self.used)
        for value in (self.written, {}, {"target": {}}, {"target": True}):
            proof.write_text(json.dumps(value))
            with self.assertRaises(Invalid):
                self.read("install", self.used)

    def test_interrupted_before_reply_and_replayed_same_disk(self):
        self.save("interrupt", self.prefix, [self.zero]*2, [self.empty]*2, spent=True)
        self.save("replay", self.denied, [self.zero]*2, [self.empty]*2)
        self.assertEqual(self.read("interrupt", self.empty)["reason"], "INTERRUPTED")
        self.assertEqual(self.read("replay", self.empty)["reason"], "NO_GRANT")
        other = copy.deepcopy(self.empty)
        other["blank.raw"][0] += 1
        self.save("replay", self.denied, [self.zero]*2, [other]*2)
        with self.assertRaises(Invalid):
            self.read("replay", other)

    def test_replay_rechecks_interrupted_trace_if_present(self):
        folder = self.save("interrupt", self.prefix, [self.zero]*2, [self.empty]*2, spent=True)
        self.save("replay", self.denied, [self.zero]*2, [self.empty]*2)
        (folder / "interrupt.trace").write_bytes(b"incomplete\n")
        with self.assertRaises((Invalid, OSError)):
            self.read("replay", self.empty)

    def test_trace_missing_the_qmp_install_writes_is_incomplete(self):
        from bmkit import nvme
        folder = self.save("install", self.installed, [self.zero, self.written],
                           [self.empty, self.used], spent=True)
        (folder / "install.trace").write_bytes(nvme.CHECK + nvme.CONTINUE +
            b"pci_nvme_identify_ctrl identify controller\n"
            b"pci_nvme_io_cmd cid 2 nsid 0x1 sqid 1 opc 0x2 opname 'NVME_NVM_CMD_READ'\n" +
            nvme.CHECK + nvme.CONTINUE + nvme.CHECK + nvme.QUIT)
        with self.assertRaisesRegex(Invalid, "TRACE_WRITES"):
            nvme.finish(folder, "install", self.digest)
            self.read("install", self.used)

    def test_extra_requires_both_unchanged_disks_and_zero_attempts(self):
        both = self.empty | {"extra.raw": [11, 1024**3, 0, 112, "a"*64]}
        stats = self.zero | {"other": self.zero["target"]}
        log = self.denied.replace(b"NO_GRANT", b"DISK_COUNT")
        self.save("extra", log, [stats]*2, [both]*2)
        row = self.read("extra", both)
        self.assertTrue(row["unchanged"])
        self.assertEqual(set(row["disks"]), {"target", "other"})
        for bad in [self.empty, self.used, both | {"extra.raw": [11, 1, False, 112, "a"*64]}]:
            self.save("extra", log, [stats]*2, [bad]*2)
            with self.assertRaises(Invalid):
                self.read("extra", bad)
        after = copy.deepcopy(stats)
        after["other"]["invalid_wr_operations"] += 1
        self.save("extra", log, [stats, after], [both]*2)
        with self.assertRaises(Invalid):
            self.read("extra", both)

    def test_no_success_when_bytes_or_reason_change_or_marker_appears(self):
        for log, counts, change, disk, marker in (
            (self.denied, [self.zero, self.written], [self.empty]*2, self.empty, False),
            (self.denied, [self.zero]*2, [self.empty]*2, self.used, False),
            (self.denied, [self.zero]*2, [self.empty,self.used], self.used, False),
            (self.denied + b"BM_LATE_START", [self.zero]*2, [self.empty]*2, self.empty, False),
            (self.installed, [self.zero]*2, [self.empty]*2, self.empty, False),
            (self.denied, [self.zero]*2, [self.empty]*2, self.empty, True)):
            self.save("missing", log, counts, change, spent=marker)
            with self.assertRaises(Invalid):
                self.read("missing", disk)

    def test_report_rejects_symlinked_serial_and_invalid_case_before_scanning_any_disk(self):
        folder = self.save("missing", self.denied, [self.zero]*2, [self.empty]*2)
        log = folder / "missing.log"
        log.rename(folder / "untrusted")
        log.symlink_to(folder / "untrusted")
        with patch.object(self.report, "snapshot") as read:
            for case in ("missing", "../elsewhere"):
                with self.assertRaises(Invalid):
                    self.report.review(self.root, case, self.digest, self.size)
            read.assert_not_called()

    def reuse_pair(self, *, external=True, content=b"A"*4096, inode=None):
        self.size = 4096
        self.root = self.root / "prepared"
        self.root.mkdir()
        source = self.root / "run-install"
        target = self.root / "run-reuse"
        source.mkdir()
        target.mkdir()
        (source / "blank.raw").write_bytes(b"A"*self.size)
        self.replica = target / "blank.raw"
        self.replica.write_bytes(content)
        installed = self.report.snapshot(source)
        clone = self.report.snapshot(target)
        if inode is not None:
            installed["blank.raw"][0] = clone["blank.raw"][0] = inode
        before = copy.deepcopy(installed)
        before["blank.raw"][2] = 0
        before["blank.raw"][-1] = "0"*64
        self.save("install", self.installed, [self.zero, self.written],
                  [before, installed], spent=True)
        reason = self.denied.replace(b"NO_GRANT", b"DISK_USED")
        self.save("reuse", reason, [self.zero]*2, [clone]*2)
        self.archive = None
        if external:
            self.archive = self.root.parent / "archive"
            self.archive.mkdir()
            source = source.rename(self.archive / "run-install")
        self.original = source / "blank.raw"
        return {source: installed, target: clone}

    def reuse(self):
        return self.report.review(self.root, "reuse", self.digest, self.size, installed=self.archive)

    def test_copy_rejects_invalid_install_trace(self):
        from bmkit import lab, nvme
        self.reuse_pair()
        trial = self.root.parent / "trial"
        destination = trial / "run-reuse"
        destination.mkdir(parents=True)
        (self.original.parent / "install.trace").write_bytes(nvme.CHECK)
        with patch.object(lab, "copy_disk", side_effect=AssertionError("UNVERIFIED_COPY")) as copy_disk:
            with self.assertRaisesRegex(Invalid, "^TRACE_INCOMPLETE$"):
                lab.copy_installed(trial, destination, self.digest, installed=self.archive)
            copy_disk.assert_not_called()
        self.assertFalse((destination / "blank.raw").exists())

    def test_reuse_compares_device_and_inode_together(self):
        records = self.reuse_pair(inode=17)
        stat = Path.stat
        devices = {self.original: 1, self.replica: 2}

        def metadata(path, **kwargs):
            if path in devices:
                return os.stat_result((0, 17, devices[path]) + (0,)*7)
            return stat(path, **kwargs)

        # 서로 다른 장치와 동일한 파일을 고정하고 실제 samefile 비교를 실행한다.
        with patch.object(Path, "stat", metadata):
            with patch.object(self.report, "snapshot", side_effect=records.__getitem__):
                self.assertEqual(self.reuse()["reason"], "DISK_USED")
            devices[self.replica] = devices[self.original]
            with patch.object(self.report, "snapshot", side_effect=records.__getitem__), \
                 self.assertRaisesRegex(Invalid, "^COPY$"):
                self.reuse()

    def test_reuse_rechecks_installed_and_copied_bytes(self):
        self.reuse_pair()
        self.assertEqual(self.reuse()["reason"], "DISK_USED")
        for path in (self.original, self.replica):
            with self.subTest(disk=path.parent.name):
                info = path.stat()
                times = (info.st_atime_ns, info.st_mtime_ns)
                path.write_bytes(b"B"*self.size)
                os.utime(path, ns=times)
                with self.assertRaisesRegex(Invalid, "^CHANGED$"):
                    self.reuse()
                path.write_bytes(b"A"*self.size)
                os.utime(path, ns=times)

    def test_reuse_same_folder_rechecks_both_files(self):
        self.reuse_pair(external=False)
        self.assertEqual(self.reuse()["reason"], "DISK_USED")
        self.original.write_bytes(b"B"*self.size)
        with self.assertRaisesRegex(Invalid, "^CHANGED$"):
            self.reuse()

    def test_reuse_requires_equal_hashes_even_if_both_snapshots_match(self):
        self.reuse_pair(content=b"B"*4096)
        with self.assertRaisesRegex(Invalid, "^COPY$"):
            self.reuse()

    def test_reuse_rejects_missing_files_and_links(self):
        self.reuse_pair()
        for path, other in ((self.original, self.replica), (self.replica, self.original)):
            with self.subTest(disk=path.parent.name):
                saved = path.rename(path.with_suffix(".saved"))
                with self.assertRaises((Invalid, OSError)):
                    self.reuse()
                for link in (path.hardlink_to, path.symlink_to):
                    link(other)
                    with self.assertRaises(Invalid):
                        self.reuse()
                    path.unlink()
                saved.rename(path)

    def fail_identity_lookup(self, failed):
        stat = Path.stat

        def metadata(path, **kwargs):
            if path == failed and kwargs.get("follow_symlinks", True):
                raise PermissionError("private-file")
            return stat(path, **kwargs)

        return patch.object(Path, "stat", metadata)

    def test_reuse_cannot_assume_distinct_files_when_stat_fails(self):
        self.reuse_pair()
        for failed in (self.original, self.replica):
            with self.subTest(disk=failed.parent.name), self.fail_identity_lookup(failed), \
                 self.assertRaises(PermissionError):
                self.reuse()

    def test_failed_identity_lookup_stops_cli_without_disclosing_paths(self):
        self.reuse_pair()
        argv = ["report", "--case", "reuse", "--node", "node02", "--release", "lab",
                "--sha256", "a"*64, "--prepared", str(self.root), "--installed", str(self.archive)]
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", argv), \
             patch.object(self.report, "preflight", return_value={"size": self.size}), \
             patch.object(self.report, "confirm_metadata"), \
             patch.object(self.report, "installed_source", return_value=self.archive), \
             self.fail_identity_lookup(self.replica), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            (self.root / "receipt.json").write_text(json.dumps({"manifest": self.digest}))
            self.assertEqual(self.report.main(), 2)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "기록 대조 중단 [EVIDENCE]\n")

    def test_incomplete_or_reordered_install_stages_never_count_as_completed(self):
        for bad in (self.installed.replace(b"BM_PROBE_OK", b"missing"),
                    self.installed.replace(b"BM_PAYLOAD_OK", b"missing"),
                    self.installed.replace(b"BM_LATE_START\nBM_LATE_OK", b"BM_LATE_OK\nBM_LATE_START")):
            self.save("install", bad, [self.zero, self.written], [self.empty, self.used], spent=True)
            with self.subTest(log=bad[:20]), self.assertRaises(Invalid):
                self.read("install", self.used)

    def test_an_extra_disk_is_a_distinct_empty_file_and_not_recorded_twice(self):
        counts = self.zero | {"other": self.zero["target"]}
        for inode, blocks in ((10, 0), (11, 1)):
            after = self.empty | {"extra.raw": [inode, 1024**3, blocks, 112, "a"*64]}
            self.save("extra", self.denied.replace(b"NO_GRANT", b"DISK_COUNT"),
                      [counts]*2, [after]*2)
            with self.subTest(inode=inode), self.assertRaises(Invalid):
                self.read("extra", after)

    def test_bad_cli_does_not_leak_arguments_and_never_launches_a_guest(self):
        output = io.StringIO()
        with patch.object(sys, "argv", ["report", "--case", "sensitive-sample"]), \
             patch("subprocess.Popen") as create, contextlib.redirect_stderr(output):
            self.assertEqual(self.report.main(), 2)
            create.assert_not_called()
        self.assertNotIn("sensitive-sample", output.getvalue())
