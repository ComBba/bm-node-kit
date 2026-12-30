"""저장한 시험의 읽기 전용 재검증. 작은 합성 파일만 사용한다."""

import base64
import contextlib
import copy
import io
import json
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

    def test_reuse_matches_installed_bytes_but_must_be_a_different_disk_file(self):
        self.save("install", self.installed, [self.zero, self.written],
                  [self.empty, self.used], spent=True)
        clone = copy.deepcopy(self.used)
        clone["blank.raw"][0] += 1
        reason = self.denied.replace(b"NO_GRANT", b"DISK_USED")
        self.save("reuse", reason, [self.zero]*2, [clone]*2)
        self.assertEqual(self.read("reuse", clone)["reason"], "DISK_USED")
        saved = self.root / "archive"
        saved.mkdir()
        (self.root / "run-install").rename(saved / "run-install")
        with patch.object(self.report, "snapshot", side_effect=[self.used, clone]):
            verified = self.report.review(self.root, "reuse", self.digest, self.size, installed=saved)
            self.assertEqual(verified["reason"], "DISK_USED")
        with patch.object(self.report, "snapshot", return_value=clone), self.assertRaises(Invalid):
            self.report.review(self.root, "reuse", self.digest, self.size, installed=saved)
        (saved / "run-install").rename(self.root / "run-install")
        for index, value in [(0, self.used["blank.raw"][0]), (4, "0"*64)]:
            bad = copy.deepcopy(clone)
            bad["blank.raw"][index] = value
            self.save("reuse", reason, [self.zero]*2, [bad]*2)
            with self.assertRaises(Invalid):
                self.read("reuse", bad)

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
