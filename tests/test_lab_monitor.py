"""CI에서는 QEMU를 실행하지 않고 합성 QMP 통계와 전후 비교를 검증한다."""

import copy
import unittest

from bmkit.validation import Invalid


class Monitor(unittest.TestCase):
    def setUp(self):
        from bmkit import monitor
        self.monitor = monitor
        self.row = {"device": "target", "stats": {
            "account_invalid": True, "account_failed": True,
            "wr_bytes": 0, "wr_operations": 0, "failed_wr_operations": 0,
            "invalid_wr_operations": 0, "unmap_operations": 0, "unmap_bytes": 0,
            "failed_unmap_operations": 0, "invalid_unmap_operations": 0, "rd_bytes": 4096}}

    def test_no_changes_to_raw_qmp_counters_including_failed_operations(self):
        expected = [self.row]
        self.monitor.compare(self.monitor.counters(expected, "missing"),
                             self.monitor.counters(expected, "missing"), "missing")
        for name in self.row["stats"]:
            if name == "rd_bytes" or name.startswith("account_"):
                continue
            for value in (1, False, -1, "0", None):
                changed = copy.deepcopy(expected)
                changed[0]["stats"][name] = value
                with self.subTest(counter=name, value=value), self.assertRaises(Invalid):
                    self.monitor.compare(self.monitor.counters(expected, "existing"),
                                         self.monitor.counters(changed, "existing"), "existing")
            changed = copy.deepcopy(expected)
            del changed[0]["stats"][name]
            with self.assertRaises(Invalid):
                self.monitor.counters(changed, "wrong-board")

    def test_failure_accounting_must_be_enabled(self):
        for name in ("account_invalid", "account_failed"):
            candidate = copy.deepcopy(self.row)
            candidate["stats"][name] = False
            with self.assertRaises(Invalid):
                self.monitor.counters([candidate], "missing")

    def test_extra_disk_requires_two_complete_counters(self):
        expected = [self.row, self.row | {"device": "other"}]
        both = self.monitor.counters(expected, "extra")
        self.assertEqual(set(both), {"target", "other"})
        self.monitor.compare(both, both, "extra")
        for wrong in ([], [self.row], [self.row, self.row], expected*2):
            with self.assertRaises(Invalid):
                self.monitor.counters(wrong, "extra")
        changed = copy.deepcopy(both)
        changed["other"]["wr_operations"] = 1
        with self.assertRaises(Invalid):
            self.monitor.compare(both, changed, "extra")

    def test_install_must_begin_empty_then_write_data(self):
        initial = self.monitor.counters([self.row], "install")
        after = copy.deepcopy(initial)
        with self.assertRaises(Invalid):
            self.monitor.compare(initial, after, "install")
        after["target"]["wr_operations"] = 5
        after["target"]["wr_bytes"] = 20480
        self.monitor.compare(initial, after, "install")
        with self.assertRaises(Invalid):
            self.monitor.compare(after, after, "install")

    def test_closed_monitor_runs_through_child_pipes(self):
        from bmkit.lab import qemu
        from bmkit.labguard import expected
        for mode in ("install", "extra", "replay"):
            args = qemu(expected("node02"), "/tmp/gate.sock", mode, 23456)
            self.assertIn("-S", args)
            self.assertIn("-no-shutdown", args)
            self.assertEqual(args[args.index("-qmp")+1], "stdio")
            self.assertEqual("-no-reboot" in args, mode != "install")
            self.assertNotIn("telnet", " ".join(args))

    def test_reloaded_files_require_all_disks_and_exact_integer_counters(self):
        initial = self.monitor.counters([self.row], "install")
        for wrong in ({}, {"target": {}}, {"target": initial["target"] | {"wr_bytes": False}},
                      {"target": initial["target"] | {"unexpected": 0}}):
            with self.subTest(count=len(wrong)), self.assertRaises(Invalid):
                self.monitor.compare(wrong, wrong, "missing")
        with self.assertRaises(Invalid):
            self.monitor.compare(initial, initial, "extra")
        final = {"target": initial["target"] | {"wr_operations": 3, "wr_bytes": 4096}}
        for field in ("failed_wr_operations", "invalid_wr_operations",
                      "failed_unmap_operations", "invalid_unmap_operations"):
            broken = {"target": final["target"] | {field: 1}}
            with self.subTest(field=field), self.assertRaises(Invalid):
                self.monitor.compare(initial, broken, "install")
        self.monitor.compare(initial, final, "install")


class Shutdown(unittest.TestCase):
    def setUp(self):
        from bmkit import monitor
        from unittest.mock import Mock
        import tempfile
        from pathlib import Path
        self.monitor = monitor
        self.qmp = Mock()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.request = self.root / "poweroff"
        self.digest = "d"*64
        self.value = (self.digest + "\n").encode()

    def test_writer_paused_before_flush_does_not_force_shutdown(self):
        from unittest.mock import patch
        for size in (0, 1, 63, 64, 65):
            with self.subTest(size=size), self.request.open("xb") as writer:
                writer.write(self.value[:size])
                writer.flush()
                self.qmp.reset_mock()
                self.qmp.state.side_effect = ["running", "running", "shutdown"]

                def complete(_):
                    if writer.tell() < len(self.value):
                        self.qmp.call.assert_not_called()
                        writer.write(self.value[writer.tell():])
                        writer.flush()

                with patch("time.sleep", side_effect=complete):
                    self.monitor.wait_for_shutdown(self.qmp, self.root, self.digest, True)
                self.qmp.call.assert_called_once_with("system_powerdown")
            self.request.unlink()

    def test_invalid_or_overlong_requests_and_links_never_signal_acpi(self):
        for data in (b"x", self.value + b" ", b"\n", self.value[:32] + b"z"):
            self.request.write_bytes(data)
            with self.assertRaisesRegex(Invalid, "POWER_REQUEST"):
                self.monitor.wait_for_shutdown(self.qmp, self.root, self.digest, True)
        self.request.write_bytes(self.value)
        alias = self.root / "alias"
        alias.hardlink_to(self.request)
        with self.assertRaisesRegex(Invalid, "POWER_REQUEST"):
            self.monitor.wait_for_shutdown(self.qmp, self.root, self.digest, True)
        self.request.unlink()
        self.request.symlink_to(alias)
        with self.assertRaisesRegex(Invalid, "POWER_REQUEST"):
            self.monitor.wait_for_shutdown(self.qmp, self.root, self.digest, True)
        self.qmp.call.assert_not_called()

    def test_partial_frame_does_not_extend_the_overall_deadline(self):
        from unittest.mock import patch
        self.request.write_bytes(self.value[:2])
        with patch("time.sleep"), patch("time.monotonic", side_effect=[10, 11, 21611]):
            with self.assertRaisesRegex(Invalid, "POWER_TIMEOUT"):
                self.monitor.wait_for_shutdown(self.qmp, self.root, self.digest, True)
        self.qmp.call.assert_not_called()
