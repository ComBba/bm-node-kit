"""QEMU 11.1.2 log 백엔드의 합성 명령. 게스트나 실제 장치를 열지 않는다."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from bmkit import monitor, nvme
from bmkit.validation import Invalid


CHECK = b"qmp_enter_query_name {}\n"
CONT = b"qmp_enter_cont {}\n"
ID = b"pci_nvme_identify_ctrl identify controller\n"
READ = b"pci_nvme_io_cmd cid 0 nsid 0x1 sqid 1 opc 0x2 opname 'NVME_NVM_CMD_READ'\n"
START = CHECK + CONT + ID + READ
END = CHECK + b"qmp_enter_quit {}\n"
FLUSH = b"pci_nvme_io_cmd cid 7 nsid 0x1 sqid 2 opc 0x0 opname 'NVME_NVM_CMD_FLUSH'\n"
DSM = b"pci_nvme_io_cmd cid 1 nsid 0x1 sqid 1 opc 0x9 opname 'NVME_NVM_CMD_DSM'\n"
NO_AD = b"pci_nvme_dsm nr 2 attr 0x1\n"
AD = b"pci_nvme_dsm nr 2 attr 0x4\n"
FIRST = b"pci_nvme_dsm_deallocate slba 1024 nlb 8\n"
SECOND = b"pci_nvme_dsm_deallocate slba 2048 nlb 16\n"
ZERO = (b"pci_nvme_io_cmd cid 5 nsid 0x1 sqid 2 opc 0x8 opname 'NVME_NVM_CMD_WRITE_ZEROES'\n"
        b"pci_nvme_write cid 5 opname 'NVME_NVM_CMD_WRITE_ZEROES' nsid 1 nlb 8 count 4096 lba 0x1000\n")
WRITE = ZERO.replace(b"0x8 ", b"0x1 ").replace(b"_ZEROES", b"")


class Trace(unittest.TestCase):
    def test_deallocation_commands_are_distinct_from_ranges_and_other_attributes(self):
        data = START + DSM + NO_AD + DSM + AD + FIRST + SECOND + END
        result = nvme.scan(data)
        self.assertEqual(result, {"status": "PASS", "scope": "vm", "read": 1, "flush": 0,
                                  "write": 0, "write_zeroes": 0, "dsm": 2, "deallocate": 1,
                                  "ranges": 2})
        self.assertNotIn("target", result)
        self.assertNotIn("other", result)
        with self.assertRaisesRegex(Invalid, "NVME_ACTIVITY"):
            nvme.quiet(result)
        nvme.quiet(nvme.scan(START + DSM + NO_AD + END))

    def test_ad_is_a_bit_and_multiple_in_flight_ranges_may_interleave(self):
        for attr in b"0x4", b"0x5", b"0x6", b"0x7":
            block = DSM + AD.replace(b"0x4", attr)
            data = START + block + FIRST + READ + block + FIRST + SECOND*2 + END
            row = nvme.scan(data)
            self.assertEqual((row["dsm"], row["deallocate"], row["ranges"]), (2, 2, 4))

    def test_write_zeroes_and_ordinary_writes_do_not_need_qmp_to_block(self):
        for data, name in ((ZERO, "write_zeroes"), (WRITE, "write")):
            result = nvme.scan(START + data + END)
            self.assertEqual(result[name], 1)
            self.assertEqual(result["deallocate"], 0)
            with self.assertRaisesRegex(Invalid, "NVME_ACTIVITY"):
                nvme.quiet(result)

    def test_incomplete_unrecognized_or_mismatched_events_are_never_zero(self):
        for item in (DSM, AD, DSM + AD, DSM + AD + FIRST, DSM + NO_AD + SECOND, FIRST,
                     DSM + AD + FIRST + SECOND*2, DSM + NO_AD.replace(b"nr 2", b"nr 0"),
                     DSM + NO_AD.replace(b"nr 2", b"nr 257"),
                     DSM + AD + FIRST + SECOND.replace(b"nlb 16", b"nlb 0"),
                     ZERO.splitlines(keepends=True)[0], ZERO.splitlines(keepends=True)[1],
                     ZERO.replace(b"cid 5 opname", b"cid 4 opname"),
                     ZERO.replace(b"0x8 ", b"0x1 "), READ.replace(b"0x2 ", b"0xff "),
                     READ.replace(b"0x2 ", b"0x9 "), b"unrecognized\n", b"\n",
                     b"warning: trace disabled\n", b"x"*1000 + b"\n",
                     b"pci_nvme_dsm nr 1 attr 0x4", b"pci_nvme_dsm_deallocate \xff\n"):
            with self.subTest(item=item[:24]), self.assertRaises(Invalid):
                nvme.scan(START + item + END)

    def test_endpoints_startup_device_activity_and_complete_lines_required(self):
        trace = START + END
        for item in (b"", CHECK, START, trace[:-1], trace + READ, trace*2,
                     START + CONT + END, trace.replace(ID, b""), trace.replace(READ, b""),
                     trace.replace(CONT, b""), trace.replace(CHECK, b"", 1),
                     trace.replace(END, END[len(CHECK):]), CHECK + END, READ + trace):
            with self.subTest(size=len(item)), self.assertRaises(Invalid):
                nvme.scan(item)
        nvme.quiet(nvme.scan(trace))

    def test_install_requires_a_clean_prefix_while_stopped(self):
        prefix = START + CHECK
        nvme.quiet(nvme.scan(prefix, phase="before"))
        data = prefix + CONT + WRITE + ZERO + DSM + AD + FIRST + SECOND + END
        result = nvme.scan(data, phase="install")
        self.assertEqual((result["write"], result["write_zeroes"], result["deallocate"]), (1, 1, 1))
        for changed in (data.replace(CHECK + CONT + WRITE, WRITE),
                        data.replace(CHECK + CONT + WRITE, WRITE + CHECK + CONT),
                        data.replace(CHECK + CONT + WRITE, ZERO + CHECK + CONT),
                        data.replace(CHECK + CONT + WRITE, DSM + AD + FIRST + SECOND + CHECK + CONT),
                        data.replace(CHECK + CONT + WRITE, CHECK + WRITE + CONT),
                        data + CHECK, START + END):
            with self.subTest(length=len(changed)), self.assertRaises(Invalid):
                nvme.scan(changed, phase="install")

    def test_joining_unrelated_or_partial_captures_is_not_a_measurement(self):
        for phase in ("bogus", True, None):
            with self.assertRaises(Invalid):
                nvme.scan(START + END, phase=phase)
        for a in (ID, READ, DSM + AD + FIRST + SECOND, ZERO):
            with self.assertRaises(Invalid):
                nvme.scan(CHECK + a + CONT + ID + READ + END)
            with self.assertRaises(Invalid):
                nvme.scan(START + CHECK + a + END[len(CHECK):])


class Checkpoints(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.trace = Path(tmp.name).resolve() / "missing.trace"
        self.qmp = object.__new__(monitor.Monitor)
        self.qmp.call = Mock(side_effect=self.answer)
        self.version = {"major": 11, "minor": 1, "micro": 2}
        self.disabled = None
        self.bad = "disabled"

    def answer(self, operation, event=None):
        if operation == "query-version":
            return {"qemu": self.version}
        if operation == "query-name":
            return {}
        if operation == "trace-event-get-state":
            return [{"name": event, "state": self.bad if event == self.disabled else "enabled"}]
        self.fail(operation)

    def test_arguments_and_enabled_event_observation(self):
        self.assertEqual(nvme.arguments()[:2], ["-msg", "timestamp=off"])
        self.assertEqual(nvme.arguments()[2::2], ["-trace"]*8)
        self.assertEqual(tuple(nvme.arguments()[3::2]), nvme.EVENTS)
        self.trace.write_bytes(CHECK)
        self.qmp.checkpoint(self.trace, "start")
        self.trace.write_bytes(START + CHECK)
        self.qmp.checkpoint(self.trace, "before")
        self.qmp.checkpoint(self.trace, "end")
        self.assertEqual(self.qmp.call.call_count, 3*(len(nvme.EVENTS)+2))

    def test_each_unsupported_or_disabled_event_and_wrong_version_block(self):
        self.trace.write_bytes(CHECK)
        for event in nvme.EVENTS:
            for state in ("disabled", "unavailable", None):
                self.disabled, self.bad = event, state
                with self.subTest(event=event, state=state), self.assertRaises(Invalid):
                    self.qmp.checkpoint(self.trace, "start")
        self.disabled = None
        self.version["micro"] = 3
        with self.assertRaisesRegex(Invalid, "TRACE_VERSION"):
            self.qmp.checkpoint(self.trace, "start")

    def test_log_backend_must_emit_real_markers_and_clean_prefix(self):
        for phase, raw in (("start", START), ("before", START + END), ("end", START),
                           ("before", START + ZERO + CHECK),
                           ("before", START + DSM + AD + FIRST + SECOND + CHECK),
                           ("mystery", CHECK)):
            self.trace.write_bytes(raw)
            with self.subTest(phase=phase), self.assertRaises(Invalid):
                self.qmp.checkpoint(self.trace, phase)

    def test_only_closed_read_operations_are_added(self):
        qmp = object.__new__(monitor.Monitor)
        qmp.child, qmp.index = Mock(), 0
        qmp.read = Mock(return_value={"return": [], "id": 1})
        qmp.call("trace-event-get-state", "pci_nvme_dsm")
        msg = json.loads(qmp.child.stdin.write.call_args[0][0])
        self.assertEqual(msg["arguments"], {"name": "pci_nvme_dsm"})
        for op, event in (("trace-event-set-state", "pci_nvme_dsm"),
                          ("trace-event-get-state", "*"), ("trace-event-get-state", None),
                          ("query-version", "pci_nvme_dsm"), ("cont", "unexpected")):
            with self.subTest(op=op), self.assertRaises(Invalid):
                qmp.call(op, event)
        qmp.child.stdin.write.assert_called_once()


class Evidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name).resolve()
        self.trace = self.folder / "missing.trace"
        self.seal = self.folder / "missing.nvme.json"
        self.digest = "a"*64
        self.trace.write_bytes(START + END)
        for name in ("missing.log", "missing.comparison.json", "missing.writes.json"):
            (self.folder / name).write_bytes(b"original")

    def check(self):
        return nvme.review(self.folder, "missing", self.digest)

    def test_authentic_summary_only_after_ordinary_data_and_trace_agree(self):
        self.assertEqual(nvme.finish(self.folder, "missing", self.digest), nvme.scan(START + END))
        self.assertEqual(self.check(), nvme.scan(START + END))
        with self.assertRaises(FileExistsError):
            nvme.finish(self.folder, "missing", self.digest)
        with self.assertRaises(Invalid):
            nvme.review(self.folder, "missing", "b"*64)
        for path in self.folder.iterdir():
            raw = path.read_bytes()
            if path == self.trace:
                path.write_bytes(START + READ + END)
            else:
                path.write_bytes(raw + b"changed")
            with self.subTest(name=path.name), self.assertRaises((Invalid, ValueError)):
                self.check()
            path.write_bytes(raw)

    def test_missing_partial_disabled_or_truncated_is_not_zero(self):
        with self.assertRaises((Invalid, OSError)):
            self.check()
        nvme.finish(self.folder, "missing", self.digest)
        self.trace.unlink()
        with self.assertRaises((Invalid, OSError)):
            self.check()
        self.seal.unlink()
        self.assertEqual(self.check(), {"status": "NOT_RUN", "scope": "vm"})
        for raw in (b"", CHECK, START, (START + END)[:-1], START + DSM + AD + END):
            self.trace.write_bytes(raw)
            with self.assertRaises(Invalid):
                nvme.finish(self.folder, "missing", self.digest)
            self.assertFalse(self.seal.exists())

    def test_mixed_requests_after_resume_match_only_ordinary_qmp_writes(self):
        # 첫 구간은 읽기만 했고 재개 뒤의 Flush, DSM, Write Zeroes는 서로 다른 요청이다.
        body = WRITE + FLUSH + DSM + NO_AD + DSM + AD + FIRST + SECOND + ZERO
        trace = self.folder / "install.trace"
        trace.write_bytes(START + CHECK + CONT + body + END)
        for suffix in ("log", "comparison.json", "before-grant.json"):
            (self.folder / ("install." + suffix)).write_bytes(b"synthetic")
        stats = self.folder / "install.writes.json"
        for bad in (0, 2, 3):
            stats.write_text(json.dumps([{}, {"target": {"wr_operations": bad}}]))
            with self.subTest(bad=bad), self.assertRaisesRegex(Invalid, "TRACE_WRITES"):
                nvme.finish(self.folder, "install", self.digest)
        stats.write_text(json.dumps([{}, {"target": {"wr_operations": 1}}]))
        expected = {"scope": "vm", "status": "PASS", "read": 1, "write": 1, "flush": 1,
                    "write_zeroes": 1, "dsm": 2, "deallocate": 1, "ranges": 2}
        self.assertEqual(nvme.finish(self.folder, "install", self.digest), expected)
        self.assertEqual(nvme.review(self.folder, "install", self.digest), expected)
        with self.assertRaisesRegex(Invalid, "NVME_ACTIVITY"):
            nvme.quiet(expected)

    def test_requests_are_never_accepted_on_denials(self):
        for data in (WRITE, ZERO, DSM + AD + FIRST + SECOND):
            self.trace.write_bytes(START + data + END)
            with self.assertRaisesRegex(Invalid, "NVME_ACTIVITY"):
                nvme.finish(self.folder, "missing", self.digest)
            self.assertFalse(self.seal.exists())

    def test_links_on_trace_and_seal_do_not_count(self):
        nvme.finish(self.folder, "missing", self.digest)
        for path in (self.trace, self.seal):
            other = self.folder / "retained"
            other.hardlink_to(path)
            with self.assertRaises(Invalid):
                self.check()
            path.unlink()
            path.symlink_to(other)
            with self.assertRaises(Invalid):
                self.check()
            path.unlink()
            other.rename(path)

    def test_changed_requires_exact_reason(self):
        for suffix in ("log", "comparison.json", "writes.json"):
            (self.folder / ("changed." + suffix)).write_bytes(b"proof")
        (self.folder / "changed.trace").write_bytes(START + CHECK + CONT + END)
        reason = self.folder / "changed.reason"
        proof = self.folder / "changed.nvme.json"
        with self.assertRaises(FileNotFoundError):
            nvme.finish(self.folder, "changed", self.digest)
        for raw in (b"PLAN\n", b"INPUT_CHANGED", b"INPUT_CHANGED\nextra\n"):
            reason.write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaisesRegex(Invalid, "^NO_INPUT_CHANGE$"):
                nvme.finish(self.folder, "changed", self.digest)
            self.assertFalse(proof.exists())
        reason.write_bytes(b"INPUT_CHANGED\n")
        result = nvme.finish(self.folder, "changed", self.digest)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(nvme.review(self.folder, "changed", self.digest), result)
        reason.write_bytes(b"PLAN\n")
        with self.assertRaisesRegex(Invalid, "^NO_INPUT_CHANGE$"):
            nvme.review(self.folder, "changed", self.digest)

    def test_paused_denials_require_both_boundaries_and_refuse_late_writes(self):
        for case in ("existing", "replay", "interrupt"):
            for suffix in ("log", "writes.json", "comparison.json"):
                (self.folder / f"{case}.{suffix}").write_bytes(b"proof")
            trace = self.folder / (case + ".trace")
            trace.write_bytes(START + END)
            with self.assertRaises(Invalid):
                nvme.finish(self.folder, case, self.digest)
            resume = b"" if case == "interrupt" else CONT
            trace.write_bytes(START + CHECK + resume + ZERO + END)
            with self.assertRaises(Invalid):
                nvme.finish(self.folder, case, self.digest)
            trace.write_bytes(START + CHECK + resume + END)
            self.assertEqual(nvme.finish(self.folder, case, self.digest)["write_zeroes"], 0)
