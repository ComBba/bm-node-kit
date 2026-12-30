"""QEMU 11.1.2 log 백엔드의 합성 명령. 게스트나 실제 장치를 열지 않는다."""

import unittest

from bmkit import nvme
from bmkit.validation import Invalid


CHECK = b"qmp_enter_query_name {}\n"
CONT = b"qmp_enter_cont {}\n"
ID = b"pci_nvme_identify_ctrl identify controller\n"
READ = b"pci_nvme_io_cmd cid 0 nsid 0x1 sqid 1 opc 0x2 opname 'NVME_NVM_CMD_READ'\n"
START = CHECK + CONT + ID + READ
END = CHECK + b"qmp_enter_quit {}\n"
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
