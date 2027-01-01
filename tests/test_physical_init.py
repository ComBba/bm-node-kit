"""조기 디스크 보호 오버레이의 합성 시험. 실물 매체와 장치는 사용하지 않는다."""
import hashlib
import unittest
from unittest.mock import patch


class PhysicalInit(unittest.TestCase):
    def setUp(self):
        from bmkit import physicalinit
        self.api = physicalinit
        self.usb = "22222222222222222222"

    def test_bad_original_or_missing_udev_order_is_rejected(self):
        with self.assertRaises(ValueError):
            self.api.overlay(b"wrong", b"init", "node02", self.usb)
        with self.assertRaises(ValueError):
            self.api.patch_init(b"no hooks")

    def test_guard_runs_before_any_original_init_top_script(self):
        original = b"#!/bin/sh\nrun_scripts /scripts/init-top\nload_modules\n"
        changed = self.api.patch_init(original)
        self.assertLess(changed.index(b"bm-physical-ro arm"),
                        changed.index(b"run_scripts /scripts/init-top"))
        self.assertEqual(changed.count(b"bm-physical-ro arm"), 1)
        with self.assertRaises(ValueError):
            self.api.patch_init(changed)

    def test_cpio_is_deterministic_and_rejects_unsafe_names(self):
        members = {"init": (b"#!/bin/sh\n", 0o755), "etc/test": (b"data", 0o644)}
        first = self.api.cpio(members)
        self.assertEqual(first, self.api.cpio(members))
        self.assertEqual(len(first) % 512, 0)
        self.assertIn(b"TRAILER!!!\x00", first)
        position = 0
        found = {}
        while True:
            self.assertEqual(first[position:position+6], b"070701")
            fields = [int(first[position+6+8*i:position+14+8*i], 16) for i in range(13)]
            name = first[position+110:position+110+fields[11]-1].decode()
            start = (position+110+fields[11]+3) & ~3
            payload = first[start:start+fields[6]]
            position = (start+fields[6]+3) & ~3
            if name == "TRAILER!!!":
                break
            found[name] = (payload, fields[1])
        self.assertEqual(found["init"][0], b"#!/bin/sh\n")
        self.assertEqual(found["etc/test"][0], b"data")
        self.assertEqual(found["etc"][1] & 0o170000, 0o040000)
        self.assertTrue(all(byte == 0 for byte in first[position:]))
        for name in ("/init", "../init", "a/../init", "a\x00b", "a\\b"):
            with self.assertRaises(ValueError):
                self.api.cpio({name: (b"x", 0o644)})

    def test_overlay_binds_extracted_init_to_the_original(self):
        original = b"original initrd"
        init = b"#!/bin/sh\nrun_scripts /scripts/init-top\nrun_scripts /scripts/init-premount\n"
        with (patch.object(self.api, "ORIGINAL", hashlib.sha256(original).hexdigest()),
              patch.object(self.api, "INIT", hashlib.sha256(init).hexdigest(), create=True)):
            output = self.api.overlay(original, init, "node02", self.usb)
            self.assertTrue(output.startswith(original))
            start = (len(original) + 3) & ~3
            self.assertEqual(output[start:start+6], b"070701")
            with self.assertRaises(ValueError):
                self.api.overlay(original, init + b"# changed\n", "node02", self.usb)

    def test_readonly_rule_is_synchronous_and_assembly_rules_are_overridden(self):
        files = self.api.files(b"#!/bin/sh\nrun_scripts /scripts/init-top\n", "node02", self.usb)
        rule = files["etc/udev/rules.d/00-bm-physical-ro.rules"][0].decode()
        self.assertIn("IMPORT{program}", rule)
        self.assertNotIn("RUN+", rule)
        for name in ("64-md-raid-assembly.rules", "69-lvm.rules", "97-dmraid.rules"):
            self.assertEqual(files["etc/udev/rules.d/" + name][0], b"# BM physical: disabled\n")
        config = files["conf/bm-physical.conf"][0].decode()
        self.assertIn(self.usb, config)
        self.assertIn("INTERNAL_WRITE=0", config)
        self.assertNotIn("QEMU", config)

    def test_node_and_serial_cannot_inject_shell(self):
        init = b"#!/bin/sh\nrun_scripts /scripts/init-top\n"
        for node, serial in (("node03", self.usb), ("node02", "*"), ("node02", "x; reboot"),
                             ("node02", "22222222222222222222\nINTERNAL_WRITE=1")):
            with self.assertRaises(ValueError):
                self.api.files(init, node, serial)

    def test_missing_approval_always_stops_before_casper_mount(self):
        script = self.api.RUNTIME
        self.assertIn("STOP_NO_APPROVAL", script)
        self.assertIn("STOP_SOURCE", script)
        self.assertIn("STOP_EXTRA_DISK", script)
        self.assertIn("STOP_EXISTING_DATA", script)
        self.assertNotIn("--setrw", script)
        self.assertNotIn("mkfs", script)
        self.assertNotIn("parted", script)
        self.assertIn("/usr/bin/blockdev --setro", script)
        self.assertIn("/usr/bin/blockdev --getro", script)
        self.assertIn("while :", script)


if __name__ == "__main__":
    unittest.main()
