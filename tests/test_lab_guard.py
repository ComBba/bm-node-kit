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
