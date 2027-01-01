"""실물 식별자를 쓰지 않는 실물 매체 준비 경계의 합성 시험."""

import io
import base64
import struct
from pathlib import PurePosixPath
import unittest


class Physical(unittest.TestCase):
    def setUp(self):
        from bmkit import physical
        self.api = physical
        self.profile = {
            "schema": 1, "kind": "physical", "node": "node02",
            "release": "noble-r9700-v1", "hostname": "bm-node02",
            "username": "bluemango",
            "workspace": str(PurePosixPath("/home", "bluemango", "bm-setup")),
            "usb_serial": "22222222222222222222", "target": None,
            "admin_fingerprint": None, "internal_write": False,
        }
        self.expected = {"node01": "11111111111111111111",
                         "node02": "22222222222222222222"}
        self.disk = {"number": 7, "serial": self.expected["node02"],
                     "model": "USB SanDisk 3.2Gen1", "bytes": 61504880640,
                     "bus": "USB", "boot": False, "system": False,
                     "online": True, "readonly": False}

    def test_deferred_identity_does_not_grant_installation(self):
        result = self.api.profile(self.profile)
        self.assertFalse(result["internal_write"])
        self.assertEqual(result["missing"], ["TARGET_INVENTORY", "ADMIN_FINGERPRINT",
                                             "INSTALL_APPROVAL", "EARLY_READONLY_PROOF",
                                             "PHYSICAL_BOOT_PROOF"])
        self.assertEqual(result["board"], "eagle-ice")
        self.assertEqual(result["source"], "ubuntu-desktop-minimal")

    def test_pair_profile_requires_two_distinct_independently_pinned_public_keys(self):
        from bmkit.physicalinstall import public_key
        pair=[]
        for role, byte in [('windows', 1), ('mac', 2)]:
            alg=b'ssh-ed25519'
            blob=struct.pack('>I',len(alg))+alg+struct.pack('>I',32)+bytes([byte])*32
            key=alg.decode()+' '+base64.b64encode(blob).decode()
            pair.append(dict(role=role,public_key=key,fingerprint=public_key(key)[1]))
        row={k:v for k,v in self.profile.items() if k != 'admin_fingerprint'}
        row.update(schema=2,managers=pair)
        self.assertEqual(self.api.profile(row)['missing'], ['TARGET_INVENTORY','INSTALL_APPROVAL',
                         'EARLY_READONLY_PROOF','PHYSICAL_BOOT_PROOF'])
        for keys in (None, [], pair[:1], pair+[pair[0]], [pair[0],{**pair[0],'role':'mac'}]):
            with self.assertRaises(ValueError): self.api.profile({**row,'managers':keys})

    def test_unknown_fields_lab_and_internal_write_are_rejected(self):
        for key, value in (("kind", "lab"), ("internal_write", True),
                           ("internal_write", 0), ("release", "latest"),
                           ("node", "node03"), ("hostname", "node02"),
                           ("username", "bmlab"), ("workspace", "/tmp/setup"),
                           ("extra", "value"), ("schema", True),
                           ("usb_serial", "*"), ("usb_serial", "")):
            with self.subTest(key=key, value=value):
                row = {**self.profile, key: value}
                with self.assertRaises(ValueError):
                    self.api.profile(row)

    def test_target_inventory_is_exact_and_not_a_lab_substitute(self):
        target = {"model": "SYNTHETIC NVMe", "serial": "SYNTHETIC_FULL_ID_02",
                  "bytes": 2000398934016, "bus": "nvme", "blank": True,
                  "disk_count": 1, "board": "SYNTHETIC BOARD 02"}
        row = {**self.profile, "target": target,
               "admin_fingerprint": "SHA256:" + "A" * 43}
        self.assertEqual(self.api.profile(row)["missing"], ["INSTALL_APPROVAL",
                         "EARLY_READONLY_PROOF", "PHYSICAL_BOOT_PROOF"])
        for key, value in (("model", "QEMU NVMe Ctrl"), ("serial", "BMLAB0002"),
                           ("serial", "ID*"), ("blank", False), ("bytes", True),
                           ("disk_count", 2), ("bus", "usb"), ("board", "LAB-BOARD-02")):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    self.api.profile({**row, "target": {**target, key: value}})

    def test_serial_selects_number_with_two_distinct_usb_attached(self):
        self.assertEqual(self.api.usb_target([self.disk], self.expected, "node02"), 7)
        changed_number = {**self.disk, "number": 3}
        self.assertEqual(self.api.usb_target([changed_number], self.expected, "node02"), 3)
        other = {**self.disk, "number": 8, "serial": self.expected["node01"]}
        self.assertEqual(self.api.usb_target([self.disk, other], self.expected, "node02"), 7)
        for rows in ([], [self.disk, self.disk], [self.disk, other, other],
                     [self.disk, {**other, "number": 7}]):
            with self.assertRaises(ValueError):
                self.api.usb_target(rows, self.expected, "node02")

    def test_all_disk_identity_conditions_fail_closed(self):
        for key, value in (("serial", self.expected["node01"]), ("model", "Other"),
                           ("bytes", 61504880639), ("bytes", True), ("bus", "NVMe"),
                           ("boot", True), ("system", True), ("online", False),
                           ("readonly", True), ("number", -1), ("number", True),
                           ("boot", 0), ("system", 0)):
            with self.subTest(key=key, value=value):
                with self.assertRaises(ValueError):
                    self.api.usb_target([{**self.disk, key: value}], self.expected, "node02")
        with self.assertRaises(ValueError):
            self.api.usb_target([self.disk], {**self.expected, "node01": self.expected["node02"]},
                                "node02")

    def test_files_require_exact_original_pdf_and_no_new_entries(self):
        digest = "a" * 64
        entries = [{"name": "System Volume Information", "directory": True, "reparse": False},
                   {"name": "Introducing the New SANDISK App.pdf", "directory": False,
                    "reparse": False, "bytes": 123, "sha256": digest}]
        backup = {"bytes": 123, "sha256": digest}
        self.api.usb_files(entries, backup)
        for changed in (entries + [{"name": "new.txt"}], entries[:1],
                        [entries[0], {**entries[1], "sha256": "b" * 64}],
                        [{**entries[0], "reparse": True}, entries[1]],
                        [entries[0], {**entries[1], "directory": True}]):
            with self.assertRaises(ValueError):
                self.api.usb_files(changed, backup)

    def test_readback_compares_exact_recorded_range_and_source(self):
        data = bytes(range(256)) * 40
        import hashlib
        digest = hashlib.sha256(data).hexdigest()
        report = self.api.compare(io.BytesIO(data), io.BytesIO(data + b"tail"), len(data), digest,
                                  chunk=1024)
        self.assertEqual(report, {"bytes": len(data), "sha256": digest, "status": "PASS"})
        for original, recorded, size, expected in ((data, data[:-1], len(data), digest),
                (data, b"x" + data[1:], len(data), digest),
                (data, data, len(data), "0" * 64),
                (data + b"x", data, len(data), digest),
                (data, data, True, digest), (data, data, 0, digest)):
            with self.assertRaises(ValueError):
                self.api.compare(io.BytesIO(original), io.BytesIO(recorded), size, expected)

    def test_partial_read_streams_do_not_mask_missing_bytes(self):
        class Short(io.BytesIO):
            def read(self, n=-1):
                return super().read(min(n, 3))
        import hashlib
        data = b"test bytes"
        digest = hashlib.sha256(data).hexdigest()
        self.assertEqual(self.api.compare(Short(data), Short(data), len(data), digest)["status"],
                         "PASS")
        with self.assertRaises(ValueError):
            self.api.compare(Short(data), Short(data[:-1]), len(data), digest)


if __name__ == "__main__":
    unittest.main()
