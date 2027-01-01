"""현장 관측과 RAM 일회 동의의 합성 시험. 실제 장치를 열지 않는다."""
import base64
import copy
import hashlib
import io
import struct
import unittest


class PhysicalInstall(unittest.TestCase):
    def setUp(self):
        from bmkit import physicalinstall as p
        self.api = p
        self.serial = "22222222222222222222"
        self.inventory = {
            "kind": "emulation-install", "node": "node02", "release": "noble-r9700-v1",
            "vendor": "QEMU", "board": "SYNTHETIC BOARD", "cpu": "SYNTHETIC CPU",
            "secure": True, "source": {"serial": self.serial, "bytes": 61504880640,
                "bus": "usb", "fstype": "iso9660", "readonly": True},
            "disks": [{"name": "nvme0n1", "model": "SYNTHETIC NVMe", "serial": "SYNTHETIC_FULL_02",
                "short": "SYNTHETIC_02", "bytes": 32*1024**3, "transport": "nvme",
                "readonly": True, "children": [], "mountpoints": [None], "signatures": []}]}
        self.nonce = "12345678-1234-4234-8234-123456789abc"
        alg = b"ssh-ed25519"
        self.blob = struct.pack(">I", len(alg)) + alg + struct.pack(">I", 32) + bytes(range(32))
        self.key = alg.decode() + " " + base64.b64encode(self.blob).decode() + " synthetic"
        self.fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(self.blob).digest()).decode().rstrip("=")

    def test_inventory_never_selects_an_extra_disk_or_used_target(self):
        self.api.inventory(self.inventory, "node02", self.serial, "emulation-install")
        for field, value in (("readonly", False), ("transport", "usb"), ("bytes", True),
                             ("bytes", 64*1024**2), ("children", [{"name": "p1"}]),
                             ("mountpoints", ["/data"]), ("signatures", ["gpt"]),
                             ("serial", "MATCH*")):
            row = copy.deepcopy(self.inventory)
            row["disks"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.api.inventory(row, "node02", self.serial, "emulation-install")
        for disks in ([], self.inventory["disks"] * 2):
            with self.assertRaises(ValueError):
                self.api.inventory({**self.inventory, "disks": disks}, "node02", self.serial, "emulation-install")

    def test_production_and_emulation_cannot_exchange_hardware(self):
        with self.assertRaises(ValueError):
            self.api.inventory(self.inventory, "node02", self.serial, "physical-install")
        row = copy.deepcopy(self.inventory)
        row.update(kind="physical-install", vendor="SYNTHETIC PHYSICAL VENDOR")
        row["disks"][0].update(serial="SYNTHETIC_PHYSICAL_ID", short="SYNTHETIC_PHYSICAL_ID")
        self.api.inventory(row, "node02", self.serial, "physical-install")
        with self.assertRaises(ValueError):
            self.api.inventory(row, "node02", self.serial, "emulation-install")

    def test_public_key_is_bound_to_its_fingerprint_without_secret_input(self):
        key, fingerprint = self.api.public_key(self.key)
        self.assertEqual(key, " ".join(self.key.split()[:2]))
        self.assertEqual(fingerprint, self.fingerprint)
        for value in ("", "ssh-ed25519 !!!", "ssh-ed25519 " + base64.b64encode(b"bad").decode(),
                      "sk-" + "ssh-ed25519 " + self.key.split()[1], self.key + "\nsecond line"):
            with self.assertRaises(ValueError):
                self.api.public_key(value)

    def test_consent_binds_node_release_target_observation_nonce_and_key(self):
        text = self.api.challenge(self.inventory, self.nonce, self.fingerprint)
        grant = self.api.approve(self.inventory, self.nonce, self.key, self.fingerprint, text)
        self.assertEqual(grant["node"], "node02")
        self.assertEqual(grant["target"], "SYNTHETIC_FULL_02")
        self.assertEqual(grant["fingerprint"], self.fingerprint)
        self.assertTrue(grant["one_use"])
        for token in (text + " ", "", text.replace("node02", "node01"), text.replace("ERASE", "ALLOW")):
            with self.assertRaises(ValueError):
                self.api.approve(self.inventory, self.nonce, self.key, self.fingerprint, token)
        with self.assertRaises(ValueError):
            self.api.approve(self.inventory, self.nonce, self.key, "SHA256:" + "A"*43, text)
        for field in ("board", "cpu"):
            with self.assertRaises(ValueError):
                self.api.approve({**self.inventory, field: "CHANGED"}, self.nonce, self.key, self.fingerprint, text)
        with self.assertRaises(ValueError):
            self.api.approve(self.inventory, self.nonce.replace("12345678", "23456789"), self.key, self.fingerprint, text)

    def test_full_blank_scan_detects_middle_and_final_nonzero_bytes(self):
        self.api.blank(io.BytesIO(b"\0" * 8193), 8193, chunk=1024)
        for data in (b"\1" + b"\0"*8192, b"\0"*4096 + b"x" + b"\0"*4096,
                     b"\0"*8192 + b"x", b"\0"*8192, b"\0"*8194):
            with self.assertRaises(ValueError):
                self.api.blank(io.BytesIO(data), 8193, chunk=1024)

    def test_exactly_two_independently_pinned_managers_reject_all_other_sets(self):
        second = self.blob[:-32] + bytes(reversed(range(32)))
        key = 'ssh-ed25519 ' + base64.b64encode(second).decode()
        _, fp = self.api.public_key(key)
        pair = [{'role': 'windows', 'public_key': self.key, 'fingerprint': self.fingerprint},
                {'role': 'mac', 'public_key': key, 'fingerprint': fp}]
        result = self.api.managers(pair)
        self.assertEqual([row['role'] for row in result], ['windows', 'mac'])
        self.assertEqual(result[0]['public_key'], self.api.public_key(self.key)[0])
        bad = [[], pair[:1], pair + [pair[0]], [pair[0], {**pair[0], 'role': 'mac'}],
               [pair[0], {**pair[1], 'fingerprint': self.fingerprint}],
               [pair[0], {**pair[1], 'public_key': self.key}],
               [pair[0], {**pair[1], 'role': 'other'}],
               [pair[0], {**pair[1], 'extra': True}]]
        for value in bad:
            with self.subTest(count=len(value)), self.assertRaises(ValueError):
                self.api.managers(value)
        token = self.api.paired_challenge(self.inventory, self.nonce, pair)
        grant = self.api.paired_approve(self.inventory, self.nonce, pair, token)
        self.assertEqual(grant['managers'], result)
        self.assertNotIn('public_key', grant)
        self.assertIn(self.fingerprint, token)
        self.assertIn(fp, token)
        with self.assertRaises(ValueError):
            self.api.paired_approve(self.inventory, self.nonce, pair, token + ' ')
        with self.assertRaises(ValueError):
            self.api.paired_approve({**self.inventory, 'board': 'CHANGED'}, self.nonce, pair, token)

    def test_rsa_2048_is_still_rejected_and_3072_4096_are_supported(self):
        def field(value): return struct.pack('>I', len(value)) + value
        for bits in (2048, 3072, 4096):
            modulus = b'\0\x80' + b'\x01' * (bits // 8 - 1)
            blob = field(b'ssh-rsa') + field(b'\x01\0\x01') + field(modulus)
            key = 'ssh-rsa ' + base64.b64encode(blob).decode()
            if bits == 2048:
                with self.assertRaises(ValueError): self.api.public_key(key)
            else:
                self.assertTrue(self.api.public_key(key)[1].startswith('SHA256:'))

    def test_storage_is_only_exact_full_serial_gpt_esp_and_ext4(self):
        result = self.api.storage(self.inventory["disks"][0])
        disk = result["config"][0]
        self.assertEqual(disk["match"], {"serial": "SYNTHETIC_FULL_02"})
        self.assertEqual(disk["ptable"], "gpt")
        self.assertNotIn("path", disk)
        self.assertEqual([row["fstype"] for row in result["config"] if row["type"] == "format"], ["fat32", "ext4"])


if __name__ == "__main__":
    unittest.main()
