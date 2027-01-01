"""Windows 사전 열거를 합성 출력으로 검증한다. 실물 장치를 열지 않는다."""

import copy
import unittest
from unittest.mock import patch


class UsbPreflight(unittest.TestCase):
    def setUp(self):
        from bmkit import usbpreflight
        self.api = usbpreflight
        self.assignment = {"node01": "11111111111111111111",
                           "node02": "22222222222222222222"}
        self.pdf = {"bytes": 123, "sha256": "a" * 64}
        self.disk = {"number": 3, "serial": self.assignment["node02"],
                     "model": "USB SanDisk 3.2Gen1", "bytes": 61504880640,
                     "bus": "USB", "boot": False, "system": False, "online": True,
                     "readonly": False}
        self.inventory = {"disks": [self.disk], "volumes": [{
            "serial": self.assignment["node02"], "number": 3, "partition": 1,
            "filesystem": "FAT32", "letter": "Z", "entries": [
                {"name": "System Volume Information", "directory": True, "reparse": False},
                {"name": "Introducing the New SANDISK App.pdf", "directory": False,
                 "reparse": False, **self.pdf}]}]}

    def test_reenumerates_and_uses_current_mapping(self):
        with patch.object(self.api, "inventory", return_value=self.inventory) as probe:
            result = self.api.check(self.assignment, "node02", self.pdf)
        self.assertEqual(probe.call_count, 2)
        probe.assert_called_with(self.assignment, "node02")
        self.assertEqual(result, {"status": "PASS", "number": 3, "letter": "Z",
                                  "physical_write": False, "internal_write": False})

    def test_inventory_change_between_checks_is_rejected(self):
        for change in ("number", "letter", "entries", "partition"):
            later = copy.deepcopy(self.inventory)
            volume = later["volumes"][0]
            volume[change] = 8 if change in ("number", "partition") else "changed"
            with self.subTest(change=change):
                with patch.object(self.api, "inventory", side_effect=[self.inventory, later]):
                    with self.assertRaises(ValueError):
                        self.api.check(self.assignment, "node02", self.pdf)

    def test_ambiguous_partition_or_missing_inventory_is_rejected(self):
        for rows in ([], self.inventory["volumes"] * 2,
                     [{**self.inventory["volumes"][0], "filesystem": "NTFS"}],
                     [{**self.inventory["volumes"][0], "number": 4}],
                     [{**self.inventory["volumes"][0], "letter": ""}]):
            with patch.object(self.api, "inventory", return_value={**self.inventory, "volumes": rows}):
                with self.assertRaises(ValueError):
                    self.api.check(self.assignment, "node02", self.pdf)

    def test_native_query_has_no_storage_mutation(self):
        script = self.api.SCRIPT
        for name in ("Get-Disk", "Get-Partition", "Get-Volume", "Get-ChildItem"):
            self.assertIn(name, script)
        for name in ("Set-Disk", "Clear-Disk", "Format-Volume", "Remove-Partition",
                     "WriteAllBytes", "New-Partition", "Set-Partition"):
            self.assertNotIn(name, script)


if __name__ == "__main__":
    unittest.main()
