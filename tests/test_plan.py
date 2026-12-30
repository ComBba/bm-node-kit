import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def cli(*args, cwd=ROOT):
    return subprocess.run([sys.executable, "-B", "-m", "bmkit", *args], cwd=cwd,
                          capture_output=True, text=True, timeout=10)


def inventory():
    return {
        name: {"ssd_serial": f"SYNTHETICSSD{i}", "usb_serial": f"SYNTHETICUSB{i}",
               "asset_id": f"LAB-{i}", "admin_fingerprint": "SHA256:" + "A" * 43}
        for i, name in enumerate(["node01", "node02"], 1)
    }


class PublicPlan(unittest.TestCase):
    def test_one_command_distinguishes_two_hosts_without_permitting_writes(self):
        result = cli("plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        a, b = json.loads(result.stdout)
        self.assertEqual([a["name"], b["name"]], ["node01", "node02"])
        self.assertEqual(a["release"], b["release"])
        self.assertEqual(a["workers"], ["w01", "w02"])
        self.assertEqual(b["workers"], ["w03"])
        self.assertEqual(a["nvme_slot"], "M.2_1")
        self.assertEqual(b["nvme_slot"], "M2A_CPU")
        self.assertEqual(a["lan_mbps"], 5000)
        self.assertEqual(b["lan_mbps"], 2500)
        self.assertEqual(a["power"], "HOLD_DUAL_16PIN")
        self.assertEqual(a["power_steps"][:2], ["ac-off", "single-16pin"])
        self.assertEqual(a["power_steps"][2:], ["single-post", "ac-off", "vendor-dual-16pin"])
        self.assertEqual(b["power_steps"], ["ac-off", "single-16pin"])
        self.assertEqual(b["power"], "CHECK_PHYSICAL")
        self.assertIn("archive", a["services"])
        self.assertIn("queue", b["services"])
        for plan in a, b:
            self.assertFalse(plan["write_allowed"])
            self.assertEqual(plan["verdict"], "STOP")
            self.assertIn("NO_APPROVAL", plan["reasons"])
            self.assertEqual(plan["architecture"], "amd64")
            self.assertEqual(plan["gpu_target"], "gfx1201")
            self.assertIn("ssh", plan["services"])

    def test_diff_and_reproducible_mock_build(self):
        delta = cli("diff")
        self.assertEqual(delta.returncode, 0, delta.stderr)
        values = json.loads(delta.stdout)
        self.assertEqual(values["gpu_count"], [2, 1])
        self.assertNotIn("release", values)
        build = cli("mock-build")
        self.assertEqual(build.returncode, 0, build.stderr)
        self.assertEqual(build.stdout, cli("mock-build").stdout)
        bundles = json.loads(build.stdout)
        self.assertEqual(len(set(bundles.values())), 2)
        self.assertRegex(bundles["node01"], "^[0-9a-f]{64}$")

    def test_local_inventory_stays_private_and_cannot_grant_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "inventory.json"
            f.write_text(json.dumps(inventory()))
            result = cli("plan", "--node", "node01", "--local", str(f))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("SYNTHETIC", result.stdout + result.stderr)
            self.assertNotIn("SHA256:", result.stdout + result.stderr)
            plan, = json.loads(result.stdout)
            self.assertTrue(plan["identified"])
            self.assertFalse(plan["write_allowed"])
            self.assertIn("NO_APPROVAL", plan["reasons"])

    def test_invalid_options_are_redacted(self):
        for args in [("plan", "--node", "PRIVATE_SENTINEL"),
                     ("plan", "--PRIVATE_SENTINEL"), ("plan", "--local", "PRIVATE_SENTINEL")]:
            result = cli(*args)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("PRIVATE_SENTINEL", result.stderr + result.stdout)


class InvalidLayers(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "repo"
        for name in ["bmkit", "schema", "defaults", "profiles", "roles", "nodes"]:
            shutil.copytree(ROOT / name, self.root / name)

    def rejects(self, args, code):
        result = cli(*args, cwd=self.root)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn(code, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("PRIVATE_SENTINEL", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_strict_layers_and_compatibility(self):
        for path, edits, code in [
            ("nodes/node01.json", {"name": "node02"}, "NODE_ID"),
            ("nodes/node01.json", {"gpu_count": True}, "SCHEMA"),
            ("nodes/node01.json", {"memroy": 64}, "SCHEMA"),
            ("nodes/node01.json", {"memory_gib": 0}, "SCHEMA"),
            ("nodes/node01.json", {"gpu_count": 1}, "COMPATIBILITY"),
            ("nodes/node02.json", {"gpu_count": 2, "workers": ["w03","w04"]}, "COMPATIBILITY"),
            ("nodes/node02.json", {"workers": ["w01"]}, "DUPLICATE_WORKER"),
            ("nodes/node01.json", {"workers": ["w02","w02"]}, "SCHEMA"),
            ("nodes/node02.json", {"board": "../PRIVATE_SENTINEL"}, "SCHEMA"),
            ("nodes/node02.json", {"board": "unknown"}, "PROFILE"),
            ("nodes/node02.json", {"cpu": "ryzen-9-9900x"}, "COMPATIBILITY"),
            ("nodes/node02.json", {"roles": ["worker","archive"]}, "COMPATIBILITY"),
            ("nodes/node01.json", {"roles": ["worker","queue","archive"]}, "CONFLICT"),
            ("nodes/node02.json", {"release": "latest"}, "COMPATIBILITY"),
            ("nodes/node02.json", {"schema": 2}, "SCHEMA"),
            ("profiles/gpus/r9700.json", {"target": "gfx0000"}, "SCHEMA"),
            ("profiles/boards/eagle-ice.json", {"nvme_slot": "M.2_1"}, "COMPATIBILITY"),
            ("profiles/boards/eagle-ice.json", {"lan_mbps": 1234}, "COMPATIBILITY"),
            ("profiles/boards/proart-neo.json", {"slots": ["PCIEX16", "PCIEX16(G5)_2"]}, "COMPATIBILITY"),
            ("roles/archive.json", {"service": "queue"}, "CONFLICT"),
            ("defaults/common.json", {"pass" + "word": "PRIVATE_SENTINEL"}, "SECRET"),
        ]:
            with self.subTest(path=path, fields=list(edits)):
                f = self.root / path
                original = f.read_text()
                f.write_text(json.dumps(json.loads(original) | edits))
                self.rejects(["plan", "--node", "node01"], code)
                f.write_text(original)

    def test_same_slot_label_on_independent_boards_after_profile_review(self):
        profile = self.root / "profiles/boards/eagle-ice.json"
        changes = json.loads(profile.read_text()) | {"nvme_slot": "M.2_1"}
        profile.write_text(json.dumps(changes))
        self.rejects(["plan"], "COMPATIBILITY")  # 아직 판본에 등록하지 않은 변경
        common = self.root / "defaults/common.json"
        config = json.loads(common.read_text())
        descriptor = json.dumps(changes, sort_keys=True, separators=(",", ":")).encode()
        config["board_sha256"]["eagle-ice"] = hashlib.sha256(descriptor).hexdigest()
        common.write_text(json.dumps(config))
        result = cli("plan", cwd=self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([p["nvme_slot"] for p in json.loads(result.stdout)], ["M.2_1"] * 2)
        self.assertFalse(any(p["write_allowed"] for p in json.loads(result.stdout)))

    def test_duplicate_keys_and_invalid_numbers(self):
        f = self.root / "nodes/node02.json"
        old = f.read_text()
        for prefix, error in [('{"name":"duplicate",', "DUPLICATE_KEY"),
                              ('{"unknown":NaN,', "JSON"), ('{"n":1e9999,', "JSON")]:
            f.write_text(prefix + old.lstrip()[1:])
            self.rejects(["diff"], error)

    def test_inventory_identity_only_and_global_collisions(self):
        f = self.root.parent / "local.json"
        for patch, code in [
            ({"board": "eagle-ice"}, "SCHEMA"), ({"approved": True}, "SCHEMA"),
            ({"api" + "_key": "PRIVATE_SENTINEL"}, "SECRET"),
            ({"asset_id": "ghp_" + "x" * 36}, "SECRET"),
            ({"usb_serial": "syntheticssd1"}, "DUPLICATE_DEVICE"),
            ({"ssd_serial": "syntheticssd1"}, "DUPLICATE_DEVICE"),
            ({"usb_serial": "SYNTHETICSSD2"}, "DUPLICATE_DEVICE"),
            ({"asset_id": "lab-1"}, "DUPLICATE_ASSET"),
            ({"ssd_serial": "  SYNTHETICSSD1 "}, "SCHEMA"),
            ({"admin_fingerprint": "PRIVATE_SENTINEL"}, "SCHEMA"),
        ]:
            with self.subTest(fields=list(patch)):
                data = inventory()
                data["node02"].update(patch)
                f.write_text(json.dumps(data))
                self.rejects(["plan", "--local", str(f)], code)
        for invalid in [{}, {"node01": inventory()["node01"]}, inventory() | {"node03": {}}]:
            f.write_text(json.dumps(invalid))
            self.rejects(["plan", "--local", str(f)], "SCHEMA")
        inside = self.root / "local.json"
        inside.write_text(json.dumps(inventory()))
        self.rejects(["plan", "--local", str(inside)], "OUTSIDE_ONLY")

    def test_local_hard_link_and_case_insensitive_alias(self):
        inside = self.root / "inventory.json"
        inside.write_text(json.dumps(inventory()))
        alias = inside.with_name("INVENTORY.JSON")
        if alias.exists() and alias.samefile(inside):
            wrong_case_root = inside.parent.with_name("REPO") / alias.name
            self.rejects(["plan", "--local", str(wrong_case_root)], "OUTSIDE_ONLY")
        linked = self.root.parent / "hardlink"
        linked.hardlink_to(inside)
        self.rejects(["plan", "--local", str(linked)], "UNSAFE_FILE")

    def test_parent_symlink_back_to_checkout_is_not_external(self):
        link = self.root.parent / "outside"
        link.symlink_to(self.root, target_is_directory=True)
        (self.root / "inventory.json").write_text(json.dumps(inventory()))
        self.rejects(["plan", "--local", str(link / "inventory.json")], "OUTSIDE_ONLY")

    def test_unknown_node_file_and_symbolic_link(self):
        f = self.root / "nodes/node03.json"
        f.write_text("{}")
        self.rejects(["plan"], "CATALOG")
        f.unlink()
        f = self.root / "nodes/node02.json"
        f.unlink()
        f.symlink_to(self.root / "nodes/node01.json")
        self.rejects(["plan"], "UNSAFE_FILE")
