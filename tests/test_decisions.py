"""합성 관측값만 사용한다. 실제 쓰기나 계정 승인을 제공하지 않는다."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from test_plan import cli, inventory


def observation(node="node02"):
    dual = node == "node01"
    serial = "SYNTHETICSSD1" if dual else "SYNTHETICSSD2"
    return dict(
        node=node, board="proart-neo" if dual else "eagle-ice",
        cpu="ryzen-9-9900x" if dual else "ryzen-9-7900",
        gpu_count=2 if dual else 1, nic=True, compatible=True,
        wiring=["ac-off", "single-16pin"] + (["single-post", "ac-off", "vendor-dual-16pin"] if dual else []),
        disks=[dict(model="990-evo-plus-2tb", serial=serial, bus="nvme",
                    blank=True, bytes=2_000_398_934_016)],
        approval=dict(node=node, serial=serial, release="noble-r9700-v1"),
        key_present=True, ssh_present=True, codex_present=True,
        bundle_sha256=hashlib.sha256(b"test-bundle-v1").hexdigest(),
        medium_sha256=hashlib.sha256(b"test-medium-v1").hexdigest(),
        online=True, github=True, remote_release="noble-r9700-v1", remote_verified=True,
        local_release="noble-r9700-v1", local_verified=True,
        orca_cached=True, dhcp=True, authenticated=True,
    )


def disk(**edits):
    return [observation()["disks"][0] | edits]


CASES = [
    ("dual", "node01", {}, "NEXT", None),
    ("single", "node02", {}, "NEXT", None),
    ("board", "node02", dict(board="proart-neo"), "STOP", "BOARD"),
    ("node", "node02", dict(node="node01"), "STOP", "NODE"),
    ("ssd", "node02", dict(disks=disk(serial="UNEXPECTED")), "STOP", "SSD"),
    ("hdd", "node02", dict(disks=disk()+disk(bus="ata", serial="OTHER")), "STOP", "EXTRA_DISK"),
    ("data", "node02", dict(disks=disk(blank=False)), "STOP", "DATA"),
    ("duplicate", "node02", dict(disks=disk()*2), "STOP", "DUPLICATE_DEVICE"),
    ("approval", "node02", dict(approval=None), "STOP", "NO_APPROVAL"),
    ("key", "node02", dict(key_present=False), "STOP", "PUBLIC_KEY"),
    ("ssh", "node02", dict(ssh_present=False), "STOP", "SSH"),
    ("codex", "node02", dict(codex_present=False), "STOP", "CODEX"),
    ("bundle", "node02", dict(bundle_sha256="0"*64), "STOP", "BUNDLE"),
    ("medium", "node02", dict(medium_sha256="0"*64), "STOP", "MEDIUM"),
    ("nic", "node02", dict(nic=False), "STOP", "NIC"),
    ("matrix", "node02", dict(compatible=False), "STOP", "UNVERIFIED"),
    ("offline", "node02", dict(online=False), "LOCAL", "OFFLINE"),
    ("github", "node02", dict(github=False), "LOCAL", "GITHUB"),
    ("version", "node02", dict(remote_release="other"), "LOCAL", "REMOTE_VERSION"),
    ("signature", "node02", dict(remote_verified=False), "LOCAL", "REMOTE_SIGNATURE"),
    ("gpu", "node02", dict(gpu_count=0), "SSH_ONLY", "GPU_COUNT"),
    ("orca", "node02", dict(online=False, orca_cached=False), "SSH_ONLY", "ORCA"),
    ("lan", "node02", dict(dhcp=False), "WAIT", "DHCP"),
    ("auth", "node02", dict(authenticated=False), "WAIT", "AUTH"),
]


class Scenario(unittest.TestCase):
    def assess(self, node, edits, verdict, reason):
        with tempfile.TemporaryDirectory() as tmp:
            local, obs = (Path(tmp) / name for name in ("local.json", "facts.json"))
            local.write_text(json.dumps(inventory()))
            obs.write_text(json.dumps(observation(node) | edits))
            result = cli("simulate", "--node", node, "--local", str(local), "--facts", str(obs))
        # 다른 단언이 실패해도 노출된 출력을 예외 본문에 다시 쓰지 않는다.
        self.assertFalse("SYNTHETICSSD" in result.stdout + result.stderr, "식별값 노출")
        self.assertEqual(result.returncode, 3 if verdict == "STOP" else 0, result.stderr)
        packet = json.loads(result.stdout)
        self.assertEqual(packet["verdict"], verdict)
        self.assertFalse(packet["write_allowed"])
        self.assertTrue(packet["synthetic"])
        if reason:
            self.assertEqual(packet["reasons"][0], reason)
        return packet["reasons"]


class Matrix24(Scenario):
    pass


def scenario(node, edits, verdict, reason):
    def check(self):
        self.assess(node, edits, verdict, reason)
    return check


for name, node, edits, verdict, reason in CASES:
    setattr(Matrix24, f"test_{verdict}_{name}", scenario(node, edits, verdict, reason))


class MixedErrors(Scenario):
    def test_no_approval_always_stops_before_other_results(self):
        for name, node, edits, _, _ in CASES:
            with self.subTest(case=name):
                self.assess(node, edits | {"approval": None}, "STOP", "NO_APPROVAL")

    def test_boundaries_and_recovery(self):
        for patch, outcome, cause in [
            (dict(disks=[]), "STOP", "SSD"),
            (dict(disks=disk(bus="usb")), "STOP", "SSD"),
            (dict(disks=disk(bytes=2_000_398_934_015)), "STOP", "SSD"),
            (dict(disks=disk(model="wrong")), "STOP", "SSD"),
            (dict(cpu="wrong"), "STOP", "CPU"),
            (dict(approval=observation()["approval"] | dict(release="other")), "STOP", "NO_APPROVAL"),
            (dict(approval=observation("node01")["approval"]), "STOP", "NO_APPROVAL"),
            (dict(online=False, local_release="other"), "STOP", "LOCAL_INVALID"),
            (dict(remote_verified=False, local_verified=False), "STOP", "LOCAL_INVALID"),
            (dict(online=False, local_verified=False, gpu_count=0), "STOP", "LOCAL_INVALID"),
            (dict(dhcp=False, gpu_count=0, online=False), "WAIT", "DHCP"),
            (dict(ssh_present=False, gpu_count=0), "STOP", "SSH"),
            (dict(online=False, orca_cached=True), "LOCAL", "OFFLINE"),
            (dict(dhcp=True, authenticated=True), "NEXT", None),
        ]:
            with self.subTest(expected=cause):
                self.assess("node02", patch, outcome, cause)

    def test_remote_issues_survive_degraded_outcomes(self):
        failed = dict(remote_release="old", remote_verified=False)
        for edits, outcome, why in [(dict(gpu_count=0), "SSH_ONLY", "GPU_COUNT"),
                                    (dict(dhcp=False), "WAIT", "DHCP"),
                                    (dict(authenticated=False), "WAIT", "AUTH")]:
            reasons = self.assess("node02", failed | edits, outcome, why)
            self.assertEqual(reasons, [why, "REMOTE_VERSION", "REMOTE_SIGNATURE"])

    def test_orca_and_offline_reasons_together(self):
        reasons = self.assess("node02", dict(online=False, orca_cached=False), "SSH_ONLY", "ORCA")
        self.assertEqual(reasons, ["ORCA", "OFFLINE"])

    def test_orca_online_and_case_folded_disk_identity(self):
        self.assess("node02", dict(orca_cached=False), "NEXT", None)
        self.assess("node02", dict(disks=disk()+disk(serial="syntheticssd2")),
                    "STOP", "DUPLICATE_DEVICE")

    def test_wiring_order_never_overrides_denial(self):
        for steps in [[], ["single-16pin"], ["ac-off", "single-16pin"],
                      ["ac-off", "single-16pin", "single-post", "vendor-dual-16pin"],
                      ["ac-off", "single-16pin", "ac-off", "single-post", "vendor-dual-16pin"]]:
            self.assess("node01", dict(wiring=steps), "STOP", "WIRING")
        self.assess("node02", dict(wiring=[]), "STOP", "WIRING")
        self.assess("node01", dict(wiring=[], approval=None), "STOP", "NO_APPROVAL")

    def test_malformed_facts_fail_closed(self):
        for patch in [dict(approval=True), dict(nic=1), dict(key_present="yes"),
                      dict(gpu_count=True), dict(other=True), dict(disks=disk(blank=1))]:
            with self.subTest(fields=list(patch)), tempfile.TemporaryDirectory() as tmp:
                obs, local = Path(tmp) / "obs", Path(tmp) / "local"
                local.write_text(json.dumps(inventory()))
                obs.write_text(json.dumps(observation() | patch))
                result = cli("simulate", "--node", "node02", "--local", str(local), "--facts", str(obs))
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn("SCHEMA", result.stderr)
