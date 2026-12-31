"""실물 증거로 승격하지 않는 합성 점검. 인증·장치에 접근하지 않는다."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Field(unittest.TestCase):
    def setUp(self):
        from bmkit import field
        self.tool = field
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name).resolve()
        self.records = {}
        for i, key in enumerate(("m5", "m6-single", "m6-dual")):
            self.populate(key, i)

    def populate(self, stage, i):
        folder = self.folder / stage
        folder.mkdir()
        day = f"2026-12-{i+1:02d}T"

        def at(time):
            return day + time + "+09:00"

        row = self.tool.form(stage)
        row.update(source="synthetic", commit="b"*40, node_sha256=digest(row["node"]),
                   disk_sha256=digest("disk" + row["node"]), torch="2.15.0+fixture",
                   comfy="d"*40, hip="7.17.0", nic="10ec:8125", link_mbps=1000,
                   host_sha256=digest("host" + row["node"]), wiring_sha256=digest(stage))
        row["checks"] = dict.fromkeys(row["checks"], True)
        proof = stage.encode()
        (folder / "wiring.proof").write_bytes(proof)
        row["wiring_bytes"] = len(proof)
        for n, boot in enumerate(row["boots"]):
            for key in ("booted", "network", "ssh"):
                self.assertIsNone(boot[key])
        row["wiring_kst"] = [at("00:00:00"), at("00:00:01")]
        if stage == "m6-dual":
            single = self.records["m6-single"]
            row["wiring_kst"] = [*single["wiring_kst"], "2026-12-02T00:00:02+09:00",
                                  *row["wiring_kst"]]
        for n, boot in enumerate(row["boots"]):
            boot.update(booted=at(f"0{n}:01:00"), network=at(f"0{n}:02:00"),
                        ssh=at(f"0{n}:07:00"), host_sha256=row["host_sha256"],
                        fresh_session=True, nvme_boot=True)
        for n, gpu in enumerate(row["gpus"]):
            sample = stage + gpu["worker"]
            (folder / (gpu["worker"] + ".sample")).write_bytes(sample.encode())
            gpu.update(device_sha256=digest(gpu["worker"]), pci=f"0000:0{n+1}:00.0",
                       matrix=True, remote=True, start=at(f"03:00:0{n}"), end=at("03:00:04"),
                       sample_bytes=len(sample), sample_sha256=digest(sample),
                       max_celsius=73, max_watts=239, limits_ok=True)
        if stage == "m6-dual":
            row["archive"].update(approval_sha256=digest("approval"), uuid_sha256=digest("uuid"),
                                  mounted_by_uuid=True, no_root_fallback=True)
        self.records[stage] = row
        self.save(stage)

    def save(self, stage):
        (self.folder / stage / "evidence.json").write_text(json.dumps(self.records[stage]))

    def check(self, name, expected="FAIL"):
        self.save(name)
        out, status = self.tool.inspect(self.folder, "m6-dual")
        self.assertEqual(out["evidence"][name]["status"], expected, out)
        self.assertEqual(status, 1 if expected == "FAIL" else 3)
        self.assertFalse(out["power_allowed"] or out["write_allowed"] or out["physical_activation"])
        return out

    def test_complete_observations_never_authorize_writes_or_promote(self):
        for source in ("synthetic", "vm", "physical-observation"):
            for stage in self.records:
                self.records[stage]["source"] = source
                self.save(stage)
            before = {p: p.stat().st_mtime_ns for p in self.folder.rglob("*")}
            out = self.check("m6-dual", "PASS")
            self.assertEqual(out["status"], "BLOCKED")
            self.assertEqual(out["evidence"]["m5"]["max_seconds"], 300)
            for p, mtime in before.items():
                if p != self.folder / "m6-dual" / "evidence.json":
                    self.assertEqual(p.stat().st_mtime_ns, mtime)

    def test_blank_template_has_no_pretended_boot_or_wiring_results(self):
        template = self.tool.form("m6-dual")
        self.assertEqual(template["wiring"], ["ac-off", "single-16pin", "single-post",
                                              "ac-off", "vendor-dual-16pin"])
        self.assertTrue(all(v is None for v in template["checks"].values()))
        self.assertIsNone(template["archive"]["approval_sha256"])
        self.assertEqual([g["width"] for g in template["gpus"]], [8, 8])
        self.assertEqual(self.tool.form("m6-single")["wiring"], ["ac-off", "single-16pin"])
        self.assertEqual(self.tool.form("m5")["gpus"][0]["width"], 16)
        self.records["m6-dual"] = template
        self.check("m6-dual")

    def test_incomplete_predecessor_leaves_later_stages_unread(self):
        (self.folder / "m5" / "evidence.json").unlink()
        out, status = self.tool.inspect(self.folder, "m6-dual")
        self.assertEqual(status, 3)
        self.assertEqual([r["status"] for r in out["evidence"].values()],
                         ["BLOCKED", "NOT_RUN", "NOT_RUN"])

    def test_last_reconnect_at_301_seconds_or_two_attempts_is_insufficient(self):
        boots = self.records["m5"]["boots"]
        boots[2]["ssh"] = "2026-12-01T02:07:01+09:00"
        self.assertEqual(self.check("m5")["evidence"]["m6-single"]["status"], "NOT_RUN")
        boots.pop()
        self.check("m5")

    def test_repeated_windows_clock_errors_and_session_reuse(self):
        boots = self.records["m5"]["boots"]
        for key, value in (("network", "2026-12-01T02:06:59Z"),
                           ("network", "2026-12-01T02:08:00+09:00"),
                           ("booted", "2026-12-01T00:59:59+09:00"),
                           ("fresh_session", 1), ("nvme_boot", False),
                           ("host_sha256", digest("other"))):
            with self.subTest(key=key):
                old, boots[2][key] = boots[2][key], value
                self.check("m5")
                boots[2][key] = old
        boots[2] = boots[1]
        self.check("m5")

    def test_mixed_evidence_and_wrong_versions_are_not_comparable(self):
        second = self.records["m6-single"]
        for key, value in (("source", "physical-observation"), ("torch", "2.1.0"),
                           ("host_sha256", self.records["m5"]["host_sha256"]),
                           ("disk_sha256", self.records["m5"]["disk_sha256"]),
                           ("commit", "a"*40), ("release", "later"), ("kernel", "8"),
                           ("hip", "unknown"), ("link_mbps", True), ("link_mbps", 10000),
                           ("lock_sha256", "b"*64), ("nic", "missing"), ("extra", False)):
            with self.subTest(key=key):
                old, second[key] = second.get(key), value
                self.check("m6-single")
                second[key] = old

    def test_empty_or_unconfirmed_prerequisite_is_not_a_pass(self):
        for stage, row in self.records.items():
            for key in row["checks"]:
                with self.subTest(stage=stage, key=key):
                    row["checks"][key] = False
                    self.check(stage)
                    row["checks"][key] = True
            self.save(stage)

    def test_reordered_power_steps_rejected(self):
        self.records["m6-dual"]["wiring"].reverse()
        self.check("m6-dual")

    def test_dual_requires_same_first_card_distinct_second_and_concurrent_samples(self):
        first, second = self.records["m6-dual"]["gpus"]
        for key, value in (("pci", first["pci"]), ("device_sha256", first["device_sha256"]),
                           ("worker", first["worker"]), ("width", 16), ("target", "gfx0000"),
                           ("start", first["end"]), ("matrix", 1), ("limits_ok", False),
                           ("remote", False), ("max_watts", 0), ("max_celsius", None)):
            with self.subTest(key=key):
                old, second[key] = second[key], value
                self.check("m6-dual")
                second[key] = old
        first["device_sha256"] = digest("not-the-same")
        self.check("m6-dual")

    def test_mismatched_hdd_or_root_fallback_is_rejected(self):
        dual = self.records["m6-dual"]
        for key, value in (("no_root_fallback", False), ("approval_sha256", None),
                           ("mounted_by_uuid", False), ("uuid_sha256", "?")):
            old, dual["archive"][key] = dual["archive"][key], value
            self.check("m6-dual")
            dual["archive"][key] = old
        dual["boots"][-1]["attached"] = True
        self.check("m6-dual")

    def test_corrupt_missing_or_linked_sample_bytes(self):
        file = self.folder / "m5" / "w03.sample"
        alt = file.with_suffix(".other")
        file.rename(alt)
        self.check("m5")
        file.symlink_to(alt)
        self.check("m5")
        file.unlink()
        os.link(alt, file)
        self.check("m5")
        file.unlink()
        file.write_bytes(b"x" * alt.stat().st_size)
        self.check("m5")

    def test_cli_private_values_and_unknown_options_are_redacted(self):
        marker = "private-synthetic-bad-input"
        path = self.folder / "m5" / "evidence.json"
        path.write_text('{"bad":"' + marker + '","bad":true}')
        for args, code in ((["inspect", "--stage", "m5", "--folder", str(self.folder)], 1),
                           (["form", "--stage", marker], 2),
                           (["inspect", "--folder", ".", "--stage", "m5"], 2)):
            result = subprocess.run([sys.executable, "-B", "-m", "bmkit.field", *args],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, code)
            self.assertNotIn(marker, result.stdout + result.stderr)
            self.assertNotIn(str(self.folder), result.stdout + result.stderr)

    def test_hardware_transcript_is_not_replaced_by_a_digest_label(self):
        folder = self.folder / "m6-dual"
        (folder / "wiring.proof").write_bytes(b"changed")
        self.check("m6-dual")

    def test_dual_reuses_completed_single_stage_and_orders_final_inspection(self):
        row = self.records["m6-dual"]
        row["wiring_kst"] = ["2026-12-03T04:00:00+09:00"] * 5
        self.check("m6-dual")
        row["wiring_kst"] = [f"2026-12-02T23:00:0{i}+09:00" for i in range(5)]
        self.check("m6-dual")

    def test_identical_role_claims_do_not_allow_unrelated_hip_version(self):
        self.records["m5"]["hip"] = "3.7.1"
        self.check("m5")
