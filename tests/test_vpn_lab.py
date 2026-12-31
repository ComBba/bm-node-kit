"""합성 입력과 CLI 인수만 확인한다. CI에서 Docker나 VPN을 실행하지 않는다."""

import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bmkit.validation import Invalid


class VpnLab(unittest.TestCase):
    def setUp(self):
        from bmkit import vpnlab
        self.module = vpnlab

    def test_only_a_pinned_package_stream_enters_a_read_only_isolated_container(self):
        from bmkit.offline import container, run_isolated
        command = container(None, "pinned")
        for flag in ("--network=none", "--pull=never", "--platform=linux/amd64", "--read-only",
                     "--user=65534:65534", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                     "--tmpfs", "-i"):
            self.assertIn(flag, command)
        for forbidden in ("--privileged", "--mount", "--volume", "--publish", "--device"):
            self.assertNotIn(forbidden, command)
        with patch("bmkit.offline.subprocess.run") as launch, \
             patch("bmkit.offline.reservation") as reserve:
            with self.assertRaises(Invalid):
                run_isolated(None, "pinned", ["bash"])
            reserve.assert_not_called()
            launch.assert_not_called()

    def test_wrong_version_or_modified_bytes_cannot_launch_docker(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(self.module, "run_isolated") as start:
            root = Path(tmp).resolve()
            source = root / self.module.PACKAGE
            source.parent.mkdir(parents=True)
            source.write_bytes(b"unverified")
            for version in ("noble-r9700-v1", "latest"):
                with self.assertRaises(Invalid):
                    self.module.run(root, version)
            start.assert_not_called()

    def test_probe_only_restarts_its_own_child_without_registration(self):
        text = self.module.PROBE
        for flag in ("--tun=userspace-networking", "--state=mem:", "--no-logs-no-support",
                     "--socket=", "NeedsLogin", "sha256sum", "status --json", 'kill -TERM "$child"'):
            self.assertIn(flag, text)
        for forbidden in ("tailscale up", " login", " logout", " reset", "--auth", "sudo ",
                          "systemctl", "killall", "pkill", "tailscale serve", "tailscale funnel"):
            self.assertNotIn(forbidden, text)

    def test_partial_output_wrong_order_and_repeated_success_are_rejected(self):
        data = b"fixture"
        digest = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(self.module, "release_spec",
                          return_value=({self.module.PACKAGE: (len(data), digest)}, "base")):
            root = Path(tmp).resolve()
            file = root / self.module.PACKAGE
            file.parent.mkdir(parents=True)
            file.write_bytes(data)
            proof = b"READY\nSTOPPED\nRECOVERED\n"
            def action(folder, image, args, *, stdin, stdout, timeout):
                self.assertIsNone(folder)
                self.assertEqual(stdin.read(), data)
                self.assertEqual(image, "base")
                self.assertIn(digest, args)
                self.assertLessEqual(timeout, 300)
                stdout.write(value)
            for value in (b"", b"STOPPED\nREADY\nRECOVERED\n", proof*2, proof + b"unknown"):
                with self.subTest(output=len(value)), \
                     patch.object(self.module, "run_isolated", side_effect=action), \
                     self.assertRaises(Invalid):
                    self.module.run(root, "noble-r9700-v1")
            value = proof
            with patch.object(self.module, "run_isolated", side_effect=action):
                report = self.module.run(root, "noble-r9700-v1")
                self.assertEqual(report["restart"], "PASS")
                self.assertEqual(report["registration"], "BLOCKED")
                self.assertFalse(report["physical"])

    def test_disabled_tunnel_interfaces_are_inert_but_any_route_or_active_peer_stops(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            links = root / "sys/class/net"
            counters = root / "proc/net"
            counters.mkdir(parents=True)
            for name, value in (("lo", "0x9"), ("tunnel", "0x80"), ("aux", "0x1002")):
                (links / name).mkdir(parents=True)
                (links / name / "flags").write_text(value + "\n")
            (links / "bonding_masters").touch()
            (counters / "route").write_text("Iface Destination\n")
            (counters / "ipv6_route").write_text("destination lo\n")
            test = self.module.NO_NETWORK.replace("/sys/class/net", str(links)).replace(
                "/proc/net", str(counters))
            self.assertIn(self.module.NO_NETWORK, self.module.PROBE)
            def run():
                return subprocess.run(["bash", "-ec", test], capture_output=True).returncode
            self.assertEqual(run(), 0)
            for path, bad in ((links/"aux/flags", "0x1003"), (links/"lo/flags", "0x0"),
                              (links/"tunnel/flags", "unknown"),
                              (counters/"route", "Iface Destination\ntunnel route\n"),
                              (counters/"ipv6_route", "destination aux\n")):
                with self.subTest(field=path.name):
                    original = path.read_bytes()
                    path.write_text(bad)
                    self.assertNotEqual(run(), 0)
                    path.write_bytes(original)

    def test_restart_success_with_registration_blocked_has_exit_three(self):
        import io
        import json
        import sys
        report = {"release": "noble-r9700-v1", "restart": "PASS",
                  "registration": "BLOCKED", "physical": False}
        args = ["vpnlab", "--lab", "--cache", "synthetic", "--release", report["release"]]
        with patch.object(sys, "argv", args), patch.object(self.module, "run", return_value=report), \
             patch.object(sys, "stdout", new_callable=io.StringIO) as out:
            self.assertEqual(self.module.main(), 3)
            self.assertEqual(json.loads(out.getvalue()), report)
