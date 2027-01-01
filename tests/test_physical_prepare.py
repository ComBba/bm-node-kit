"""실제 설치 파일을 포함하는 별도 빌더의 기본 무허가와 호기별 입력 시험."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


class PhysicalPrepare(unittest.TestCase):
    @unittest.skipUnless(sys.platform=='linux','ISO 파일 소유권의 실제 xorriso 대조')
    def test_signed_policy_files_in_media_require_root_ownership(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);source=root/'source';(source/'bm').mkdir(parents=True)
            for name in ('install-policy.json','install-policy.json.sig','install-allowed-signers'):
                (source/'bm'/name).write_text('SYNTHETIC_POLICY_METADATA_ONLY\n')
            for uid in ('12345','0'):
                image=root/(uid+'.iso')
                subprocess.run(['xorriso','-as','mkisofs','-R','-uid',uid,'-gid',uid,
                                '-o',str(image),str(source)],check=True,capture_output=True)
                if uid=='0':
                    self.assertEqual(self.api.media_metadata(image)['uid'],0)
                else:
                    with self.assertRaises(ValueError):self.api.media_metadata(image)

    @unittest.skipUnless(sys.platform=='linux','Linux system Python and isolated PATH fixture')
    def test_late_and_error_commands_cannot_select_the_snap_python_from_path(self):
        from bmkit.physicalprepare import config
        commands=[]
        project=Path(__file__).resolve().parent.parent
        for name in ('physical-late.sh','physical-firstboot.sh'):
            for line in (project/'builder'/name).read_text().splitlines():
                if re.match(r'\s*(?:/usr/bin/)?python3 -IB ',line):commands.append(shlex.split(line)[0])
        commands+=re.findall(r'(?<![\w/])((?:/usr/bin/)?python3) -IB /cdrom/bm/entry.py',
                             str(config('node02')['autoinstall']['error-commands']))
        self.assertGreaterEqual(len(commands),10)
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);fake=root/'python3';fake.write_text('#!/bin/sh\necho WRONG_SNAP_RUNTIME\nexit 97\n');fake.chmod(0o755)
            probe=root/'probe.py';probe.write_text('import hashlib,sys\nassert sys.version_info>=(3,11) and hasattr(hashlib,"file_digest")\nprint("OS_RUNTIME_SELECTED")\n')
            for interpreter in commands:
                result=subprocess.run([interpreter,'-IB',str(probe)],capture_output=True,text=True,
                                      env=dict(os.environ,PATH=str(root)+':'+os.environ['PATH']))
                self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                self.assertIn('OS_RUNTIME_SELECTED',result.stdout)

    def test_live_install_has_no_remote_mirror_candidates_and_keeps_target_dhcp(self):
        from bmkit.physicalprepare import config
        for node in ('node01','node02'):
            value=config(node)['autoinstall']
            self.assertEqual(value['apt']['mirror-selection']['primary'],[])
            self.assertEqual(value['apt']['fallback'],'offline-install')
            self.assertTrue(value['network']['ethernets']['wired']['dhcp4'])
            self.assertNotIn('updates',value)

    def setUp(self):
        from bmkit import physicalprepare
        self.api = physicalprepare

    def test_complete_config_is_deferred_and_contains_no_lab_identity_or_key(self):
        for node in ("node01", "node02"):
            cfg = self.api.config(node)["autoinstall"]
            self.assertEqual(cfg["identity"]["hostname"], "bm-" + node)
            self.assertEqual(cfg["identity"]["username"], "bluemango")
            self.assertEqual(cfg["identity"]["password"], "!")
            self.assertEqual(cfg["source"]["id"], "ubuntu-desktop-minimal")
            self.assertFalse(cfg["refresh-installer"]["update"])
            self.assertEqual(cfg["storage"]["config"][0]["match"], {"serial": "BM-PHYSICAL-NO-TARGET"})
            self.assertIn("early", str(cfg["early-commands"]))
            self.assertIn("exec >/dev/console 2>&1", str(cfg["early-commands"]))
            self.assertIn("physical-late.sh", str(cfg["late-commands"]))
            self.assertIn('diagnostics',str(cfg['error-commands']))
            self.assertIn('/dev/ttyS0',str(cfg['error-commands']))
            self.assertNotIn("bmlab", str(cfg))
            self.assertNotIn("virtio", str(cfg))

    def test_kernel_arguments_have_no_casper_fallback_or_insecure_switch(self):
        text = self.api.grub("node02", "physical-install")
        self.assertIn("bm.physical=1", text)
        self.assertIn("autoinstall", text)
        self.assertIn("nopersistent noresume raid=noautodetect", text)
        self.assertNotIn("live-media=/dev/sr0", text)
        self.assertNotIn("bm.proof", text)
        self.assertNotIn("insecure", text)
        self.assertIn("console=ttyS0,115200n8 console=tty1", text)
        self.assertIn("console=tty1 console=ttyS0,115200n8", self.api.grub("node02", "emulation-install"))
        with self.assertRaises(ValueError):
            self.api.grub("node03", "physical-install")

    def test_md5_compatibility_has_only_one_updated_record_per_changed_path(self):
        old = "0"*32 + "  ./casper/initrd\n" + "1"*32 + "  ./keep\n"
        result = self.api.md5_listing(old, {"casper/initrd": b"new", "bm/data": b"data"})
        lines = result.splitlines()
        self.assertEqual(len([line for line in lines if line.endswith(" ./casper/initrd")]), 1)
        self.assertIn("1"*32 + "  ./keep", lines)
        self.assertIn(hashlib.md5(b"new", usedforsecurity=False).hexdigest() + "  ./casper/initrd", lines)

    def test_iso_maps_only_overlay_files_and_keeps_original_casper_tree(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ("casper/initrd", "boot/grub/grub.cfg", "bm/item"):
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"synthetic")
            args = self.api.mapping(root)
            self.assertEqual(args.count("-map"), 3)
            self.assertIn("/casper/initrd", args)
            self.assertNotIn("/casper", args)
            self.assertNotIn("/boot", args)
            with patch.object(Path, "is_symlink", return_value=True), self.assertRaises(ValueError):
                self.api.mapping(root)

    def test_overlay_receipt_cannot_exchange_kind_or_skip_payload_integrity(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "bm").mkdir()
            record = {"kind": "emulation-install", "node": "node02", "release": "noble-r9700-v1", "files": {}}
            (root / "bm/manifest.json").write_text(json.dumps(record))
            receipt = {"kind": "physical-install", "node": "node02", "release": "noble-r9700-v1"}
            with self.assertRaises(ValueError):
                self.api.check_overlay(root, receipt)
            receipt["kind"] = "emulation-install"
            with self.assertRaises(ValueError):
                self.api.check_overlay(root, receipt)


if __name__ == "__main__":
    unittest.main()
