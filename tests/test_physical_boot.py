"""설치기 이전 보호를 실제 라이브 환경으로 넘기는 경계 시험."""
import hashlib
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch


class PhysicalBoot(unittest.TestCase):
    def test_live_only_package_downloaders_are_blocked_before_pid_one(self):
        from bmkit.physicalboot import HANDOFF
        for unit in ('apt-daily.service','apt-daily-upgrade.service','apt-daily.timer',
                     'apt-daily-upgrade.timer','unattended-upgrades.service',
                     'packagekit.service','fwupd.service','fwupd-refresh.service','fwupd-refresh.timer'):
            self.assertIn(unit,HANDOFF)
        self.assertIn('/root/etc/systemd/system/snapd.service.d',HANDOFF)
        self.assertIn('PrivateNetwork=yes',HANDOFF)
        self.assertNotIn('/target/',HANDOFF)

    @unittest.skipUnless(sys.platform=='linux','Linux sh와 sysfs 모양의 격리 파일만 사용한다')
    def test_controller_serial_padding_matches_python_inventory_without_accepting_different_serial(self):
        from bmkit.physicalboot import ALLOWED
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);run=root/'run';etc=root/'etc';devices=root/'devices';block=root/'class';target=devices/'nvme0n1'
            for p in (run,etc,block,target):p.mkdir(parents=True,exist_ok=True)
            (block/'nvme0n1').symlink_to(target,target_is_directory=True)
            (target/'size').write_text('131072\n');(etc/'nonce').write_text('synthetic-nonce\n')
            values={'ALLOW_MANIFEST':'a'*64,'ALLOW_NONCE':'synthetic-nonce','ALLOWED_PATH':str(target),'CONTROLLER_SERIAL_PATH':str(devices/'serial'),'ALLOWED_SHORT':'SYNTHETIC_FULL_NVME','ALLOWED_SECTORS':'131072'}
            (run/'allow.env').write_text(''.join(k+'='+shlex.quote(v)+'\n' for k,v in values.items()))
            script=ALLOWED.replace('/run/bm-physical',str(run)).replace('/etc/bm-physical',str(etc)).replace('/sys/class/block',str(block))
            script='MODE=locked-install\nMANIFEST_SHA256='+('a'*64)+'\n'+script+'\nallowed_device /dev/nvme0n1\n'
            for raw,expected in [('SYNTHETIC_FULL_NVME \n',0),('SYNTHETIC_FULL_NVME\n',0),('OTHER_SERIAL \n',1),('SYNTHETIC_FULL_ NVME\n',1)]:
                (devices/'serial').write_text(raw)
                result=subprocess.run(['sh','-c',script],capture_output=True)
                self.assertEqual(result.returncode,expected)
    def setUp(self):
        from bmkit import physicalboot
        self.api = physicalboot
        self.init = (b"#!/bin/sh\nrun_scripts /scripts/init-top\n"
                     b"run_scripts /scripts/init-premount\nmountroot\n")
        self.casper = (b"#!/bin/sh\n# don't start autodetection before timeout has expired\n"
                       b"if do_interactive_netmount ; then\n:; fi\n")

    def test_original_casper_only_and_no_fallback_scanning_or_network(self):
        with self.assertRaises(ValueError):
            self.api.patch_casper(self.casper)
        with patch.object(self.api, "CASPER", hashlib.sha256(self.casper).hexdigest()):
            changed = self.api.patch_casper(self.casper)
        self.assertLess(changed.index(b"return 1"), changed.index(b"# don't start autodetection"))
        self.assertNotIn(b"if do_interactive_netmount ; then", changed)

    def test_locked_runtime_checks_payload_before_casper_and_keeps_no_grant_readonly(self):
        script = self.api.runtime()
        self.assertIn("PAYLOAD_LIST_SHA", script)
        self.assertIn("CASPER_LIST_SHA", script)
        self.assertIn("--check --status", script)
        self.assertIn("LIVEMEDIA_TIMEOUT=60", script)
        self.assertIn("/etc/bm-physical/config", script)
        self.assertNotIn("--setrw", script)
        self.assertIn("ALLOWED_SHORT", script)
        self.assertIn("ALLOWED_SECTORS", script)
        self.assertIn("CONTROLLER_SERIAL_PATH", script)
        self.assertNotIn("autoinstall|persistent|", script)
        self.assertIn('test "$MODE" = locked-install || stop STOP_ARGS', script)
        self.assertIn('BDEV=/usr/sbin/blockdev', script)
        self.assertIn('"$BDEV" --setro', script)
        self.assertIn('for prefix in serial-getty getty; do', script)
        self.assertIn('unit="${prefix}@${terminal}.service"', script)
        self.assertIn('test "$prefix" = getty || terminal=ttyS0', script)
        self.assertIn('ln -s /dev/null', script)
        self.assertNotIn('| head ', script)

    def test_live_handoff_is_in_ram_after_mountroot_and_before_switchroot(self):
        changed = self.api.patch_init(self.init)
        self.assertLess(changed.index(b"mountroot\n"), changed.index(b"bm-physical-ro handoff"))
        self.assertIn(b'. /conf/param.conf', changed)
        self.assertEqual(changed.count(b"bm-physical-ro handoff"), 1)
        with self.assertRaises(ValueError):
            self.api.patch_init(changed)

    def test_qemu_diagnostics_keep_physical_console_and_all_readonly_checks(self):
        from bmkit.physicalprepare import config
        script=self.api.runtime()
        self.assertIn('bm_console=/dev/console',script)
        self.assertIn('= QEMU ] && bm_console=/dev/ttyS0',script)
        self.assertIn('echo "BM_PHYSICAL_$1" >"$bm_console"',script)
        self.assertIn('QEMU',str(config('node02')['autoinstall']['early-commands']))
        self.assertIn('readonly_device',script)
        self.assertIn('STOP_EXTRA_DISK',script)
        self.assertIn('STOP_EXISTING_DATA',script)


if __name__ == "__main__":
    unittest.main()
