"""실물 설치 진입점은 문맥과 콘솔 승인이 없으면 장치 핸들을 열지 않는다."""
import base64
import errno
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
from contextlib import redirect_stdout
from types import SimpleNamespace
import unittest
from unittest.mock import patch


class PhysicalRuntime(unittest.TestCase):
    @unittest.skipUnless(sys.platform=='linux','Linux namespace links and service state fixtures')
    def test_live_supply_boundary_requires_masks_and_an_isolated_running_snap_daemon(self):
        from bmkit import physicalruntime as runtime
        from bmkit.physicalboot import LIVE_PACKAGE_UNITS
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve();units=root/'etc/systemd/system';units.mkdir(parents=True)
            drop=units/'snapd.service.d';drop.mkdir()
            (drop/'10-bm-supply-offline.conf').write_text('[Service]\nPrivateNetwork=yes\n')
            for unit in LIVE_PACKAGE_UNITS:(units/unit).symlink_to('/dev/null')
            proc=root/'proc'
            for pid,identity in [('1','net:[100]'),('42','net:[200]')]:
                p=proc/pid/'ns';p.mkdir(parents=True);(p/'net').symlink_to(identity)
            def query(*args):
                if '--property=ActiveState' in args:return 'inactive'
                if '--property=PrivateNetwork' in args:return 'yes'
                if '--property=MainPID' in args:return '42'
                raise AssertionError(args)
            with patch.object(runtime,'command',side_effect=query):
                proof=runtime.live_supply_boundary(root,proc)
                self.assertTrue(proof['snapd_network_isolated'])
                (proc/'42/ns/net').unlink();(proc/'42/ns/net').symlink_to('net:[100]')
                with self.assertRaises(ValueError):runtime.live_supply_boundary(root,proc)
                (proc/'42/ns/net').unlink();(proc/'42/ns/net').symlink_to('net:[200]')
                (units/LIVE_PACKAGE_UNITS[0]).unlink()
                with self.assertRaises(ValueError):runtime.live_supply_boundary(root,proc)

    def test_installer_error_diagnostics_are_bounded_and_strip_credentials(self):
        from bmkit import physicalruntime as runtime
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);header='-----BEGIN '+'OPENSSH '+'PRIVATE KEY-----'
            end='-----END '+'OPENSSH '+'PRIVATE KEY-----'
            sensitive_line='='.join(('password','synthetic-hidden'))
            lines=['unrelated status']*2000+['ERROR storage matched no disk',sensitive_line,
                'ssh-ed25519 '+'A'*80,'SHA256:'+'B'*43,header,'synthetic-hidden-key-body',end,
                'RuntimeError invalid storage configuration']
            (root/'subiquity-server-debug.log').write_text('\n'.join(lines))
            capture=io.StringIO()
            with redirect_stdout(capture):runtime.installer_diagnostics(root)
            output=capture.getvalue()
            self.assertIn('storage matched no disk',output)
            self.assertIn('invalid storage configuration',output)
            for text in ('synthetic-hidden','ssh-ed25519','SHA256:',header,'unrelated status'):
                self.assertNotIn(text,output)
            self.assertLess(len(output),16384)

    def test_curtin_cause_is_not_hidden_by_repeated_frontend_errors(self):
        from bmkit import physicalruntime as runtime
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            (root/'subiquity-server-debug.log').write_text('\n'.join('ERROR frontend failure '+str(i) for i in range(80)))
            (root/'curtin-install.log').write_text('RuntimeError target read only\n')
            capture=io.StringIO()
            with redirect_stdout(capture):runtime.installer_diagnostics(root)
            self.assertIn('target read only',capture.getvalue())
    def test_key_allowlist_is_exact_pair_and_home_test_keys_are_rejected(self):
        from bmkit import physicalruntime as runtime
        alg=b'ssh-ed25519'
        pair=[]
        for role, byte in [('windows', 1), ('mac', 2)]:
            blob=struct.pack('>I',len(alg))+alg+struct.pack('>I',32)+bytes([byte])*32
            key=alg.decode()+' '+base64.b64encode(blob).decode()
            _,fp=runtime.public_key(key)
            pair.append(dict(role=role,public_key=key,fingerprint=fp))
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder); owner=root/'owner';home=root/'home';home.mkdir()
            owner.write_bytes(''.join(row['public_key']+'\n' for row in pair).encode())
            native_lstat=Path.lstat
            def root_owned(path, *args, **kwargs):
                info=native_lstat(path,*args,**kwargs)
                if path == owner:
                    return SimpleNamespace(st_mode=0o100644,st_uid=0,st_gid=0)
                return info
            with patch.object(Path,'lstat',root_owned):
                runtime.check_key_files(pair,owner,home)
                owner.write_bytes(owner.read_bytes()+(pair[0]['public_key']+'\n').encode())
                with self.assertRaises(ValueError):runtime.check_key_files(pair,owner,home)
                owner.write_bytes(''.join(row['public_key']+'\n' for row in pair).encode())
                (home/'.ssh').mkdir();(home/'.ssh/authorized_keys').write_text(pair[0]['public_key']+'\n')
                with self.assertRaises(ValueError):runtime.check_key_files(pair,owner,home)

    def test_ssh_policy_has_only_root_pair_file_and_no_alternate_key_sources(self):
        root=Path(__file__).resolve().parents[1]
        late=(root/'builder/physical-late.sh').read_text()
        first=(root/'builder/physical-firstboot.sh').read_text()
        self.assertIn("'AuthorizedKeysFile /etc/ssh/bm-node-owner/%u'",late)
        for line in ('AuthorizedKeysCommand none','TrustedUserCAKeys none','AllowAgentForwarding no'):
            self.assertIn(line,late)
            self.assertIn(line.lower(),first)
        self.assertNotIn('AuthorizedKeysFile .ssh/',late)
    def test_prelogin_check_refuses_an_existing_operator_terminal_session(self):
        from bmkit import physicalruntime as runtime
        with patch.object(runtime,"command",return_value="root tty1 synthetic\n"):
            runtime.check_prelogin("bluemango")
        with patch.object(runtime,"command",return_value="bluemango pts/0 synthetic\n"):
            with self.assertRaises(ValueError):runtime.check_prelogin("bluemango")

    @unittest.skipUnless(sys.platform == "linux", "Linux의 배타적 pending 파일을 검사한다")
    def test_pending_configuration_is_on_the_live_overlay_and_preserves_conflicts(self):
        from bmkit import physicalruntime as runtime
        with tempfile.TemporaryDirectory() as folder:
            live=Path(folder)/"autoinstall.yaml";live.write_bytes(b"original")
            with patch.object(runtime,"STATE",Path(folder)/"different-mount"):
                pending=runtime.configuration_pending(live,{"autoinstall":{"version":1}})
            self.assertEqual(pending.parent,live.parent)
            self.assertEqual(live.read_bytes(),b"original")
            self.assertEqual(pending.stat().st_dev,live.parent.stat().st_dev)
            with self.assertRaises(FileExistsError):
                runtime.configuration_pending(live,{"autoinstall":{"version":2}})
            self.assertEqual(json.loads(pending.read_text())["autoinstall"]["version"],1)
            pending.replace(live)
            self.assertEqual(json.loads(live.read_text())["autoinstall"]["version"],1)

    @unittest.skipUnless(sys.platform == "linux", "Linux overlay의 관측된 장치 번호 차이를 재현한다")
    def test_overlay_file_device_difference_does_not_block_same_parent_atomic_rename(self):
        from bmkit import physicalruntime as runtime
        with tempfile.TemporaryDirectory() as folder:
            live=Path(folder)/'autoinstall.yaml';live.write_bytes(b'original')
            candidate=live.with_name('autoinstall.bm-physical.pending');native=Path.stat
            def overlay_stat(path,*args,**kwargs):
                info=native(path,*args,**kwargs)
                if path==candidate:
                    values=list(info);values[2]=native(live.parent).st_dev+1
                    return os.stat_result(values)
                return info
            with patch.object(Path,'stat',overlay_stat):
                pending=runtime.configuration_pending(live,{'new':'verified'})
            self.assertEqual(pending.parent,live.parent)
            self.assertEqual(live.read_bytes(),b'original')
            pending.replace(live)
            self.assertEqual(json.loads(live.read_text()),{'new':'verified'})

    def test_failure_codes_keep_errno_but_never_print_private_paths(self):
        from bmkit import physicalruntime as runtime
        self.assertEqual(runtime.failure_code(OSError(errno.EXDEV,"synthetic private path")),"INSTALL_OSERROR_18")
        self.assertEqual(runtime.failure_code(ValueError("INSTALL_KEY")),"INSTALL_KEY")
        self.assertEqual(runtime.failure_code(ValueError("synthetic private input")),"INSTALL_CHECK")

    @unittest.skipUnless(sys.platform == "linux", "실제 Linux PTY 의미를 검사한다")
    def test_f10_screen_supports_a_nonseekable_tty_without_command_prompts(self):
        import pty
        import tty
        from bmkit import physicalui as ui
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        tty.setraw(slave)
        with os.fdopen(os.dup(slave),'w',buffering=1) as output:
            ui.render({'phase':'READY','node':'node01','hostname':'bm-node01',
                       'manager_keys_verified':True},output)
        screen=os.read(master,4096)
        self.assertIn(b'F10: INSTALL',screen)
        self.assertIn(b'Windows + Mac public keys: VERIFIED (2)',screen)
        self.assertNotIn(b'BM_SETUP_NODE',screen)
        self.assertNotIn(b'BM_SETUP_FINGERPRINT',screen)

    def test_root_disk_binding_uses_identity_after_namespace_changes(self):
        from bmkit import physicalruntime as runtime
        record = {"target": "SYNTHETIC_FULL", "inventory": {"disks": [{"bytes": 32*1024**3}]}}
        rows = {"blockdevices": [{"name": "nvme3n2", "type": "disk", "size": 32*1024**3,
                                 "children": [{"name": "nvme3n2p2", "type": "part"}]}]}
        with (patch.object(runtime, "command", return_value=json.dumps(rows)),
              patch.object(runtime.os, "stat", side_effect=[SimpleNamespace(st_dev=258), SimpleNamespace(st_rdev=258)]),
              patch.object(runtime, "properties", return_value={"ID_SERIAL": "SYNTHETIC_FULL"})):
            runtime.root_identity(record)
        with (patch.object(runtime, "command", return_value=json.dumps(rows)),
              patch.object(runtime.os, "stat", side_effect=[SimpleNamespace(st_dev=258), SimpleNamespace(st_rdev=258)]),
              patch.object(runtime, "properties", return_value={"ID_SERIAL": "OTHER"})):
            with self.assertRaises(ValueError):
                runtime.root_identity(record)

    def test_non_live_context_never_opens_a_device(self):
        from bmkit import physicalruntime as runtime
        with patch.object(sys, "platform", "win32"), patch.object(runtime.os, "open") as opened:
            with self.assertRaises(ValueError):
                runtime.early()
            opened.assert_not_called()

    def test_missing_key_or_fingerprint_never_opens_a_device(self):
        from bmkit import physicalruntime as runtime
        alg = b"ssh-ed25519"
        blob = struct.pack(">I", len(alg)) + alg + struct.pack(">I", 32) + bytes(range(32))
        key = alg.decode() + " " + base64.b64encode(blob).decode()
        second = alg.decode() + " " + base64.b64encode(blob[:-32] + bytes(reversed(range(32)))).decode()
        pair = [dict(role=role,public_key=value,fingerprint=runtime.public_key(value)[1])
                for role,value in [('windows',key),('mac',second)]]
        class Console:
            def __init__(self, text):
                self.input = io.StringIO(text)
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def write(self, value):
                return len(value)
            def flush(self):
                pass
            def readline(self, size):
                return self.input.readline(size)
        for text in ("\n", "NODE node02\n\n", "NODE node02\nwrong fingerprint\n",
                     "NODE node02\n"+pair[0]['fingerprint']+"\nwrong second fingerprint\n",
                     "NODE node02\n"+pair[1]['fingerprint']+"\n"+pair[0]['fingerprint']+"\n"):
            with self.subTest(input_kind="empty" if text == "\n" else "mismatch"), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                cd, session = root / "cd", root / "session"
                cd.mkdir()
                session.mkdir()
                from bmkit.physicalprepare import config as media_config
                packet = media_config('node02')
                (cd / "autoinstall.yaml").write_text(json.dumps(packet))
                live = root / "autoinstall.yaml"
                live.write_bytes((cd / "autoinstall.yaml").read_bytes())
                (session / "nonce").write_text("12345678-1234-4234-8234-123456789abc")
                observed = {"node": "node02", "release": "noble-r9700-v1", "board": "SYNTHETIC",
                            "cpu": "SYNTHETIC", "disks": [{"name": "nvme0n1", "model": "SYNTHETIC",
                            "serial": "SYNTHETIC_ID", "short": "SYNTHETIC", "bytes": 32*1024**3}]}
                with (patch.object(runtime, "STATE", root / "state"), patch.object(runtime, "CD", cd),
                      patch.object(runtime, "SESSION", session), patch.object(runtime, "LIVE", live),
                      patch.object(runtime, "context", return_value=({"KIND": "emulation-install", "NODE": "node02"}, {'managers':pair})),
                      patch.object(runtime, "live_supply_boundary", return_value={'snapd_network_isolated':True}),
                      patch.object(runtime, "observe", return_value=observed),
                      patch.object(runtime, "_controller", return_value=(root, root / "serial")),
                      patch("builtins.open", return_value=Console(text)),
                      patch.object(runtime.os, "open") as opened):
                    with self.assertRaises(ValueError):
                        runtime.early()
                    opened.assert_not_called()
                self.assertEqual(live.read_bytes(), (cd / "autoinstall.yaml").read_bytes())
                self.assertFalse((root / "state/consumed.json").exists())


if __name__ == "__main__":
    unittest.main()
