"""암호는 함수 입력으로 받지 않고 로컬 VT의 표준 Ubuntu 도구만 사용한다."""
import os
import json
from pathlib import Path
import stat
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


class LocalAccount(unittest.TestCase):
    @unittest.skipUnless(sys.platform=='linux','Linux virtual console allocation')
    def test_password_console_excludes_one_active_and_occupied(self):
        from bmkit import localaccount as a
        import fcntl
        with patch.object(a.os,'geteuid',return_value=0),patch.object(a.os,'open',return_value=9), \
             patch.object(a.os,'fstat',return_value=SimpleNamespace(st_mode=stat.S_IFCHR,st_rdev=os.makedev(4,0))), \
             patch.object(a.os,'close') as close,patch.object(fcntl,'ioctl',return_value=struct.pack('HHH',2,0,0b110)), \
             patch.object(a.subprocess,'run',return_value=SimpleNamespace(returncode=0)) as native:
            a.launch_password()
            self.assertEqual(native.call_args.args[0],['/usr/bin/openvt','--console','3','--switch','--wait','--',
                '/usr/bin/python3','-IB','/opt/bm/entry.py','local-account-setup'])
            self.assertEqual(native.call_args.kwargs['stdin'],a.subprocess.DEVNULL)
            close.assert_called_once_with(9)

    @unittest.skipUnless(sys.platform=='linux','Linux virtual console allocation')
    def test_password_console_never_forces_an_occupied_or_unknown_console(self):
        from bmkit import localaccount as a
        import fcntl
        with patch.object(a.os,'geteuid',return_value=0),patch.object(a.os,'open',return_value=9), \
             patch.object(a.os,'fstat',return_value=SimpleNamespace(st_mode=stat.S_IFCHR,st_rdev=os.makedev(4,0))), \
             patch.object(a.os,'close'),patch.object(fcntl,'ioctl',return_value=struct.pack('HHH',2,0,0xfffe)), \
             patch.object(a.subprocess,'run') as native:
            with self.assertRaisesRegex(ValueError,'INSTALL_LOCAL_VT_UNAVAILABLE'):a.launch_password()
            native.assert_not_called()

    @unittest.skipUnless(sys.platform=='linux','Linux virtual console allocation')
    def test_password_console_preserves_native_failure(self):
        from bmkit import localaccount as a
        import fcntl
        with patch.object(a.os,'geteuid',return_value=0),patch.object(a.os,'open',return_value=9), \
             patch.object(a.os,'fstat',return_value=SimpleNamespace(st_mode=stat.S_IFCHR,st_rdev=os.makedev(4,0))), \
             patch.object(a.os,'close'),patch.object(fcntl,'ioctl',return_value=struct.pack('HHH',2,0,0b110)), \
             patch.object(a.subprocess,'run',return_value=SimpleNamespace(returncode=8)):
            with self.assertRaisesRegex(ValueError,'INSTALL_LOCAL_VT_COMMAND'):a.launch_password()

    def test_missing_installation_record_refuses_local_setup_before_native_tool(self):
        from bmkit import physicalruntime as runtime,localaccount
        with patch.object(runtime,'installed_record',side_effect=ValueError('INSTALL_TARGET')), \
             patch.object(localaccount,'set_password') as native:
            with self.assertRaises(ValueError):runtime.local_account_setup()
            native.assert_not_called()

    @unittest.skipUnless(sys.platform=='linux','Exclusive installation marker on Linux')
    def test_local_success_marker_has_no_credential_and_duplicate_setup_is_refused(self):
        from bmkit import physicalruntime as runtime,localaccount
        record={'node':'node02','release':'synthetic-release','username':'bluemango',
                'target':'SYNTHETIC_NVME','manifest':'0'*64,'kind':'emulation-install'}
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve()
            def path(value):return root if value=='/opt/bm' else Path(value)
            with patch.object(runtime,'installed_record',return_value=record), \
                 patch.object(runtime,'Path',side_effect=path),patch.object(localaccount,'terminal'), \
                 patch.object(runtime,'_account_details',side_effect=[{'uid':1000,'state':'L'},{'uid':1000,'state':'P'}]), \
                 patch.object(runtime,'_sudo_policy',return_value={'/etc/sudoers':'0'*64}), \
                 patch.object(localaccount,'set_password') as native:
                runtime.local_account_setup()
                self.assertEqual(native.call_count,1)
            value=json.loads((root/'local-account.json').read_text())
            self.assertTrue(value['configured'])
            self.assertEqual(set(value),{'node','release','username','target','manifest','uid','method','sudo_policy','configured'})
            self.assertFalse((root/'local-account.pending.json').exists())
            with patch.object(runtime,'installed_record',return_value=record), \
                 patch.object(runtime,'Path',side_effect=path),patch.object(localaccount,'terminal'), \
                 patch.object(runtime,'_account_details',return_value={'uid':1000,'state':'L'}), \
                 patch.object(localaccount,'set_password') as native:
                with self.assertRaisesRegex(ValueError,'INSTALL_LOCAL_ALREADY_STARTED'):runtime.local_account_setup()
                native.assert_not_called()

    @unittest.skipUnless(sys.platform=='linux','Exclusive installation marker on Linux')
    def test_failed_native_setup_preserves_pending_and_never_marks_complete(self):
        from bmkit import physicalruntime as runtime,localaccount
        record={'node':'node01','release':'synthetic-release','username':'bluemango',
                'target':'SYNTHETIC_NVME','manifest':'0'*64,'kind':'emulation-install'}
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve()
            def path(value):return root if value=='/opt/bm' else Path(value)
            with patch.object(runtime,'installed_record',return_value=record), \
                 patch.object(runtime,'Path',side_effect=path),patch.object(localaccount,'terminal'), \
                 patch.object(runtime,'_account_details',return_value={'uid':1000,'state':'L'}), \
                 patch.object(runtime,'_sudo_policy',return_value={'/etc/sudoers':'0'*64}), \
                 patch.object(localaccount,'set_password',side_effect=ValueError('INSTALL_LOCAL_PASSWORD_CANCELED')):
                with self.assertRaises(ValueError):runtime.local_account_setup()
            self.assertTrue((root/'local-account.pending.json').exists())
            self.assertFalse((root/'local-account.json').exists())

    def test_module_has_no_password_value_interface(self):
        from bmkit import localaccount
        import inspect
        self.assertEqual(list(inspect.signature(localaccount.set_password).parameters),
                         ['username', 'notify'])
        with self.assertRaises(ValueError):
            localaccount.validate_username('--invalid')

    def test_late_setup_precedes_success_and_first_boot_requires_it(self):
        root=Path(__file__).resolve().parent.parent
        late=(root/'builder/physical-late.sh').read_text()
        first=(root/'builder/physical-firstboot.sh').read_text()
        self.assertIn('/usr/bin/python3 -IB /opt/bm/entry.py local-account-launch',late)
        self.assertLess(late.index('local-account-launch'),late.index('echo BM_PHYSICAL_CONFIGURED'))
        self.assertNotIn('openvt --force',late)
        self.assertIn('/usr/bin/python3 -IB entry.py local-account-check',first)

    @unittest.skipUnless(sys.platform=='linux','Linux virtual terminal metadata')
    def test_serial_pts_regular_and_background_terminals_are_rejected(self):
        from bmkit import localaccount as a
        for path,device,mode,foreground in [('/dev/ttyS0',os.makedev(4,64),stat.S_IFCHR,True),
                ('/dev/pts/2',os.makedev(136,2),stat.S_IFCHR,True),
                ('/dev/tty2',os.makedev(4,2),stat.S_IFREG,True),
                ('/dev/tty2',os.makedev(4,2),stat.S_IFCHR,False)]:
            with self.subTest(path=path,mode=mode,foreground=foreground), \
                 patch.object(a.os,'geteuid',return_value=0), \
                 patch.object(a.os,'fstat',return_value=SimpleNamespace(st_mode=mode,st_rdev=device)), \
                 patch.object(a.os,'isatty',return_value=True), \
                 patch.object(a.os,'ttyname',return_value=path), \
                 patch.object(a.os,'tcgetpgrp',return_value=os.getpgrp() if foreground else -1):
                with self.assertRaises(ValueError):a.terminal()

    @unittest.skipUnless(sys.platform=='linux','Linux terminal echo controls')
    def test_native_passwd_has_only_vt_descriptors_and_no_secret_pipe(self):
        from bmkit import localaccount as a
        import termios
        attrs=[0,0,0,termios.ECHO|termios.ECHONL,0,0,[]]
        changed=[]
        def update(fd,when,value):changed.append((fd,when,value[:]))
        def native(args,**kwargs):
            self.assertEqual(args,['/usr/bin/passwd','bluemango'])
            self.assertEqual([kwargs[k] for k in ('stdin','stdout','stderr')],[0,0,0])
            self.assertNotIn('input',kwargs)
            self.assertNotIn('capture_output',kwargs)
            self.assertNotIn('LD_LIBRARY_PATH',kwargs['env'])
            self.assertEqual(changed[0][2][3]&(termios.ECHO|termios.ECHONL),0)
            return SimpleNamespace(returncode=0)
        with patch.object(a,'terminal'),patch.object(termios,'tcgetattr',return_value=attrs), \
             patch.object(termios,'tcsetattr',side_effect=update),patch.object(termios,'tcflush'), \
             patch.object(a.subprocess,'run',side_effect=native):
            a.set_password('bluemango')
        self.assertEqual(changed[-1][2],attrs)

    @unittest.skipUnless(sys.platform=='linux','Linux terminal restoration on native failure')
    def test_cancel_and_failure_restore_echo_and_flush_unconsumed_input(self):
        from bmkit import localaccount as a
        import termios
        attrs=[0,0,0,termios.ECHO,0,0,[]]
        for result in [SimpleNamespace(returncode=1),KeyboardInterrupt()]:
            with self.subTest(result=type(result).__name__),patch.object(a,'terminal'), \
                 patch.object(termios,'tcgetattr',return_value=attrs),patch.object(termios,'tcsetattr') as restore, \
                 patch.object(termios,'tcflush') as flush, \
                 patch.object(a.subprocess,'run',**({'side_effect':result} if isinstance(result,BaseException) else {'return_value':result})):
                with self.assertRaises(ValueError):a.set_password('bluemango')
                self.assertEqual(restore.call_args.args,(0,termios.TCSAFLUSH,attrs))
                self.assertGreaterEqual(flush.call_count,2)


if __name__=='__main__':unittest.main()
