"""OpenSSH 표준 서명으로 자동 관리키 목록의 변조·잘못된 신뢰 기준을 거부한다."""
import base64
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(sys.platform=='linux','ISO와 같은 Linux OpenSSH 서명 검증')
class SignedPolicy(unittest.TestCase):
    def setUp(self):
        from bmkit import physicaltrust as trust
        from bmkit.physicalinstall import public_key
        self.api=trust
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.signer=self.root/'synthetic-signer'
        subprocess.run(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-f',str(self.signer)],check=True)
        windows,fp=public_key(self.signer.with_suffix('.pub').read_text().strip())
        alg=b'ssh-ed25519';blob=struct.pack('>I',len(alg))+alg+struct.pack('>I',32)+bytes(range(32))
        mac,mac_fp=public_key('ssh-ed25519 '+base64.b64encode(blob).decode())
        self.value={'schema':1,'release':'noble-r9700-v1','managers':[
            dict(role='windows',public_key=windows,fingerprint=fp),
            dict(role='mac',public_key=mac,fingerprint=mac_fp)]}
        self.fp=fp
        self.policy=self.root/'policy.json';self.policy.write_text(json.dumps(self.value)+'\n')
        self.signers=self.root/'allowed-signers';self.signers.write_text(trust.PRINCIPAL+' '+windows+'\n')
        subprocess.run(['/usr/bin/ssh-keygen','-q','-Y','sign','-f',str(self.signer),'-n',trust.NAMESPACE,
                        str(self.policy)],stdin=subprocess.DEVNULL,capture_output=True,check=True,timeout=20)
        self.signature=self.policy.with_suffix('.json.sig')
    def verify(self):
        return self.api.verify_files(self.policy,self.signature,self.signers,self.fp)
    def test_valid_signature_and_independently_pinned_signer_pass(self):
        self.assertEqual(self.verify(),self.value)
    def test_changed_policy_wrong_signature_and_wrong_anchor_fail(self):
        original=self.policy.read_bytes();self.policy.write_bytes(original+b' ')
        with self.assertRaises(ValueError):self.verify()
        self.policy.write_bytes(original)
        with self.assertRaises(ValueError):
            self.api.verify_files(self.policy,self.signature,self.signers,'SHA256:'+'A'*43)
        self.signature.write_text('invalid signature\n')
        with self.assertRaises(ValueError):self.verify()
    def test_signature_success_does_not_allow_a_duplicate_manager(self):
        value=copy.deepcopy(self.value)
        value['managers'][1].update(public_key=value['managers'][0]['public_key'],
                                    fingerprint=value['managers'][0]['fingerprint'])
        self.policy.write_text(json.dumps(value)+'\n');self.signature.unlink()
        subprocess.run(['/usr/bin/ssh-keygen','-q','-Y','sign','-f',str(self.signer),'-n',self.api.NAMESPACE,
                        str(self.policy)],stdin=subprocess.DEVNULL,capture_output=True,check=True,timeout=20)
        with self.assertRaises(ValueError):self.verify()


if __name__=='__main__':unittest.main()
