"""서명된 비공개 설치 정책으로 호기·공개키·장치 역할을 자동 검증한다."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

from .physicalinstall import inventory, managers, public_key
from .validation import require, _unique, evidence

PRINCIPAL = 'bm-node-kit-install-admin'
NAMESPACE = 'bm-node-kit-install-policy-v1'


def normalized(value):
    require(isinstance(value, str) and value.strip(), 'INSTALL_HARDWARE')
    return re.sub(r'[^A-Z0-9]', '', value.upper())


def model_matches(actual, allowed):
    require(isinstance(allowed, list) and allowed and all(isinstance(x,str) and x for x in allowed),
            'INSTALL_HARDWARE_POLICY')
    if normalized(actual) in {normalized(x) for x in allowed}:
        return True
    # WD의 펌웨어/제조 리비전 접미사는 제품군·용량·버스 판정을 바꾸지 않는다.
    base = re.sub(r'^WDC[ _]+', '', actual.strip().upper()).split('-', 1)[0]
    return base == 'WD80EFPX' and 'WD80EFPX' in allowed


def validate_hardware(policy, observed):
    require(isinstance(policy,dict) and all(policy.get(k)==observed.get(k)
            for k in ('node','kind','release')), 'INSTALL_NODE_POLICY')
    target = inventory(observed, policy['node'], policy['usb_serial'], policy['kind'])
    rule = policy.get('hardware', {})
    require(rule.get('identification')=='model-capacity-transport-unique', 'INSTALL_HARDWARE_POLICY')
    require(model_matches(observed['board'],rule.get('board_models'))
            and model_matches(observed['cpu'],rule.get('cpu_models')), 'INSTALL_NODE_HARDWARE')
    require(model_matches(target['model'],rule.get('ssd_models'))
            and target['bytes']==rule.get('ssd_bytes') and target['transport']==rule.get('ssd_transport'),
            'INSTALL_SSD_MODEL')
    hdds = observed.get('hdds', [])
    require(len(hdds)<=1, 'INSTALL_HDD_COUNT')
    for hdd in hdds:
        require(model_matches(hdd.get('model'),rule.get('hdd_models'))
                and hdd['bytes']==rule.get('hdd_bytes')
                and hdd['transport'] in rule.get('hdd_transports', []), 'INSTALL_HDD_MODEL')
    return target


def verify_files(policy_file, signature_file, signers_file, signer_fingerprint):
    """신뢰 지문은 서명할 본문과 별도로 고정한 initramfs 설정에서 받는다."""
    require(isinstance(signer_fingerprint,str)
            and re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}',signer_fingerprint), 'INSTALL_TRUST_ANCHOR')
    text = evidence(signers_file,16384).decode('utf-8').splitlines()
    require(len(text)==1 and text[0].startswith(PRINCIPAL+' '), 'INSTALL_TRUST_ANCHOR')
    signer, actual = public_key(text[0][len(PRINCIPAL)+1:])
    require(actual==signer_fingerprint and text[0]==PRINCIPAL+' '+signer, 'INSTALL_TRUST_ANCHOR')
    raw = evidence(policy_file,128*1024)
    evidence(signature_file,16384)
    result = subprocess.run(['/usr/bin/ssh-keygen','-Y','verify','-f',str(signers_file),
        '-I',PRINCIPAL,'-n',NAMESPACE,'-s',str(signature_file)],input=raw,capture_output=True,
        timeout=30,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C'})
    require(result.returncode==0,'INSTALL_TRUST_SIGNATURE')
    value = json.loads(raw,object_pairs_hook=_unique)
    require(isinstance(value,dict) and value.get('schema')==1
            and value.get('release')=='noble-r9700-v1', 'INSTALL_TRUST_POLICY')
    managers(value.get('managers'))
    return value


def load_policy(config, manifest, root=Path('/cdrom')):
    value = verify_files(root/'bm/install-policy.json',root/'bm/install-policy.json.sig',
                         root/'bm/install-allowed-signers',config.get('TRUST_SIGNER_FP'))
    require(all(value.get(k)==config.get(field) for k,field in (
        ('node','NODE'),('kind','KIND'),('usb_serial','USB_SERIAL'))), 'INSTALL_TRUST_CONTEXT')
    require(managers(value['managers'])==managers(manifest.get('managers')), 'INSTALL_TRUST_MANAGERS')
    return value
