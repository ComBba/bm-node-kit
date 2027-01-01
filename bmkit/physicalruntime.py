"""라이브 설치기의 현장 입력. 매체·RO·빈 대상과 명시 동의 후 한 대상만 허용한다."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import struct
import subprocess
import sys
import time

from .physicalinstall import (blank, inventory, public_key, storage, managers, paired_challenge,
                              paired_approve, preserved_hdds, console_confirmation, console_approve)
from .validation import require, _unique, evidence
from .physicalboot import LIVE_PACKAGE_UNITS

STATE = Path("/run/bm-physical")
SESSION = Path("/etc/bm-physical")
CD = Path("/cdrom")
LIVE = Path("/autoinstall.yaml")


def command(*args):
    return subprocess.check_output(args, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
                                   timeout=60, text=True, stderr=subprocess.DEVNULL).strip()


def checksum(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def live_supply_boundary(root=Path('/'), proc=Path('/proc')):
    """쓰기 승인 전에 라이브 자동 공급의 차단과 snapd의 실제 네임스페이스를 확인한다."""
    units=root/'etc/systemd/system'
    for unit in LIVE_PACKAGE_UNITS:
        path=units/unit
        require(path.is_symlink() and str(path.readlink())=='/dev/null', 'INSTALL_LIVE_SUPPLY')
        require(command('systemctl','show','--value','--property=ActiveState',unit)=='inactive',
                'INSTALL_LIVE_SUPPLY')
    drop=units/'snapd.service.d/10-bm-supply-offline.conf'
    require(evidence(drop,4096)==b'[Service]\nPrivateNetwork=yes\n', 'INSTALL_LIVE_SUPPLY')
    require(command('systemctl','show','--value','--property=PrivateNetwork','snapd.service')=='yes',
            'INSTALL_LIVE_SUPPLY')
    pid=command('systemctl','show','--value','--property=MainPID','snapd.service')
    require(re.fullmatch('[1-9][0-9]*',pid) and int(pid)>1, 'INSTALL_LIVE_SUPPLY')
    daemon=str((proc/pid/'ns/net').readlink());initial=str((proc/'1/ns/net').readlink())
    require(re.fullmatch(r'net:\[[0-9]+\]',daemon) and re.fullmatch(r'net:\[[0-9]+\]',initial)
            and daemon!=initial, 'INSTALL_LIVE_SUPPLY')
    return {'policy':'iso-and-locked-cache-only','snapd_network_isolated':True,
            'automatic_package_units_masked':len(LIVE_PACKAGE_UNITS)}


def context(progress=None):
    require(sys.platform == "linux" and os.geteuid() == 0, "INSTALL_LIVE_ONLY")
    args = Path("/proc/cmdline").read_text().split()
    require("bm.physical=1" in args and "autoinstall" in args
            and "subiquity.autoinstallpath=/cdrom/autoinstall.yaml" in args, "INSTALL_LIVE_ONLY")
    info = SESSION.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o077 == 0
            and SESSION.resolve() == SESSION, "INSTALL_SESSION")
    config = {}
    for row in (SESSION / "config").read_text().splitlines():
        key, separator, value = row.partition("=")
        require(separator and key not in config, "INSTALL_SESSION")
        config[key] = value
    required = {"NODE", "USB_SERIAL", "SOURCE_BYTES", "INTERNAL_WRITE", "MODE", "KIND",
                "MANIFEST_SHA256", "PAYLOAD_LIST_SHA", "CASPER_LIST_SHA", "TRUST_SIGNER_FP"}
    require(config.keys() == required and config["MODE"] == "locked-install"
            and config["INTERNAL_WRITE"] == "0" and config["NODE"] in ("node01", "node02")
            and config["KIND"] in ("physical-install", "emulation-install")
            and re.fullmatch(r"[0-9]{20}", config["USB_SERIAL"]), "INSTALL_SESSION")
    require(checksum(CD / "bm/manifest.json") == config["MANIFEST_SHA256"], "INSTALL_PAYLOAD")
    manifest = json.loads((CD / "bm/manifest.json").read_text(), object_pairs_hook=_unique)
    require(manifest["node"] == config["NODE"] and manifest["kind"] == config["KIND"]
            and manifest["release"] == "noble-r9700-v1", "INSTALL_PAYLOAD")
    if progress:progress(0,len(manifest['files']),config['NODE'])
    for index,(name, digest) in enumerate(manifest["files"].items(),1):
        relative = Path(name)
        require(not relative.is_absolute() and ".." not in relative.parts
                and (CD / relative).resolve() == CD / relative
                and checksum(CD / relative) == digest, "INSTALL_PAYLOAD")
        if progress:progress(index,len(manifest['files']),config['NODE'])
    return config, manifest


def properties(name):
    value = {}
    for row in command("udevadm", "info", "--query=property", "--name=/dev/" + name).splitlines():
        key, separator, data = row.partition("=")
        if separator:
            require(key not in value, "INSTALL_UDEV")
            value[key] = data
    require(value.get("DEVNAME") == "/dev/" + name, "INSTALL_UDEV")
    return value


def classify_disk(transport, rotational):
    """SSD/HDD는 커널의 회전 매체 속성으로 구분한다. 모델·용량으로 추측하지 않는다."""
    require(rotational in ('0', '1'), 'INSTALL_DRIVE_TYPE')
    return 'hdd' if rotational == '1' else 'ssd'


def observe(config, *, strict=True):
    command("udevadm", "settle", "--timeout=30")
    rows = json.loads(command("lsblk", "-bJ", "-o", "NAME,TYPE,SIZE,RO,MODEL,SERIAL,TRAN,FSTYPE,MOUNTPOINTS"))["blockdevices"]
    mounted = command("findmnt", "-n", "-o", "SOURCE,FSTYPE,OPTIONS", "-M", "/cdrom").split()
    require(len(mounted) == 3 and mounted[1] == "iso9660" and "ro" in mounted[2].split(",")
            and "rw" not in mounted[2].split(","), "INSTALL_SOURCE")
    device = str(Path(mounted[0]).resolve()).removeprefix("/dev/")
    def contains(row):
        return row["name"] == device or any(contains(child) for child in row.get("children", []))
    sources = [row for row in rows if contains(row)]
    require(len(sources) == 1 and sources[0]["type"] == "disk", "INSTALL_SOURCE")
    source = sources[0]
    source_properties = properties(source["name"])
    disks, hdds = [], []
    for row in rows:
        if row is source or row["type"] in ("loop", "rom"):
            continue
        require(row["type"] == "disk", "INSTALL_DISK")
        data = properties(row["name"])
        signatures = json.loads(command("wipefs", "--json", "--no-act", "/dev/" + row["name"]))["signatures"]
        item = {"name": row["name"], "model": row["model"], "serial": data.get("ID_SERIAL"),
                      "short": data.get("ID_SERIAL_SHORT"), "bytes": row["size"], "transport": row["tran"],
                      "readonly": Path("/sys/class/block", row["name"], "ro").read_text().strip() == "1",
                      "children": row.get("children", []), "mountpoints": row["mountpoints"], "signatures": signatures}
        rotation = Path('/sys/class/block', row['name'], 'queue/rotational').read_text().strip()
        if classify_disk(row['tran'], rotation) == 'hdd':
            item['rotational'] = True
            hdds.append(item)
        else:
            disks.append(item)
    cpus = {row.partition(":")[2].strip() for row in Path("/proc/cpuinfo").read_text().splitlines()
            if row.startswith("model name")}
    require(len(cpus) == 1, "INSTALL_HARDWARE")
    secure = list(Path("/sys/firmware/efi/efivars").glob("SecureBoot-*"))
    require(len(secure) == 1, "INSTALL_SECURE_BOOT")
    value = {"kind": config["KIND"], "node": config["NODE"], "release": "noble-r9700-v1",
             "vendor": Path("/sys/class/dmi/id/sys_vendor").read_text().strip(),
             "board": Path("/sys/class/dmi/id/board_name").read_text().strip(), "cpu": cpus.pop(),
             "secure": secure[0].read_bytes()[4:] == b"\1", "source": {
                 "serial": source_properties.get("ID_SERIAL_SHORT"), "bytes": source["size"],
                 "bus": source_properties.get("ID_BUS"), "fstype": mounted[1],
                 "readonly": Path("/sys/class/block", source["name"], "ro").read_text().strip() == "1"},
             "disks": disks, "hdds": hdds}
    if strict:
        if config["KIND"] == "emulation-install":
            print("BM_EMULATION_READONLY_INVENTORY " + json.dumps(value, sort_keys=True), flush=True)
        inventory(value, config["NODE"], config["USB_SERIAL"], config["KIND"])
    return value


def _exclusive(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as target:
        target.write(data)
        target.flush()
        os.fsync(target.fileno())


def configuration_pending(live, data):
    # /run은 별도 tmpfs다. 원자 교체할 파일은 live와 같은 overlay에 만든다.
    require(live.is_absolute() and live.parent.resolve(strict=True) == live.parent
            and not live.is_symlink() and stat.S_ISREG(live.lstat().st_mode), "INSTALL_CONFIG_ATOMIC")
    pending = live.with_name("autoinstall.bm-physical.pending")
    _exclusive(pending, (json.dumps(data, sort_keys=True) + "\n").encode())
    # OverlayFS에서 파일과 디렉터리의 st_dev는 다를 수 있다. replace의 원자성은
    # 같은 정규 부모 안의 rename syscall로 확인하며 실패하면 호출자가 RO를 복구한다.
    return pending


def failure_code(error):
    if isinstance(error, OSError) and type(error.errno) is int:
        return "INSTALL_OSERROR_" + str(error.errno)
    return str(error) if re.fullmatch(r"INSTALL_[A-Z_]+", str(error)) else "INSTALL_CHECK"


def check_prelogin(username):
    require(all(line.split()[0] != username for line in command("who").splitlines()
                if line.split()), "INSTALL_ALREADY_LOGGED_IN")


def installer_diagnostics(root=Path('/var/log/installer')):
    """설치기 오류만 제한적으로 표시한다. 인증 자료와 긴 데이터는 내보내지 않는다."""
    print('BM_INSTALLER_DIAGNOSTIC_BEGIN',flush=True)
    count=0
    for name in ('curtin-install.log','subiquity-server-debug.log','subiquity-server-info.log'):
        path=root/name
        if not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
            continue
        with path.open('rb') as source:
            source.seek(max(0,path.stat().st_size-256*1024))
            lines=source.read(256*1024).decode(errors='replace').splitlines()
        hidden=False
        selected=[]
        for line in lines:
            if 'BEGIN' in line and 'PRIVATE KEY' in line:
                hidden=True
            if hidden:
                if 'END' in line and 'PRIVATE KEY' in line:hidden=False
                continue
            if any(word in line.lower() for word in ('password','passwd','secret','token','cookie','private_key','ssh-rsa ','ssh-ed25519 ','sha256:')):
                continue
            if not re.search(r'error|exception|traceback|raise |matched no disk|invalid|failed',line,re.I):
                continue
            line=re.sub(r'[A-Za-z0-9+/]{48,}={0,2}','[long-data]',line)
            line=re.sub(r'(?<![0-9])[0-9]{20}(?![0-9])','[device-id]',line)
            selected.append(line[:512])
        for line in selected[-16:]:
            print('BM_INSTALLER_DIAGNOSTIC '+name+' '+line,flush=True)
            count+=1
            if count>=32:break
        if count>=32:break
    print('BM_INSTALLER_DIAGNOSTIC_END',flush=True)


def _controller(disk):
    target = Path("/sys/class/block", disk["name"]).resolve(strict=True)
    require(str(target).startswith("/sys/devices/pci"), "INSTALL_CONTROLLER")
    serials = [parent / "serial" for parent in target.parents
               if (parent / "serial").is_file() and (parent / "model").is_file()]
    require(len(serials) == 1 and serials[0].read_text().strip() == disk["short"], "INSTALL_CONTROLLER")
    return target, serials[0]


def _monitor_identity():
    from .physicalui import read_owned
    require((STATE/'monitor.json').is_file(), 'INSTALL_UI_MONITOR')
    row=read_owned(STATE/'monitor.json')
    require(type(row.get('pid')) is int and row['pid']>1
            and isinstance(row.get('tty'),str) and re.fullmatch(r'/dev/tty[1-9][0-9]*',row['tty'])
            and row.get('boot_id')==Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'INSTALL_UI_MONITOR')
    os.kill(row['pid'],0)
    return row


def early_launch():
    from .physicalui import write_state
    require(sys.platform=='linux' and os.geteuid()==0,'INSTALL_LIVE_ONLY')
    STATE.mkdir(mode=0o700,exist_ok=True)
    require(STATE.resolve()==STATE and not (STATE/'monitor.json').exists()
            and not (STATE/'consumed.json').exists() and not (STATE/'approval.json').exists(),'INSTALL_USED')
    write_state(STATE,'VERIFY_USB',action='Checking installation USB. No input is needed.')
    if Path('/usr/bin/plymouth').is_file():
        subprocess.run(['/usr/bin/plymouth','quit'],stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,check=False)
    result=subprocess.run(['/usr/bin/openvt','--switch','--','/usr/bin/python3','-IB',
                           str(CD/'bm/entry.py'),'monitor'],check=False,timeout=30)
    require(result.returncode==0,'INSTALL_UI_MONITOR')
    end=time.monotonic()+60
    while not (STATE/'monitor.json').exists():
        require(time.monotonic()<end,'INSTALL_UI_MONITOR');time.sleep(0.1)
    _monitor_identity()
    early()


def early():
    from .physicaltrust import load_policy,validate_hardware
    from .physicalui import read_owned,write_state
    _monitor_identity()
    last_context=[0.0]
    def checking(done,total,node):
        now=time.monotonic()
        if now-last_context[0]>=1 or done==total:
            write_state(STATE,'VERIFY_USB',node=node,hostname='bm-'+node,
                        action=f'Checking USB files: {done} / {total}. No input is needed.')
            last_context[0]=now
    config, manifest = context(progress=checking)
    require(STATE.resolve()==STATE and not (STATE/'consumed.json').exists(),'INSTALL_USED')
    boundary=live_supply_boundary()
    print('BM_LIVE_SUPPLY_OFFLINE_READY',flush=True)
    write_state(STATE,'VERIFY_SIGNATURE',node=config['NODE'],hostname='bm-'+config['NODE'],
                action='Automatically verifying the signed Windows and Mac public key list.')
    policy=load_policy(config,manifest,CD)
    pair=managers(policy['managers'])
    observed=observe(config)
    target=observed['disks'][0]
    summary={'node':config['NODE'],'hostname':'bm-'+config['NODE'],
             'board':observed['board'],'cpu':observed['cpu'],
             'ssd':{'model':target['model'],'bytes':target['bytes']},
             'hdds':[{'model':r['model'],'bytes':r['bytes']} for r in observed.get('hdds',[])],
             'manager_keys_verified':True}
    write_state(STATE,'VERIFY_HARDWARE',**summary,action='Checking the registered models, capacities and connection types.')
    target=validate_hardware(policy,observed)
    live=LIVE;initial=(CD/'autoinstall.yaml').read_bytes()
    require(live.read_bytes()==initial,'INSTALL_CONFIG')
    data=json.loads(initial,object_pairs_hook=_unique)
    require(data['autoinstall'].get('apt',{}).get('mirror-selection',{}).get('primary')==[]
            and data['autoinstall']['apt'].get('fallback')=='offline-install','INSTALL_LIVE_SUPPLY')
    require(data['autoinstall']['storage']['config'][0]['match']=={'serial':'BM-PHYSICAL-NO-TARGET'},'INSTALL_CONFIG')
    namespace,controller=_controller(target)
    import fcntl
    descriptor=os.open('/dev/'+target['name'],os.O_RDONLY|os.O_NOFOLLOW)
    changed_ro=False
    try:
        info=os.fstat(descriptor)
        numbers=Path('/sys/class/block',target['name'],'dev').read_text().strip().split(':')
        require(stat.S_ISBLK(info.st_mode) and info.st_rdev==os.makedev(*map(int,numbers)),'INSTALL_DESCRIPTOR')
        require(fcntl.ioctl(descriptor,0x125E,bytes(4))==struct.pack('I',1),'INSTALL_READONLY')
        last=[0.0]
        def progress(done,total):
            now=time.monotonic()
            if now-last[0]>=1 or done==total:
                write_state(STATE,'CHECK_SSD_EMPTY',**summary,verified_bytes=done,total_bytes=total,
                            action='Checking that the SSD has no existing data. HDD is preserved.')
                last[0]=now
        with os.fdopen(os.dup(descriptor),'rb',buffering=0) as source:
            blank(source,target['bytes'],progress=progress)
        require(observe(config)==observed,'INSTALL_CHANGED')
        nonce=(SESSION/'nonce').read_text().strip()
        observed_sha=hashlib.sha256(json.dumps(observed,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        write_state(STATE,'READY',**summary,nonce=nonce,manifest=config['MANIFEST_SHA256'],
                    observed_sha256=observed_sha,approval_timeout=3600)
        if config['KIND']=='emulation-install':
            print('BM_AUTOMATIC_READY '+json.dumps({'inventory':observed,'nonce':nonce,
                  'manager_fingerprints':{r['role']:r['fingerprint'] for r in pair}}),flush=True)
        deadline=time.monotonic()+3615
        while not (STATE/'approval.json').exists():
            _monitor_identity();require(time.monotonic()<deadline,'INSTALL_APPROVAL_TIMEOUT');time.sleep(0.1)
        approved=read_owned(STATE/'approval.json');monitor=_monitor_identity()
        require(all(approved.get(k)==v for k,v in {'nonce':nonce,'manifest':config['MANIFEST_SHA256'],
                    'observed_sha256':observed_sha,'monitor_pid':monitor['pid'],'tty':monitor['tty']}.items()),'INSTALL_NO_APPROVAL')
        require(approved.get('decision')!='TIMEOUT','INSTALL_APPROVAL_TIMEOUT')
        require(approved.get('decision')=='F10','INSTALL_APPROVAL_CANCELED')
        grant=console_approve(observed,nonce,pair,'F10')
        grant['live_supply']=boundary
        require(observe(config)==observed and context()[0]==config,'INSTALL_CHANGED')
        grant.update(kind=config['KIND'],manifest=config['MANIFEST_SHA256'],inventory=observed)
        data['autoinstall']['storage']=storage(target)
        pending=configuration_pending(live,data)
        _exclusive(STATE/'consumed.json',(json.dumps(grant,sort_keys=True)+'\n').encode())
        environment={'ALLOW_MANIFEST':config['MANIFEST_SHA256'],'ALLOW_NONCE':nonce,
                     'ALLOWED_PATH':str(namespace),'CONTROLLER_SERIAL_PATH':str(controller),
                     'ALLOWED_SHORT':target['short'],'ALLOWED_SECTORS':str(target['bytes']//512)}
        require(all(re.fullmatch(r'[A-Za-z0-9/_.:+-]+',v) for v in environment.values()),'INSTALL_CONTROLLER')
        _exclusive(STATE/'allow.env',''.join(f'{key}={shlex.quote(value)}\n' for key,value in environment.items()).encode())
        fcntl.ioctl(descriptor,0x125D,struct.pack('I',0));changed_ro=True
        require(fcntl.ioctl(descriptor,0x125E,bytes(4))==struct.pack('I',0)
                and os.fstat(descriptor).st_rdev==info.st_rdev and live.read_bytes()==initial,'INSTALL_CHANGED')
        pending.replace(live)
        write_state(STATE,'INSTALLING',**summary)
        print('BM_PHYSICAL_GRANT_CONSUMED',flush=True)
    except BaseException:
        if changed_ro:fcntl.ioctl(descriptor,0x125D,struct.pack('I',1))
        if (STATE/'allow.env').exists():(STATE/'allow.env').unlink()
        raise
    finally:os.close(descriptor)


def ui_complete():
    from .physicalui import read_owned,write_state
    require((Path('/target/opt/bm/local-account.json')).is_file(),'INSTALL_LOCAL_INCOMPLETE')
    current=read_owned(STATE/'display.json')
    current.pop('phase',None)
    write_state(STATE,'COMPLETE',**current)


def main():
    try:
        early()
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("BM_PHYSICAL_INSTALL_STOP", flush=True)
        return 2


def grant_record():
    config, manifest = context()
    grant = json.loads(evidence(STATE / "consumed.json", 65536), object_pairs_hook=_unique)
    require(grant["one_use"] is True and grant["nonce"] == (SESSION / "nonce").read_text().strip()
            and grant["node"] == config["NODE"] and grant["kind"] == config["KIND"]
            and grant["manifest"] == config["MANIFEST_SHA256"], "INSTALL_GRANT")
    require(grant.get('live_supply')=={'policy':'iso-and-locked-cache-only',
            'snapd_network_isolated':True,'automatic_package_units_masked':len(LIVE_PACKAGE_UNITS)},
            'INSTALL_LIVE_SUPPLY')
    require(managers(grant["managers"]) == managers(manifest["managers"])
            and grant["managers"] == managers(grant["managers"]), "INSTALL_GRANT")
    observed = observe(config, strict=False)
    expected = grant["inventory"]
    require(all(observed[key] == expected[key] for key in ("node", "kind", "release", "vendor", "board", "cpu", "secure", "source"))
            and len(observed["disks"]) == 1, "INSTALL_CHANGED")
    require(preserved_hdds(observed.get('hdds', [])) == expected.get('hdds', []), 'INSTALL_CHANGED')
    disk = observed["disks"][0]
    old = expected["disks"][0]
    require(all(disk[key] == old[key] for key in ("name", "model", "serial", "short", "bytes", "transport"))
            and disk["serial"] == grant["target"] and disk["readonly"] is False, "INSTALL_CHANGED")
    return config, manifest, grant, disk


def save_installation():
    config, manifest, grant, disk = grant_record()
    fields = command("findmnt", "-n", "-o", "SOURCE,FSTYPE", "-M", "/target").split()
    require(len(fields) == 2 and fields[1] == "ext4", "INSTALL_TARGET")
    roots = [child for child in disk["children"] if "/dev/" + child["name"] == fields[0]
             and child["fstype"] == "ext4" and "/target" in child["mountpoints"]]
    require(len(disk["children"]) == 2 and len(roots) == 1, "INSTALL_TARGET")
    target = Path("/target/opt/bm")
    require(target.is_dir() and target.resolve() == target and not (target / "install.json").exists(), "INSTALL_TARGET")
    record = {**grant, "hostname": "bm-" + config["NODE"], "username": "bluemango",
              "packages": manifest["packages"], "target_root": fields[0]}
    _exclusive(target / "install.json", (json.dumps(record, sort_keys=True) + "\n").encode())


def late_save_check():
    config, manifest, grant, disk = grant_record()
    fields = command("findmnt", "-n", "-o", "SOURCE,FSTYPE", "-M", "/target").split()
    require(len(fields) == 2 and fields[1] == "ext4"
            and any("/dev/" + child["name"] == fields[0] and child["fstype"] == "ext4"
                    for child in disk["children"]) and not Path("/target/opt/bm").exists(), "INSTALL_TARGET")


def root_identity(record):
    root_device = os.stat("/").st_dev
    rows = json.loads(command("lsblk", "-bJ", "-o", "NAME,TYPE,SIZE"))["blockdevices"]
    found = []
    for disk in rows:
        if disk.get("type") != "disk":
            continue
        for child in disk.get("children", []):
            path = "/dev/" + child["name"]
            if os.stat(path).st_rdev == root_device:
                found.append(disk)
    require(len(found) == 1, "INSTALL_ROOT")
    disk = found[0]
    expected = record["inventory"]["disks"][0]
    require(disk["size"] == expected["bytes"]
            and properties(disk["name"]).get("ID_SERIAL") == record["target"], "INSTALL_ROOT")


def installed_record(*, initial, running=False):
    require(sys.platform == "linux" and os.geteuid() == 0, "INSTALL_TARGET")
    root = Path("/opt/bm")
    record = json.loads(evidence(root / "install.json", 65536), object_pairs_hook=_unique)
    require(record.get('live_supply')=={'policy':'iso-and-locked-cache-only',
            'snapd_network_isolated':True,'automatic_package_units_masked':len(LIVE_PACKAGE_UNITS)}
            and not os.path.lexists('/etc/bm-physical')
            and not os.path.lexists('/etc/systemd/system/snapd.service.d/10-bm-supply-offline.conf'),
            'INSTALL_LIVE_POLICY_LEAK')
    require(checksum(root / "manifest.json") == record["manifest"], "INSTALL_PAYLOAD")
    manifest = json.loads((root / "manifest.json").read_text(), object_pairs_hook=_unique)
    for name, digest in manifest["files"].items():
        if not name.startswith("bm/") and name != "autoinstall.yaml":
            continue
        relative = name.removeprefix("bm/")
        path = root / relative
        require(path.resolve() == path and path.is_relative_to(root) and checksum(path) == digest, "INSTALL_PAYLOAD")
    require(Path("/etc/hostname").read_text().strip() == record["hostname"] and record["username"] == "bluemango"
            and record["kind"] in ("physical-install", "emulation-install"), "INSTALL_ACCOUNT")
    if running:
        require(command("hostname") == record["hostname"], "INSTALL_ACCOUNT")
        check_prelogin(record["username"])
    root_identity(record)
    vendor = Path("/sys/class/dmi/id/sys_vendor").read_text().strip()
    require((vendor == "QEMU") == (record["kind"] == "emulation-install"), "INSTALL_ENVIRONMENT")
    import pwd
    home = Path("/home") / record["username"]
    accounts = [row for row in pwd.getpwall() if row.pw_name == record["username"] or row.pw_dir == str(home)]
    require(len(accounts) == 1 and accounts[0].pw_uid > 0 and accounts[0].pw_dir == str(home), "INSTALL_ACCOUNT")
    info = home.lstat()
    require(stat.S_ISDIR(info.st_mode) and home.resolve() == home
            and (info.st_uid, info.st_gid) == (accounts[0].pw_uid, accounts[0].pw_gid)
            and info.st_mode & 0o722 == 0o700, "INSTALL_ACCOUNT")
    if initial:
        require(not os.path.lexists(home / "bm-setup"), "INSTALL_WORKSPACE")
    require(managers(record["managers"]) == managers(manifest["managers"]), "INSTALL_KEY")
    if running:
        check_key_files(record["managers"], Path("/etc/ssh/bm-node-owner") / record["username"], home)
    return record


def packages_before():
    installed_record(initial=True)
    names = command("dpkg-query", "-W", "-f=${binary:Package}\n").splitlines()
    _exclusive(Path("/opt/bm/preinstalled.json"), (json.dumps(names) + "\n").encode())


def packages_check():
    record = installed_record(initial=False)
    for row in record["packages"]:
        actual = command("dpkg-query", "-W", "-f=${db:Status-Status}\t${Version}\t${Architecture}", row["name"]).split("\t")
        require(actual == ["installed", row["version"], row["architecture"]], "INSTALL_PACKAGES")
    previous = json.loads(Path("/opt/bm/preinstalled.json").read_text())
    current = set(command("dpkg-query", "-W", "-f=${binary:Package}\n").splitlines())
    require(set(previous) <= current and not command("dpkg", "--audit"), "INSTALL_PACKAGES")


def install_public_key():
    record = installed_record(initial=True)
    pair = managers(record["managers"])
    path = Path("/etc/ssh/bm-node-owner")
    require(not path.exists() and not path.is_symlink(), "INSTALL_KEY")
    path.mkdir(mode=0o755)
    _exclusive(path / record["username"], "".join(row["public_key"] + "\n" for row in pair).encode())
    (path / record["username"]).chmod(0o644)
    check_key_files(pair, path / record["username"], Path("/home") / record["username"])


def check_key_files(pair, owner, home):
    pair = managers(pair)
    info = owner.lstat()
    require(stat.S_ISREG(info.st_mode) and not owner.is_symlink()
            and owner.resolve() == owner.absolute(), "INSTALL_KEY_FILES")
    if sys.platform == "linux":
        require(info.st_uid == 0 and info.st_gid == 0 and info.st_mode & 0o022 == 0, "INSTALL_KEY_FILES")
    require(owner.read_bytes() == "".join(row["public_key"] + "\n" for row in pair).encode(), "INSTALL_KEY_FILES")
    for name in ("authorized_keys", "authorized_keys2"):
        path = home / ".ssh" / name
        require(not path.is_symlink() and (not path.exists() or
                (path.is_file() and path.stat().st_size == 0)), "INSTALL_KEY_RESIDUE")


def _account_details(record):
    import grp
    import pwd
    user=record['username']
    info=pwd.getpwnam(user)
    require(user=='bluemango' and info.pw_uid>0
            and grp.getgrnam('sudo').gr_gid in os.getgrouplist(user,info.pw_gid),
            'INSTALL_LOCAL_ACCOUNT')
    fields=command('/usr/bin/passwd','-S',user).split()
    require(len(fields)>=2 and fields[0]==user and fields[1] in ('L','P','NP'),
            'INSTALL_LOCAL_ACCOUNT')
    return {'uid':info.pw_uid,'state':fields[1]}


def _sudo_policy(root=Path('/')):
    files=[root/'etc/sudoers']
    folder=root/'etc/sudoers.d'
    require(folder.is_dir() and folder.resolve()==folder,'INSTALL_LOCAL_POLICY')
    files+=sorted(folder.iterdir())
    result={}
    for path in files:
        info=path.lstat()
        require(path.resolve()==path and stat.S_ISREG(info.st_mode) and info.st_uid==0
                and info.st_mode&0o022==0,'INSTALL_LOCAL_POLICY')
        result['/'+path.relative_to(root).as_posix()]=checksum(path)
    return result


def local_account_launch():
    from .localaccount import launch_password
    installed_record(initial=True)
    launch_password()


def local_account_setup():
    from .localaccount import terminal,set_password
    record=installed_record(initial=True)
    terminal()
    info=_account_details(record)
    require(info['state']=='L','INSTALL_LOCAL_ACCOUNT')
    root=Path('/opt/bm')
    pending=root/'local-account.pending.json'
    complete=root/'local-account.json'
    require(not os.path.lexists(pending) and not os.path.lexists(complete),
            'INSTALL_LOCAL_ALREADY_STARTED')
    value={key:record[key] for key in ('node','release','username','target','manifest')}
    value.update(uid=info['uid'],method='ubuntu-passwd-local-vt',sudo_policy=_sudo_policy())
    _exclusive(pending,(json.dumps(value,sort_keys=True)+'\n').encode())
    print('BM Node Kit '+record['node']+' / '+record['username'],flush=True)
    print('Owner: enter a new local and sudo password directly at the standard prompt.',flush=True)
    print('SSH remains public-key only. Ctrl+C stops installation without reboot.',flush=True)
    def ready():
        if record['kind']=='emulation-install':
            with Path('/dev/ttyS0').open('w') as uart:
                uart.write('BM_PHYSICAL_LOCAL_PASSWORD_WAIT\n')
                uart.flush()
    set_password(record['username'],notify=ready)
    current=installed_record(initial=True)
    require(all(current[key]==record[key] for key in ('node','release','username','target','manifest'))
            and _account_details(current)=={'uid':info['uid'],'state':'P'}
            and _sudo_policy()==value['sudo_policy'],'INSTALL_LOCAL_ACCOUNT')
    value['configured']=True
    _exclusive(complete,(json.dumps(value,sort_keys=True)+'\n').encode())
    require(pending.resolve()==pending and pending.is_file(),'INSTALL_LOCAL_ACCOUNT')
    pending.unlink()


def local_account_check():
    record=installed_record(initial=False)
    root=Path('/opt/bm')
    path=root/'local-account.json'
    require(not os.path.lexists(root/'local-account.pending.json'),'INSTALL_LOCAL_INCOMPLETE')
    info=path.lstat()
    require(path.resolve()==path and stat.S_ISREG(info.st_mode) and info.st_uid==0
            and info.st_gid==0 and info.st_mode&0o077==0,'INSTALL_LOCAL_ACCOUNT')
    value=json.loads(evidence(path,65536),object_pairs_hook=_unique)
    require(set(value)=={'node','release','username','target','manifest','uid','method','sudo_policy','configured'}
            and all(value[key]==record[key] for key in ('node','release','username','target','manifest'))
            and value['method']=='ubuntu-passwd-local-vt' and value['configured'] is True
            and _account_details(record)=={'uid':value['uid'],'state':'P'}
            and _sudo_policy()==value['sudo_policy'],'INSTALL_LOCAL_ACCOUNT')


def revoke():
    if sys.platform != "linux" or os.geteuid() != 0 or not (STATE / "consumed.json").exists():
        return
    grant = json.loads(evidence(STATE / "consumed.json", 65536), object_pairs_hook=_unique)
    expected = grant["inventory"]["disks"][0]
    name = expected["name"]
    require(properties(name).get("ID_SERIAL") == grant["target"], "INSTALL_CHANGED")
    import fcntl
    fd = os.open("/dev/" + name, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.ioctl(fd, 0x125D, struct.pack("I", 1))
    finally:
        os.close(fd)
    if (STATE / "allow.env").exists():
        (STATE / "allow.env").unlink()


def entry(args):
    from .physicalui import monitor,read_owned,write_state
    actions = {"early": early, "early-launch":early_launch,"monitor":lambda:monitor(STATE),
               "ui-complete":ui_complete,"late-save": save_installation, "late-save-check": late_save_check,
               "in-target-check": lambda: installed_record(initial=True),
               "firstboot-check": lambda: installed_record(initial=False, running=True),
               "packages-before": packages_before, "packages-check": packages_check,
               "install-public-key": install_public_key, "revoke": revoke,
               "local-account-launch":local_account_launch,
               "local-account-setup":local_account_setup,"local-account-check":local_account_check,
               "diagnostics": installer_diagnostics}
    try:
        require(len(args) == 1 and args[0] in actions, "INSTALL_COMMAND")
        actions[args[0]]()
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        code = failure_code(exc)
        if args and args[0] in ('early','early-launch','ui-complete') and (STATE/'display.json').is_file():
            current=read_owned(STATE/'display.json');current.pop('phase',None)
            recovery=('Installation did not finish. Preserve the current SSD; do not erase it again.'
                      if (STATE/'consumed.json').exists() else 'No disk changes. Correct the issue and restart this USB.')
            if code.startswith('INSTALL_TRUST'):recovery='Signed key verification failed. Use a verified USB. Do not enter SSH keys.'
            elif code in ('INSTALL_NODE_POLICY','INSTALL_NODE_HARDWARE'):recovery='This hardware does not match this USB. Use the USB assigned to this node.'
            elif code=='INSTALL_NONEMPTY':recovery='The SSD contains existing data. Installation stopped to preserve it.'
            elif code=='INSTALL_APPROVAL_CANCELED':recovery='Installation cancelled. No disk changes. Restart the USB when ready.'
            elif code=='INSTALL_APPROVAL_TIMEOUT':recovery='Approval timed out. No disk changes. Restart the USB when ready.'
            current.update(reason=code,recovery=recovery)
            write_state(STATE,'STOP',**current)
        print("BM_PHYSICAL_INSTALL_STOP " + code, flush=True)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
