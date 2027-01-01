"""검증된 실물 설치 이미지의 단일 USB 기록. 권한 승격과 자동 실행은 제공하지 않는다."""
import ctypes
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
from .physical import USB_BYTES,usb_target,compare
from .usbpreflight import inventory,_selected,SCRIPT
from .usbdevice import Device,device_path
from .usbfat import inspect as fat_inspect
from .validation import require
from .supply import external_root


def image_contract(value,node,serial):
    require(isinstance(value,dict) and node in ('node01','node02')
            and value.get('kind')=='physical-install' and value.get('node')==node
            and value.get('release')=='noble-r9700-v1' and value.get('usb_serial')==serial
            and isinstance(serial,str) and re.fullmatch('[0-9]{20}',serial),'USB_IMAGE_CONTEXT')
    require(type(value.get('bytes')) is int and 6250332160<=value['bytes']<USB_BYTES and value['bytes']%2048==0
            and isinstance(value.get('sha256'),str) and re.fullmatch('[a-f0-9]{64}',value['sha256'])
            and value.get('internal_write_default') is False and value.get('image_readback') is True
            and value.get('packages')==57 and value.get('boot_validation')=='PASS_VIRTUAL_UEFI_PROTECTED'
            and value.get('efi')=='056ff3b6fb3beebdf108b207ff727ba569088f3e26848bbd93849037f2f4f051','USB_IMAGE_UNVERIFIED')
    keys=value.get('manager_fingerprints')
    require(isinstance(keys,dict) and set(keys)=={'windows','mac'}
            and all(isinstance(fp,str) and re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}',fp) for fp in keys.values())
            and keys['windows']!=keys['mac'],'USB_IMAGE_MANAGERS')
    return value


def write_range(source,target,size,digest,progress=None,attempt=None):
    require(type(size) is int and 0<size<USB_BYTES and size%512==0,'USB_IMAGE_SIZE')
    source.seek(0);target.seek(0);written=0;value=hashlib.sha256()
    while written<size:
        data=source.read(min(4*1024**2,size-written))
        require(isinstance(data,bytes) and len(data)==min(4*1024**2,size-written),'USB_SOURCE_SHORT')
        if attempt:attempt(written,written+len(data))
        require(target.write(data)==len(data),'USB_SHORT_WRITE')
        value.update(data);written+=len(data)
        if progress:progress(written)
    require(source.read(1)==b'' and value.hexdigest()==digest,'USB_SOURCE_CHANGED')
    target.flush()
    return {'bytes':written,'sha256':digest,'flush':True}


def disk_inventory(assignment):
    script=SCRIPT[:SCRIPT.index('$volumes =')]+"[ordered]@{disks=$disks} | ConvertTo-Json -Depth 8 -Compress"
    executable=Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
    result=subprocess.run([str(executable),'-NoProfile','-NonInteractive','-Command',script],input=json.dumps(assignment),
                          capture_output=True,encoding='utf-8',timeout=60)
    require(result.returncode==0,'USB_QUERY')
    return json.loads(result.stdout)['disks']


def locked_source(path):
    """같은 이미지 핸들을 유지하며 Windows의 동시 쓰기·교체를 막는다."""
    require(os.name=='nt' and path.resolve(strict=True)==path and path.is_file() and not path.is_symlink(),'USB_IMAGE_PATH')
    import msvcrt
    k=ctypes.WinDLL('kernel32',use_last_error=True)
    k.CreateFileW.argtypes=(w.LPCWSTR,w.DWORD,w.DWORD,w.LPVOID,w.DWORD,w.DWORD,w.HANDLE);k.CreateFileW.restype=w.HANDLE
    handle=k.CreateFileW(str(path),0x80000000,1,None,3,0x08000000,None)
    if handle==w.HANDLE(-1).value:raise ctypes.WinError(ctypes.get_last_error())
    try:descriptor=msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY)
    except BaseException:
        k.CloseHandle.argtypes=(w.HANDLE,);k.CloseHandle(handle);raise
    return os.fdopen(descriptor,'rb',buffering=0)


def record(image,receipt,node,assignment,pdf,report_path):
    """호출자는 공개키와 별개인 실제 USB 쓰기 승인 및 검증 근거를 먼저 고정해야 한다."""
    require(os.name=='nt' and ctypes.windll.shell32.IsUserAnAdmin()!=0,'USB_UAC_REQUIRED')
    image_contract(receipt,node,assignment[node])
    external_root(report_path.absolute().parent)
    require(not report_path.exists() and not report_path.is_symlink(),'USB_REPORT_EXISTS')
    report={'node':node,'serial':assignment[node],'image':receipt,'bytes_written':0,'status':'FAIL','physical_write':False,
            'started_unix':time.time(),'target_handles':[]}
    report_fd=os.open(report_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_BINARY',0),0o600)
    def save():
        # 배타적으로 만든 동일 핸들만 사용해 경로 교체와 새 사용자 파일 덮어쓰기를 피한다.
        data=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode('utf-8')
        os.lseek(report_fd,0,os.SEEK_SET);position=0
        while position<len(data):
            count=os.write(report_fd,data[position:]);require(count>0,'USB_REPORT_WRITE');position+=count
        os.ftruncate(report_fd,len(data));os.fsync(report_fd)
    def progress(size):report['bytes_written']=size;report['physical_write']=True
    def attempt(start,end):
        report['physical_write']=True;report['last_attempted_range']=[start,end]
        if start==0:save()
    try:
        with locked_source(image) as source:
            require(os.fstat(source.fileno()).st_size==receipt['bytes'] and hashlib.file_digest(source,'sha256').hexdigest()==receipt['sha256'],'USB_IMAGE_CHANGED')
            first=_selected(inventory(assignment,node),assignment,node,pdf)
            second=_selected(inventory(assignment,node),assignment,node,pdf)
            require(first==second,'USB_CHANGED');disk,volume=second;number=disk['number']
            guid=volume.get('guid','').rstrip('\\')
            require(device_path(guid) and 'Volume{' in guid and volume['offset']>0
                    and volume['offset']+volume['bytes']<=USB_BYTES,'USB_VOLUME')
            raw_path='\\\\.\\PhysicalDrive'+str(number)
            report['observed_disk']=disk;report['observed_volume']={key:value for key,value in volume.items() if key!='entries'}
            with Device(guid,write=True,volume=True) as locked:
                locked.bind_volume(number,volume['offset'],volume['bytes']);locked.lock()
                locked.bind_volume(number,volume['offset'],volume['bytes'])
                report['target_handles'].append({'kind':'volume-lock','serial':assignment[node],'path':guid})
                report['locked_fat']=fat_inspect(locked,volume['bytes'],volume['offset'],pdf)
                require(usb_target(disk_inventory(assignment),assignment,node)==number,'USB_CHANGED')
                with Device(raw_path,write=True) as target:
                    target.bind_disk(number,assignment[node]);report['target_handles'].append({'kind':'raw-write-through-unbuffered','serial':assignment[node],'path':raw_path})
                    require(usb_target(disk_inventory(assignment),assignment,node)==number,'USB_CHANGED')
                    locked.dismount();report['locked_dismounted']=True;save()
                    report['write']=write_range(source,target,receipt['bytes'],receipt['sha256'],progress,attempt)
                    save()
                # 쓰기 핸들은 닫고 대상 볼륨 잠금은 유지한 채 비버퍼 읽기 핸들을 새로 연다.
                with Device(raw_path) as reread:
                    reread.bind_disk(number,assignment[node]);report['target_handles'].append({'kind':'raw-reopen-unbuffered-read','serial':assignment[node],'path':raw_path})
                    report['readback']=compare(source,reread,receipt['bytes'],receipt['sha256'])
                    reread.bind_disk(number,assignment[node])
                report['status']='PASS';report['completed_unix']=time.time();save()
    except BaseException as error:
        report['error']=type(error).__name__+':'+str(error);save();raise
    finally:
        os.close(report_fd)
    return report
