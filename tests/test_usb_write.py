"""USB 쓰기 전 실물 이미지 계약과 기록 범위 시험. 장치 접근은 없다."""
import copy,hashlib,io,unittest,json,tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

class UsbWrite(unittest.TestCase):
    def test_only_full_verified_physical_image_bound_to_selected_node_is_accepted(self):
        from bmkit.usbwrite import image_contract
        row={'kind':'physical-install','node':'node02','release':'noble-r9700-v1','usb_serial':'22222222222222222222',
             'bytes':6645743616,'sha256':'a'*64,'packages':57,'internal_write_default':False,'image_readback':True,
             'boot_validation':'PASS_VIRTUAL_UEFI_PROTECTED','efi':'056ff3b6fb3beebdf108b207ff727ba569088f3e26848bbd93849037f2f4f051',
             'manager_fingerprints':{'windows':'SHA256:'+'A'*43,'mac':'SHA256:'+'B'*43}}
        self.assertEqual(image_contract(row,'node02',row['usb_serial']),row)
        for key,value in [('kind','emulation-install'),('node','node01'),('bytes',126091264),('internal_write_default',True),
                          ('boot_validation','NOT_RUN'),('image_readback',False),('packages',56),('efi','b'*64),('usb_serial','1'*20),
                          ('manager_fingerprints',None),('manager_fingerprints',{'windows':'SHA256:'+'A'*43}),
                          ('manager_fingerprints',{'windows':'SHA256:'+'A'*43,'mac':'SHA256:'+'A'*43})]:
            bad=copy.deepcopy(row);bad[key]=value
            with self.assertRaises(ValueError,msg=key):image_contract(bad,'node02',row['usb_serial'])
    def test_recorded_range_flushes_and_refuses_source_change_or_short_write(self):
        from bmkit.usbwrite import write_range
        class Target(io.BytesIO):
            flushed=False
            def flush(self):self.flushed=True;super().flush()
        source=b'a'*1024;expected=hashlib.sha256(source).hexdigest();target=Target()
        self.assertEqual(write_range(io.BytesIO(source),target,len(source),expected)['bytes'],len(source))
        self.assertEqual(target.getvalue(),source);self.assertTrue(target.flushed)
        for changed in (source[:-1],source+b'extra',b'b'*1024):
            with self.assertRaises(ValueError):write_range(io.BytesIO(changed),Target(),len(source),expected)
        class Short(Target):
            def write(self,value):return super().write(value[:-512])
        attempts=[]
        with self.assertRaises(ValueError):
            write_range(io.BytesIO(source),Short(),len(source),expected,attempt=lambda start,end:attempts.append((start,end)))
        self.assertEqual(attempts,[(0,1024)])

    def test_only_selected_handles_are_used_and_flush_close_precede_readback(self):
        from bmkit import usbwrite as api
        assignment={'node01':'1'*20,'node02':'2'*20};serial=assignment['node02']
        pdf={'bytes':3,'sha256':hashlib.sha256(b'pdf').hexdigest()}
        disk={'number':3,'serial':serial,'model':'USB SanDisk 3.2Gen1','bytes':61504880640,'bus':'USB','boot':False,'system':False,'online':True,'readonly':False}
        volume={'serial':serial,'number':3,'partition':1,'letter':'Z','filesystem':'FAT32','guid':'\\\\?\\Volume{12345678-1234-1234-1234-123456789abc}\\','offset':1048576,'bytes':61503832064,'entries':[{'name':'System Volume Information','directory':True,'reparse':False},{'name':'Introducing the New SANDISK App.pdf','directory':False,'reparse':False,**pdf}]}
        original=b'a'*1024;events=[];memory=io.BytesIO()
        class FakeDevice:
            def __init__(self,path,write=False,volume=False):self.path=path;self.w=write;self.v=volume;events.append(('open',path,write,volume))
            def bind_volume(self,*args):events.append(('bind-volume',args))
            def bind_disk(self,*args):events.append(('bind-disk',args))
            def lock(self):events.append(('lock',))
            def dismount(self):events.append(('dismount',))
            def seek(self,*args):return memory.seek(*args)
            def write(self,value):events.append(('write',len(value)));return memory.write(value)
            def read(self,count):return memory.read(count)
            def flush(self):events.append(('flush',))
            def __enter__(self):return self
            def __exit__(self,*args):events.append(('close',self.w,self.v))
        with tempfile.TemporaryDirectory() as folder:
            image=Path(folder)/'source.iso';image.write_bytes(original);report=Path(folder)/'result.json'
            receipt={'bytes':1024,'sha256':hashlib.sha256(original).hexdigest()}
            with patch.object(api.os,'name','nt'),patch.object(api.ctypes,'windll',SimpleNamespace(shell32=SimpleNamespace(IsUserAnAdmin=lambda:1)),create=True),patch.object(api,'image_contract'),patch.object(api,'Device',FakeDevice),patch.object(api,'locked_source',lambda path:path.open('rb')),patch.object(api,'inventory',return_value={'disks':[disk],'volumes':[volume]}),patch.object(api,'disk_inventory',return_value=[disk]),patch.object(api,'fat_inspect',return_value={'status':'PASS'}):
                result=api.record(image,receipt,'node02',assignment,pdf,report)
            self.assertEqual(result['status'],'PASS');self.assertEqual(json.loads(report.read_text())['readback']['status'],'PASS')
        opens=[e for e in events if e[0]=='open'];self.assertEqual(len(opens),3)
        self.assertEqual(opens[1][1],opens[2][1]);self.assertTrue(opens[1][2]);self.assertFalse(opens[2][2])
        self.assertLess(events.index(('flush',)),events.index(('close',True,False)))
        self.assertLess(events.index(('close',True,False)),events.index(opens[2]))
        self.assertEqual(memory.getvalue(),original)

if __name__=='__main__':unittest.main()
