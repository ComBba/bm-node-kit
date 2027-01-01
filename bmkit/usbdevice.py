"""Windows 원시 USB 핸들. 유효한 장치 경로와 직접 응답을 확인하며 자동 실행 없음."""
import ctypes
from ctypes import wintypes as w
import os
import re
import struct
from .physical import USB_MODEL,USB_BYTES
from .validation import require


def device_path(value):
    return isinstance(value,str) and bool(re.fullmatch(r'\\\\\.\\PhysicalDrive[0-9]+|\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}',value))


def descriptor(raw):
    require(isinstance(raw,bytes) and len(raw)>=36,'DEVICE_DESCRIPTOR')
    version,size=struct.unpack_from('<II',raw)
    require(36<=version<=size<=len(raw),'DEVICE_DESCRIPTOR')
    def field(offset):
        start=struct.unpack_from('<I',raw,offset)[0]
        require(36<=start<size and b'\0' in raw[start:size],'DEVICE_DESCRIPTOR')
        try:return raw[start:size].split(b'\0',1)[0].decode('ascii').strip()
        except UnicodeDecodeError as error:raise ValueError('DEVICE_DESCRIPTOR') from error
    return {'model':field(12)+' '+field(16),'serial':field(24),'bus':struct.unpack_from('<I',raw,28)[0]}


def extent(raw):
    require(isinstance(raw,bytes) and len(raw)==32 and struct.unpack_from('<I',raw)[0]==1,'VOLUME_EXTENT')
    number,offset,length=struct.unpack_from('<I4xQQ',raw,8)
    require(offset>0 and length>0 and offset%512==length%512==0,'VOLUME_EXTENT')
    return number,offset,length


class Device:
    """쓰기 호출은 bind_disk 이후에만 가능하며 크기 밖 IO와 비정렬 IO를 거부한다."""
    def __init__(self,path,*,write=False,metadata=False,volume=False):
        require(os.name=='nt' and device_path(path) and type(write) is type(metadata) is type(volume) is bool,'DEVICE_PATH')
        require(volume==('Volume{' in path) and not (write and metadata),'DEVICE_PATH')
        self.k=ctypes.WinDLL('kernel32',use_last_error=True);self.handle=None;self.buffer=None
        self.write_access=write;self.bound=False;self.length=None;self.position=0;self.volume=volume
        self.k.CreateFileW.argtypes=(w.LPCWSTR,w.DWORD,w.DWORD,w.LPVOID,w.DWORD,w.DWORD,w.HANDLE);self.k.CreateFileW.restype=w.HANDLE
        self.k.DeviceIoControl.argtypes=(w.HANDLE,w.DWORD,w.LPVOID,w.DWORD,w.LPVOID,w.DWORD,ctypes.POINTER(w.DWORD),w.LPVOID);self.k.DeviceIoControl.restype=w.BOOL
        self.k.CloseHandle.argtypes=(w.HANDLE,);self.k.CloseHandle.restype=w.BOOL
        self.k.VirtualAlloc.argtypes=(w.LPVOID,ctypes.c_size_t,w.DWORD,w.DWORD);self.k.VirtualAlloc.restype=w.LPVOID
        self.k.VirtualFree.argtypes=(w.LPVOID,ctypes.c_size_t,w.DWORD);self.k.VirtualFree.restype=w.BOOL
        self.k.SetFilePointerEx.argtypes=(w.HANDLE,ctypes.c_longlong,ctypes.POINTER(ctypes.c_longlong),w.DWORD);self.k.SetFilePointerEx.restype=w.BOOL
        for name in ('ReadFile','WriteFile'):
            call=getattr(self.k,name);call.argtypes=(w.HANDLE,w.LPVOID,w.DWORD,ctypes.POINTER(w.DWORD),w.LPVOID);call.restype=w.BOOL
        self.k.FlushFileBuffers.argtypes=(w.HANDLE,);self.k.FlushFileBuffers.restype=w.BOOL
        access=0 if metadata else 0x80000000|(0x40000000 if write else 0)
        flags=0 if metadata or volume else 0x20000000|(0x80000000 if write else 0)
        handle=self.k.CreateFileW(path,access,3,None,3,flags,None)
        if handle==w.HANDLE(-1).value:raise ctypes.WinError(ctypes.get_last_error())
        self.handle=handle
        self.buffer=self.k.VirtualAlloc(None,4*1024**2,0x3000,4)
        if not self.buffer:self.close();raise OSError('DEVICE_BUFFER')

    def ioctl(self,code,data=b'',size=8192):
        incoming=ctypes.create_string_buffer(data) if data else None
        outgoing=ctypes.create_string_buffer(size);actual=w.DWORD()
        if not self.k.DeviceIoControl(self.handle,code,incoming,len(data),outgoing,size,ctypes.byref(actual),None):
            raise ctypes.WinError(ctypes.get_last_error())
        require(actual.value<=size,'DEVICE_IOCTL')
        return outgoing.raw[:actual.value]

    def identity(self):
        return descriptor(self.ioctl(0x2d1400,b'\0'*12))

    def bind_disk(self,number,serial):
        self.bound=False;self.length=None
        require(not self.volume and type(number) is int and number>=0,'DEVICE_BINDING')
        require(self.identity()=={'model':USB_MODEL,'serial':serial,'bus':7},'DEVICE_IDENTITY')
        raw=self.ioctl(0x2d1080);require(len(raw)==12,'DEVICE_NUMBER')
        kind,observed,partition=struct.unpack('<III',raw)
        require(kind==7 and observed==number and partition==0,'DEVICE_NUMBER')
        length=self.ioctl(0x7405c);require(len(length)==8 and struct.unpack('<Q',length)[0]==USB_BYTES,'DEVICE_SIZE')
        geometry=self.ioctl(0x70000);require(len(geometry)>=24 and struct.unpack_from('<I',geometry,20)[0]==512,'DEVICE_SECTOR')
        self.bound=True;self.length=USB_BYTES

    def bind_volume(self,number,offset,size):
        self.bound=False;self.length=None
        require(self.volume and extent(self.ioctl(0x560000))==(number,offset,size),'VOLUME_BINDING')
        self.bound=True;self.length=size

    def lock(self):
        require(self.volume and self.bound and self.write_access,'VOLUME_BINDING')
        self.ioctl(0x90018,size=0)

    def dismount(self):
        require(self.volume and self.bound and self.write_access,'VOLUME_BINDING')
        self.ioctl(0x90020,size=0)

    def seek(self,offset,whence=0):
        require(self.bound and type(offset) is int and whence==0 and 0<=offset<=self.length and offset%512==0,'DEVICE_RANGE')
        observed=ctypes.c_longlong()
        if not self.k.SetFilePointerEx(self.handle,offset,ctypes.byref(observed),0):raise ctypes.WinError(ctypes.get_last_error())
        require(observed.value==offset,'DEVICE_POSITION');self.position=offset
        return offset

    def read(self,count):
        require(self.bound and type(count) is int and 0<count<=4*1024**2 and count%512==0 and self.position+count<=self.length,'DEVICE_RANGE')
        actual=w.DWORD()
        if not self.k.ReadFile(self.handle,self.buffer,count,ctypes.byref(actual),None):raise ctypes.WinError(ctypes.get_last_error())
        require(actual.value==count,'DEVICE_SHORT_READ');self.position+=count
        return ctypes.string_at(self.buffer,count)

    def write(self,value):
        require(self.bound and self.write_access and not self.volume and isinstance(value,bytes)
                and 0<len(value)<=4*1024**2 and len(value)%512==0 and self.position+len(value)<=self.length,'DEVICE_RANGE')
        ctypes.memmove(self.buffer,value,len(value));actual=w.DWORD()
        if not self.k.WriteFile(self.handle,self.buffer,len(value),ctypes.byref(actual),None):raise ctypes.WinError(ctypes.get_last_error())
        require(actual.value==len(value),'DEVICE_SHORT_WRITE');self.position+=len(value)
        return len(value)

    def flush(self):
        require(self.bound and self.write_access,'DEVICE_BINDING')
        if not self.k.FlushFileBuffers(self.handle):raise ctypes.WinError(ctypes.get_last_error())

    def close(self):
        if self.buffer:self.k.VirtualFree(self.buffer,0,0x8000);self.buffer=None
        if self.handle is not None:self.k.CloseHandle(self.handle);self.handle=None

    def __enter__(self):return self
    def __exit__(self,*unused):self.close()
