"""잠긴 FAT32 볼륨을 읽어 루트 두 항목과 원본 PDF만 대조한다. 쓰기 없음."""
import hashlib
import struct
from .physical import PDF,usb_files
from .validation import require


def inspect(stream, size, offset, pdf):
    def read(at,count):
        require(type(at) is int and type(count) is int and at>=0 and count>0
                and at+count<=size and at%512==count%512==0,'FAT_RANGE')
        stream.seek(at);value=stream.read(count)
        require(isinstance(value,bytes) and len(value)==count,'FAT_READ')
        return value
    boot=read(0,512)
    def u16(at):return struct.unpack_from('<H',boot,at)[0]
    def u32(at):return struct.unpack_from('<I',boot,at)[0]
    sectors=u32(32);reserved=u16(14);fat=u32(36);cluster=boot[13]
    require(boot[510:512]==b'\x55\xaa' and boot[82:90]==b'FAT32   ' and u16(11)==512
            and cluster in (1,2,4,8,16,32,64,128) and reserved>=32 and boot[16]==2
            and u16(17)==u16(19)==u16(22)==0 and u16(40)&0x80==0 and u16(42)==0
            and offset%512==0 and u32(28)==offset//512 and sectors*512==size,'FAT_BOOT')
    first=reserved+2*fat;clusters=(sectors-first)//cluster;unit=cluster*512
    require(65525<=clusters<0xffffff5 and fat*512>=(clusters+2)*4,'FAT_SIZE')
    def next_cluster(number):
        require(2<=number<clusters+2,'FAT_CLUSTER')
        sector=number*4//512;within=number*4%512
        a=read((reserved+sector)*512,512);b=read((reserved+fat+sector)*512,512)
        require(a==b,'FAT_MIRROR')
        return struct.unpack_from('<I',a,within)[0]&0xfffffff
    def chain(number,limit):
        seen=set()
        while True:
            require(2<=number<clusters+2 and number not in seen and len(seen)<limit,'FAT_CHAIN')
            seen.add(number);yield read((first+(number-2)*cluster)*512,unit)
            number=next_cluster(number)
            if number>=0xffffff8:return
    directory=b''.join(chain(u32(44),64));long=[];entries=[];label=0
    for at in range(0,len(directory),32):
        row=directory[at:at+32]
        if row[0]==0:
            require(not long,'FAT_LFN');break
        if row[0]==0xe5:
            require(not long,'FAT_LFN');continue
        if row[11]==15:
            require(row[12]==0 and row[26:28]==b'\0\0','FAT_LFN')
            long.append(row);continue
        if row[11]&8:
            require(not long and row[11]==8 and row[20:22]==row[26:28]==b'\0\0'
                    and row[28:32]==b'\0'*4 and label==0,'FAT_LABEL')
            label+=1;continue
        require(row[11]&0xc0==0,'FAT_ENTRY')
        checksum=0
        for byte in row[:11]:checksum=(((checksum&1)<<7)+(checksum>>1)+byte)&255
        require(long and len(long)<=20,'FAT_LFN')
        for index,part in enumerate(long):
            require(part[0]==len(long)-index+(0x40 if index==0 else 0) and part[13]==checksum,'FAT_LFN')
        encoded=b''.join(part[1:11]+part[14:26]+part[28:32] for part in reversed(long));long=[]
        try:name=encoded.decode('utf-16le').split('\0',1)[0]
        except UnicodeDecodeError as error:raise ValueError('FAT_LFN') from error
        require(name not in [p['name'] for p in entries] and '/' not in name and '\\' not in name,'FAT_NAME')
        number=(struct.unpack_from('<H',row,20)[0]<<16)|struct.unpack_from('<H',row,26)[0]
        length=struct.unpack_from('<I',row,28)[0];is_directory=bool(row[11]&16)
        item={'name':name,'directory':is_directory,'reparse':False}
        if name==PDF:
            require(not is_directory and length==pdf['bytes'] and 0<length<=16*1024**2,'FAT_PDF')
            content=b''.join(chain(number,(length+unit-1)//unit))
            require(len(content)==((length+unit-1)//unit)*unit,'FAT_PDF')
            item.update(bytes=length,sha256=hashlib.sha256(content[:length]).hexdigest())
        else:
            require(name=='System Volume Information' and is_directory and length==0 and 2<=number<clusters+2,'FAT_NEW_FILES')
        entries.append(item)
    usb_files(entries,pdf)
    return {'entries':len(entries),'pdf':pdf,'filesystem':'FAT32','status':'PASS'}
