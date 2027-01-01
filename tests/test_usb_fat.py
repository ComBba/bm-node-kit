"""잠금 뒤 FAT32 루트와 원본 PDF를 읽는 합성 시험. 실물 쓰기 없음."""
import hashlib,io,struct,unittest

def fixture():
    data=bytearray((1056+65525)*512)
    data[:3]=b'\xeb\x58\x90';data[11:13]=struct.pack('<H',512);data[13]=1
    struct.pack_into('<H',data,14,32);data[16]=2;struct.pack_into('<I',data,28,2048)
    struct.pack_into('<I',data,32,len(data)//512);struct.pack_into('<I',data,36,512)
    struct.pack_into('<I',data,44,2);data[82:90]=b'FAT32   ';data[510:512]=b'\x55\xaa'
    for base in (32*512,(32+512)*512):
        for cluster in (2,3,4):struct.pack_into('<I',data,base+cluster*4,0xfffffff)
    def entry(name,alias,attrs,cluster,size):
        checksum=0
        for byte in alias:checksum=(((checksum&1)<<7)+(checksum>>1)+byte)&255
        utf=name.encode('utf-16le')+b'\0\0'
        utf+=b'\xff'*(-len(utf)%26);out=[]
        for i in reversed(range(len(utf)//26)):
            row=bytearray(32);row[0]=i+1|(0x40 if i==len(utf)//26-1 else 0);row[11]=15;row[13]=checksum
            chunk=utf[i*26:(i+1)*26];row[1:11]=chunk[:10];row[14:26]=chunk[10:22];row[28:32]=chunk[22:];out.append(row)
        row=bytearray(32);row[:11]=alias;row[11]=attrs;struct.pack_into('<H',row,26,cluster);struct.pack_into('<I',row,28,size);out.append(row)
        return b''.join(out)
    root=entry('System Volume Information',b'SYSTEM~1   ',16,3,0)+entry('Introducing the New SANDISK App.pdf',b'INTROD~1PDF',32,4,3)
    data[1056*512:1056*512+len(root)]=root;data[(1056+2)*512:(1056+2)*512+3]=b'pdf'
    return data,{'bytes':3,'sha256':hashlib.sha256(b'pdf').hexdigest()}

class UsbFat(unittest.TestCase):
    def test_locked_volume_root_and_pdf_match_without_reading_private_directory(self):
        from bmkit.usbfat import inspect
        data,pdf=fixture();result=inspect(io.BytesIO(data),len(data),1048576,pdf)
        self.assertEqual(result['pdf'],pdf);self.assertEqual(result['entries'],2)
    def test_added_file_changed_pdf_or_lfn_checksum_is_refused(self):
        from bmkit.usbfat import inspect
        for kind in ('file','pdf','lfn'):
            data,pdf=fixture()
            if kind=='file':
                at=1056*512+7*32;data[at:at+11]=b'NEW     TXT';data[at+11]=32
            elif kind=='pdf':data[(1056+2)*512]=0
            else:data[1056*512+13]^=1
            with self.assertRaises(ValueError,msg=kind):inspect(io.BytesIO(data),len(data),1048576,pdf)
    def test_wrong_extent_fat_mirror_or_sector_size_is_refused(self):
        from bmkit.usbfat import inspect
        for kind in ('extent','fat','sector'):
            data,pdf=fixture();size=len(data)
            if kind=='extent':size-=512
            elif kind=='fat':data[(32+512)*512+4*4]^=1
            else:struct.pack_into('<H',data,11,4096)
            with self.assertRaises(ValueError,msg=kind):inspect(io.BytesIO(data),size,1048576,pdf)

if __name__=='__main__':unittest.main()
