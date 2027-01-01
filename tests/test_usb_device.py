"""원시 Windows 장치의 독립 식별 응답과 단일 볼륨 매핑 합성 시험."""
import struct,unittest

class UsbDevice(unittest.TestCase):
    def test_bound_disk_requires_whole_device_number_size_and_sector_response(self):
        from bmkit.usbdevice import Device
        serial="11111111111111111111"
        device=Device.__new__(Device);device.volume=False;device.bound=False
        device.identity=lambda:{'model':'USB SanDisk 3.2Gen1','serial':serial,'bus':7}
        values={0x2d1080:struct.pack('<III',7,3,0),0x7405c:struct.pack('<Q',61504880640),
                0x70000:struct.pack('<qIIII',0,11,255,63,512)}
        device.ioctl=lambda code:values[code]
        device.bind_disk(3,serial)
        self.assertTrue(device.bound)
        for code,value in ((0x2d1080,struct.pack('<III',7,4,0)),(0x7405c,struct.pack('<Q',500)),
                           (0x70000,struct.pack('<qIIII',0,11,255,63,4096))):
            old=values[code];values[code]=value
            with self.assertRaises(ValueError):device.bind_disk(3,serial)
            values[code]=old
    def test_descriptor_requires_exact_serial_model_and_usb_bus(self):
        from bmkit.usbdevice import descriptor
        raw=bytearray(128);struct.pack_into('<II',raw,0,36,128)
        at=36
        for offset,value in ((12,b'USB'),(16,b'SanDisk 3.2Gen1'),(24,b'11111111111111111111')):
            struct.pack_into('<I',raw,offset,at);raw[at:at+len(value)+1]=value+b'\0';at+=len(value)+1
        struct.pack_into('<I',raw,28,7)
        result=descriptor(bytes(raw));self.assertEqual(result,{'model':'USB SanDisk 3.2Gen1','serial':'11111111111111111111','bus':7})
        struct.pack_into('<I',raw,24,500)
        with self.assertRaises(ValueError):descriptor(bytes(raw))
    def test_volume_must_have_one_extent_and_exact_observed_mapping(self):
        from bmkit.usbdevice import extent
        raw=struct.pack('<II II QQ',1,0,3,0,1048576,61503832064)
        self.assertEqual(extent(raw),(3,1048576,61503832064))
        for changed in (raw[:20],struct.pack('<I',2)+raw[4:]):
            with self.assertRaises(ValueError):extent(changed)
    def test_device_path_accepts_only_local_raw_disk_or_volume_guid(self):
        from bmkit.usbdevice import device_path
        self.assertTrue(device_path('\\\\.\\PhysicalDrive12'))
        self.assertTrue(device_path('\\\\?\\Volume{12345678-1234-1234-1234-123456789abc}'))
        for value in ('C:\\user.dat','\\\\remote\\PhysicalDrive1','\\\\.\\PhysicalDrive-1','\\\\.\\C:'):
            self.assertFalse(device_path(value))

if __name__=='__main__':unittest.main()
