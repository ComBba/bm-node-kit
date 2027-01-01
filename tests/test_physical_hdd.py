"""SSD 한 개와 자료가 있는 HDD를 연결한 설치 경로의 합성 회귀."""
import copy
import base64
import struct
import unittest

from bmkit import physicalinstall as install


def observed():
    return {
        'kind': 'emulation-install', 'node': 'node01', 'release': 'noble-r9700-v1',
        'vendor': 'QEMU', 'board': 'SYNTHETIC BOARD', 'cpu': 'SYNTHETIC CPU', 'secure': True,
        'source': {'serial': '11111111111111111111', 'bytes': 61504880640,
                   'bus': 'usb', 'fstype': 'iso9660', 'readonly': True},
        'disks': [{'name': 'nvme0n1', 'model': 'SYNTHETIC SSD', 'serial': 'SSD_FULL',
                   'short': 'SSD_SHORT', 'bytes': 2000398934016, 'transport': 'nvme',
                   'readonly': True, 'children': [], 'mountpoints': [None], 'signatures': []}],
        'hdds': [{'name': 'sdb', 'model': 'SYNTHETIC HDD', 'serial': 'HDD_FULL',
                  'short': 'HDD_SHORT', 'bytes': 8001563222016, 'transport': 'usb',
                  'rotational': True, 'readonly': True, 'children': [
                      {'name': 'sdb1', 'type': 'part', 'ro': 1, 'mountpoints': [None],
                       'fstype': 'ntfs'}], 'mountpoints': [None], 'signatures': [{'type': 'gpt'}]}]}


class ExistingHdd(unittest.TestCase):
    def test_existing_eight_tb_hdd_does_not_block_the_only_ssd(self):
        value = observed()
        self.assertIs(install.inventory(value, 'node01', value['source']['serial'], value['kind']),
                      value['disks'][0])
        self.assertEqual(install.storage(value['disks'][0])['config'][0]['match'],
                         {'serial': 'SSD_FULL'})

    def test_usb_and_sata_hdds_are_preserved_with_existing_filesystems(self):
        for bus in ('usb', 'sata'):
            value = observed(); value['hdds'][0]['transport'] = bus
            install.inventory(value, 'node01', value['source']['serial'], value['kind'])

    def test_no_ssd_and_two_ssds_still_cannot_be_selected(self):
        for count in (0, 2):
            value = observed(); value['disks'] *= count
            with self.assertRaises(ValueError):
                install.inventory(value, 'node01', value['source']['serial'], value['kind'])

    def test_hdd_and_its_partitions_stay_unmounted_read_only(self):
        for change in ('parent_rw', 'child_rw', 'parent_mounted', 'child_mounted', 'not_hdd'):
            value = observed(); hdd = value['hdds'][0]
            if change == 'parent_rw': hdd['readonly'] = False
            if change == 'child_rw': hdd['children'][0]['ro'] = 0
            if change == 'parent_mounted': hdd['mountpoints'] = ['/data']
            if change == 'child_mounted': hdd['children'][0]['mountpoints'] = ['/data']
            if change == 'not_hdd': hdd['rotational'] = False
            with self.subTest(change=change), self.assertRaises(ValueError):
                install.inventory(value, 'node01', value['source']['serial'], value['kind'])

    def test_classification_uses_rotation_flag_and_not_capacity_or_model(self):
        from bmkit.physicalruntime import classify_disk
        self.assertEqual(classify_disk('nvme', '0'), 'ssd')
        self.assertEqual(classify_disk('sata', '0'), 'ssd')
        self.assertEqual(classify_disk('usb', '1'), 'hdd')
        self.assertEqual(classify_disk('sata', '1'), 'hdd')
        for flag in ('', 'unknown', '2'):
            with self.assertRaises(ValueError): classify_disk('usb', flag)

    def test_short_console_confirmation_does_not_require_a_serial_number(self):
        from bmkit.physicalinstall import console_confirmation
        self.assertEqual(console_confirmation(observed()), 'F10')
        self.assertNotIn('SSD_FULL', console_confirmation(observed()))

    def test_short_confirmation_still_binds_one_ssd_hdds_and_fresh_nonce(self):
        pair=[]
        for index,role in enumerate(('windows','mac')):
            alg=b'ssh-ed25519'; blob=struct.pack('>I',len(alg))+alg+struct.pack('>I',32)+bytes([index])*32
            public='ssh-ed25519 '+base64.b64encode(blob).decode()
            public,fingerprint=install.public_key(public)
            pair.append(dict(role=role,public_key=public,fingerprint=fingerprint))
        value=observed(); nonce='12345678-1234-4234-8234-123456789abc'
        grant=install.console_approve(value,nonce,pair,'F10')
        self.assertEqual(grant['target'],'SSD_FULL')
        self.assertTrue(grant['one_use'])
        for text in ('INSTALL node02','INSTALL','INSTALL node01 ','ERASE node01'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                install.console_approve(value,nonce,pair,text)
        changed=copy.deepcopy(value); changed['hdds'][0]['readonly']=False
        with self.assertRaises(ValueError): install.console_approve(changed,nonce,pair,'F10')
        with self.assertRaises(ValueError): install.console_approve(value,'not-a-nonce',pair,'F10')

    def test_boot_guard_preserves_rotating_disks_without_counting_them_as_ssds(self):
        from bmkit.physicalboot import runtime
        script = runtime()
        self.assertIn('queue/rotational', script)
        self.assertIn('BM_HDD_PRESERVED', script)
        self.assertIn('STOP_EXTRA_DISK', script)
        self.assertIn('readonly_device', script)


if __name__ == '__main__':
    unittest.main()
