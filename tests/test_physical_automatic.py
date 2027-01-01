"""소유자가 요구한 자동 식별과 F10 단일 승인 계약."""
import copy
import unittest


class AutomaticHardware(unittest.TestCase):
    def setUp(self):
        from bmkit.physicaltrust import validate_hardware
        self.validate = validate_hardware
        self.policy = {'node':'node01','kind':'emulation-install','release':'noble-r9700-v1',
            'usb_serial':'11111111111111111111','hardware':{
            'identification':'model-capacity-transport-unique','board_models':['SYNTHETIC BOARD'],
            'cpu_models':['SYNTHETIC CPU'],'ssd_models':['SYNTHETIC SSD'],
            'ssd_bytes':2000398934016,'ssd_transport':'nvme','hdd_models':['SYNTHETIC HDD'],
            'hdd_bytes':8001563222016,'hdd_transports':['sata','usb']}}
        self.observed = {'node':'node01','kind':'emulation-install','release':'noble-r9700-v1',
            'vendor':'QEMU','board':'SYNTHETIC BOARD','cpu':'SYNTHETIC CPU','secure':True,
            'source':{'serial':'11111111111111111111','bytes':61504880640,'bus':'usb','fstype':'iso9660','readonly':True},
            'disks':[{'name':'nvme0n1','model':'SYNTHETIC SSD','serial':'AUTOMATIC_FULL_ID',
                'short':'AUTOMATIC_ID','bytes':2000398934016,'transport':'nvme','readonly':True,
                'children':[],'mountpoints':[None],'signatures':[]}],
            'hdds':[]}
    def test_registered_model_capacity_bus_is_enough_without_preregistered_serial(self):
        self.assertEqual(self.validate(self.policy,self.observed)['serial'],'AUTOMATIC_FULL_ID')
        hdd=dict(name='sdb',model='SYNTHETIC HDD',serial='AUTOMATIC_HDD_ID',short='HDD_ID',
                 bytes=8001563222016,transport='sata',rotational=True,readonly=True,
                 children=[],mountpoints=[None],signatures=[{'type':'gpt'}])
        self.observed['hdds']=[hdd]
        self.assertEqual(self.validate(self.policy,self.observed)['name'],'nvme0n1')
    def test_other_node_unknown_model_and_capacity_mismatch_are_rejected(self):
        for case in ('node','board','cpu','ssd_model','ssd_size','extra_ssd'):
            value=copy.deepcopy(self.observed)
            if case=='node':value['node']='node02'
            if case=='board':value['board']='OTHER BOARD'
            if case=='cpu':value['cpu']='OTHER CPU'
            if case=='ssd_model':value['disks'][0]['model']='OTHER SSD'
            if case=='ssd_size':value['disks'][0]['bytes']+=512
            if case=='extra_ssd':value['disks']*=2
            with self.subTest(case=case),self.assertRaises(ValueError):self.validate(self.policy,value)


class OneF10Approval(unittest.TestCase):
    def setUp(self):
        from bmkit.physicalui import ApprovalGate
        self.Gate=ApprovalGate
    def test_enter_and_typed_commands_never_approve(self):
        gate=self.Gate(timeout=10);gate.begin(0)
        for text in (b'\r',b'\n',b'NODE node01\n',b'F10',b'INSTALL\n'):
            self.assertIsNone(gate.feed(text,1))
        self.assertEqual(gate.feed(b'\x1b[21~',2),'F10')
    def test_old_and_held_f10_are_discarded_until_keyboard_is_quiet(self):
        gate=self.Gate(timeout=10);gate.begin(0)
        for index in range(8):self.assertIsNone(gate.feed(b'\x1b[21~',index/10))
        self.assertIsNone(gate.poll(1.3))
        self.assertEqual(gate.feed(b'\x1b[21~',1.4),'F10')
    def test_fragmented_f10_is_accepted_once(self):
        gate=self.Gate(timeout=10);gate.begin(0)
        self.assertIsNone(gate.feed(b'\x1b[',1))
        self.assertEqual(gate.feed(b'21~',1.05),'F10')
    def test_cancel_and_timeout_do_not_approve(self):
        gate=self.Gate(timeout=2);gate.begin(0)
        self.assertEqual(gate.feed(b'\x03',1),'CANCEL')
        gate=self.Gate(timeout=2);gate.begin(0)
        self.assertEqual(gate.poll(2.1),'TIMEOUT')
        self.assertEqual(gate.feed(b'\x1b[21~',3),'TIMEOUT')
    def test_console_switch_disarms_old_input(self):
        gate=self.Gate(timeout=10);gate.begin(0);gate.poll(1)
        gate.pause(2)
        self.assertIsNone(gate.feed(b'\x1b[21~',2.1))
        self.assertEqual(gate.feed(b'\x1b[21~',3),'F10')


if __name__=='__main__':unittest.main()
