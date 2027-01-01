"""부팅 로그와 분리된 로컬 VT의 설치 상태 화면과 F10 일회 승인."""
import json
import os
from pathlib import Path
import re
import select
import stat
import struct
import sys
import time

from .validation import require


class ApprovalGate:
    def __init__(self, timeout=3600, quiet=0.5):
        self.timeout=timeout;self.quiet=quiet;self.started=None;self.last=0
        self.armed=False;self.buffer=b'';self.escape_at=None;self.result=None
    def begin(self, now):
        self.started=now;self.pause(now);self.result=None
    def pause(self, now):
        self.last=now;self.armed=False;self.buffer=b'';self.escape_at=None
    def poll(self, now):
        if self.result:return self.result
        if self.started is None:return None
        if now-self.started>=self.timeout:self.result='TIMEOUT'
        elif self.buffer==b'\x1b' and self.escape_at is not None and now-self.escape_at>=0.25:
            self.result='CANCEL'
        elif now-self.last>=self.quiet:self.armed=True
        return self.result
    def feed(self, data, now):
        previous=self.poll(now)
        if previous:return previous
        if not self.armed:
            self.last=now;self.buffer=b'';return None
        for byte in data:
            if byte==3:self.result='CANCEL';break
            if byte==27:
                self.buffer=b'\x1b';self.escape_at=now;continue
            if self.buffer:
                self.buffer+=bytes((byte,))
                if self.buffer==b'\x1b[21~':self.result='F10';break
                if not b'\x1b[21~'.startswith(self.buffer):
                    self.buffer=b'';self.escape_at=None
        return self.result


def write_state(root, phase, **fields):
    require(root.is_absolute() and root.resolve()==root and root.is_dir(), 'INSTALL_UI_STATE')
    value={'phase':phase,**fields}
    data=(json.dumps(value,sort_keys=True)+'\n').encode()
    pending=root/'display.pending'
    fd=os.open(pending,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
    with os.fdopen(fd,'wb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
    pending.replace(root/'display.json')
    return value


def read_owned(path):
    info=path.lstat()
    require(path.resolve()==path and stat.S_ISREG(info.st_mode) and info.st_uid==0
            and info.st_mode&0o077==0 and info.st_size<=128*1024,'INSTALL_UI_STATE')
    return json.loads(path.read_text())


def publish_once(root, name, value):
    final=root/name;pending=root/(name+'.pending')
    fd=os.open(pending,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as stream:
        json.dump(value,stream);stream.flush();os.fsync(stream.fileno())
    os.link(pending,final)
    pending.unlink()


def foreground(fd):
    import fcntl
    values=fcntl.ioctl(fd,0x5603,bytes(6))
    return struct.unpack('HHH',values)[0]==os.minor(os.fstat(fd).st_rdev)


def lines(value):
    phase=value.get('phase','VERIFY_USB')
    result=['BM NODE KIT - AUTOMATIC INSTALLATION','',
            'Node: '+str(value.get('node','Detecting from USB')),
            'Host: '+str(value.get('hostname','Preparing')), '',
            'Stage: '+phase.replace('_',' ')]
    if value.get('board'):result+=['Board: '+value['board']]
    if value.get('cpu'):result+=['CPU: '+value['cpu']]
    ssd=value.get('ssd')
    if ssd:result+=['','INSTALL SSD: '+ssd['model'],f"Capacity: {ssd['bytes']/10**12:.2f} TB"]
    for hdd in value.get('hdds',[]):
        result+=['','KEEP HDD: '+str(hdd['model']),f"Capacity: {hdd['bytes']/10**12:.2f} TB - READ ONLY"]
    if value.get('manager_keys_verified'):result+=['','Windows + Mac public keys: VERIFIED (2)']
    done=value.get('verified_bytes');total=value.get('total_bytes')
    if type(done)is int and type(total)is int and total>0:
        result+=['',f'Checked: {done*100/total:.1f}% ({done/10**9:.1f} / {total/10**9:.1f} GB)']
    if phase=='READY':result+=['','F10: INSTALL UBUNTU ON THE SSD ABOVE','Esc: CANCEL. HDD WILL NOT BE CHANGED.','Do not type a node name, SSH key or commands.']
    elif phase=='STOP':result+=['','STOP: '+str(value.get('reason','Validation failed')),
                               str(value.get('recovery','No disk changes. Restart USB after correcting this issue.'))]
    elif phase=='INSTALLING':result+=['','Installing automatically. Keep USB and power connected.',
                                     'Wait for the owner password screen.']
    elif phase=='COMPLETE':result+=['','Installation complete. Restarting into Ubuntu.']
    else:result+=['',str(value.get('action','Automatic verification is running. Please wait.'))]
    if 'elapsed_seconds' in value:result+=['Elapsed: '+str(value['elapsed_seconds'])+' seconds']
    return result


def render(value, output=sys.stdout):
    import textwrap
    try:width,height=os.get_terminal_size(output.fileno())
    except (OSError,AttributeError):width,height=80,25
    if width<40 or height<20:width,height=80,25
    rows=[]
    for line in lines(value):
        rows+=textwrap.wrap(line,max(20,width-2),break_long_words=True) or ['']
    rows=rows[:max(10,height-1)]
    output.write('\x1b[?25l\x1b[2J\x1b[H'+'\r\n'.join(rows)+'\r\n');output.flush()


def monitor(root):
    from .localaccount import terminal
    import termios
    import tty
    terminal()
    require(os.minor(os.fstat(0).st_rdev)>1,'INSTALL_UI_BOOT_CONSOLE')
    old=termios.tcgetattr(0)
    tty.setraw(0,when=termios.TCSAFLUSH)
    owner={'pid':os.getpid(),'tty':os.ttyname(0),'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip()}
    publish_once(root,'monitor.json',owner)
    gate=ApprovalGate();generation=None;sent=False;last_draw=0;was_active=False;phase_started=time.monotonic()
    try:
        while True:
            now=time.monotonic();value=read_owned(root/'display.json');active=foreground(0)
            current=(value.get('nonce'),value.get('phase'))
            if current!=generation:
                generation=current;sent=False;gate=ApprovalGate(timeout=value.get('approval_timeout',3600))
                termios.tcflush(0,termios.TCIFLUSH)
                if value.get('phase')=='READY':gate.begin(now)
                last_draw=0;phase_started=now
            if active and not was_active:
                termios.tcflush(0,termios.TCIFLUSH);gate.pause(now);last_draw=0
            if not active:gate.pause(now)
            if active and now-last_draw>=1:
                value['elapsed_seconds']=int(now-phase_started)
                render(value);last_draw=now
            available=select.select([0],[],[],0.1)[0]
            data=os.read(0,64) if available else b''
            decision=None
            if value.get('phase')=='READY' and active and not sent:
                decision=gate.feed(data,now) if data else gate.poll(now)
            if decision:
                event={name:value[name] for name in ('nonce','manifest','observed_sha256')}
                event.update(decision=decision,monitor_pid=os.getpid(),tty=owner['tty'])
                publish_once(root,'approval.json',event)
                sent=True
            was_active=active
    finally:
        termios.tcsetattr(0,termios.TCSAFLUSH,old)
        sys.stdout.write('\x1b[?25h');sys.stdout.flush()
