"""암호 값을 받지 않는 로컬 VT 전용 표준 passwd 실행."""
import os
import re
import stat
import struct
import subprocess
import sys

from .validation import require


def launch_password():
    """1번 부팅 콘솔을 제외한 빈 VT만 표준 openvt에 맡긴다."""
    require(sys.platform=='linux' and os.geteuid()==0,'INSTALL_LOCAL_VT')
    import fcntl
    fd=os.open('/dev/tty0',os.O_RDWR|os.O_NOCTTY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        require(stat.S_ISCHR(info.st_mode) and os.major(info.st_rdev)==4
                and os.minor(info.st_rdev)==0,'INSTALL_LOCAL_VT')
        active,_,occupied=struct.unpack('HHH',fcntl.ioctl(fd,0x5603,bytes(6)))
        available=[number for number in range(2,16)
                   if number!=active and not occupied&(1<<number)]
        require(available,'INSTALL_LOCAL_VT_UNAVAILABLE')
        result=subprocess.run(['/usr/bin/openvt','--console',str(available[0]),'--switch','--wait','--',
            '/usr/bin/python3','-IB','/opt/bm/entry.py','local-account-setup'],stdin=subprocess.DEVNULL)
        require(result.returncode==0,'INSTALL_LOCAL_VT_COMMAND')
    finally:os.close(fd)


def validate_username(value):
    require(isinstance(value,str) and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}',value),
            'INSTALL_LOCAL_USER')
    return value


def terminal():
    require(sys.platform=='linux' and os.geteuid()==0 and os.isatty(0), 'INSTALL_LOCAL_TTY')
    info=os.fstat(0)
    number=os.minor(info.st_rdev)
    require(stat.S_ISCHR(info.st_mode) and os.major(info.st_rdev)==4 and 1<=number<=63
            and os.ttyname(0)=='/dev/tty'+str(number)
            and os.tcgetpgrp(0)==os.getpgrp(), 'INSTALL_LOCAL_TTY')


def set_password(username,notify=None):
    """stdin을 읽지 않는다. 키보드 입력은 native passwd와 로컬 VT 사이에만 흐른다."""
    user=validate_username(username)
    terminal()
    import termios
    previous=termios.tcgetattr(0)
    hidden=previous[:]
    hidden[3]&=~(termios.ECHO|termios.ECHONL)
    termios.tcflush(0,termios.TCIFLUSH)
    termios.tcsetattr(0,termios.TCSANOW,hidden)
    try:
        if notify:notify()
        try:
            result=subprocess.run(['/usr/bin/passwd',user],stdin=0,stdout=0,stderr=0,
                                  env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin',
                                       'LANG':'C.UTF-8','LC_ALL':'C.UTF-8','TERM':'linux'})
        except KeyboardInterrupt:
            require(False,'INSTALL_LOCAL_PASSWORD_CANCELED')
        require(result.returncode==0,'INSTALL_LOCAL_PASSWORD_CANCELED'
                if result.returncode in (-2,130) else 'INSTALL_LOCAL_PASSWORD_FAILED')
    finally:
        termios.tcflush(0,termios.TCIFLUSH)
        termios.tcsetattr(0,termios.TCSAFLUSH,previous)
