#!/bin/bash
# 빈 가상 디스크에 설치한 최초 인계에서만 실행한다.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
test "$(cat /sys/class/dmi/id/sys_vendor)" = QEMU
grep -qxE 'LAB-BOARD-0[12]' /sys/class/dmi/id/board_name
test -c /dev/virtio-ports/org.bmkit.lab
trap 'echo "BM_LATE_FAIL_$LINENO" > /dev/ttyS0' ERR
if [[ $# == 0 ]]; then
  exec >/dev/ttyS0 2>&1
  echo BM_LATE_START
  test "$(sha256sum /cdrom/bm/manifest.json | cut -d' ' -f1)" = "$(cat /run/bm-lab-grant)"
  test "$(findmnt -n -o SOURCE /target)" = /dev/nvme0n1p2
  test ! -e /target/opt/bm
  test ! -e /target/usr/sbin/sshd
  mkdir /target/opt/bm
  cp -R /cdrom/bm/. /target/opt/bm/
  cp /run/bm-lab-grant /target/opt/bm/grant
  curtin in-target --target=/target -- bash /opt/bm/late.sh in-target
  echo BM_LATE_OK
  exit 0
fi

test "$1" = in-target
cd /opt/bm
test "$(sha256sum manifest.json | cut -d' ' -f1)" = "$(cat grant)"
test ! -e /usr/sbin/sshd
test ! -e /etc/ssh/sshd_config.d/00-bm-lab.conf
test ! -e /etc/ssh/bm-lab
test ! -e /usr/local/bin/codex
test ! -e /etc/systemd/system/bm-firstboot.service
python3 -IB -c 'import runpy; runpy.run_path("labguard.py")["installed_home"](initial=True)'
echo BM_HOME_VERIFIED
mkdir /opt/bm/consumed
cd kit
sha256sum --quiet -c files.sha256
echo BM_LATE_APT
apt-get -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=- \
  --no-install-recommends --no-remove -y install ./apt/debs/*.deb >/var/log/bm-apt.log 2>&1
test -z "$(dpkg --audit)"
test -x /usr/lib/openssh/sftp-server
test -x /usr/bin/ssh-keygen
echo BM_LATE_SSH
mkdir -p /run/sshd /etc/ssh/sshd_config.d
mkdir /etc/ssh/bm-lab
ssh-keygen -A >/dev/null
ssh-keygen -lf /opt/bm/lab-key.pub >/dev/null
install -m 0644 /opt/bm/lab-key.pub /etc/ssh/bm-lab/bluemango
set -o noclobber
cat > /etc/ssh/sshd_config.d/00-bm-lab.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2 /etc/ssh/bm-lab/%u
EOF
/usr/sbin/sshd -t
systemctl enable ssh.service
echo BM_LATE_TOOLS
# 빌드 측 umask와 무관하게 검증된 공개 아카이브 하나만 읽을 수 있게 만든다.
mirror=/opt/bm/node-v24.22.3-linux-x64.tar.gz
archive=node/v24.22.3/node-v24.22.3-linux-x64.tar.gz
if [[ -e "$mirror" || -L "$mirror" ]]; then exit 1; fi
(umask 022; set -C; cat "$archive" > "$mirror")
cmp "$archive" "$mirror"
mkdir /opt/bm/codex /opt/bm/node
tar -xzf codex/codex-package-x86_64-unknown-linux-musl.tar.gz -C /opt/bm/codex
tar -xzf "$mirror" -C /opt/bm/node --strip-components=1
ln -s /opt/bm/codex/bin/codex /usr/local/bin/codex
test "$(codex --version)" = "codex-cli 0.180.0"
test "$(/opt/bm/node/bin/node --version)" = v24.22.3
install -m 0644 /opt/bm/bm-firstboot.service /etc/systemd/system/bm-firstboot.service
systemctl enable bm-firstboot.service
echo BM_LATE_CONFIGURED
