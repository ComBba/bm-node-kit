#!/bin/bash
# 현장 일회 동의와 빈 대상 대조를 통과한 새 설치에서만 사용한다.
set -euo pipefail
trap 'printf "BM_PHYSICAL_LATE_FAIL_%s\n" "$LINENO" >&2' ERR
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
if [[ $# == 0 ]]; then
  exec >/dev/console 2>&1
  if [[ $(cat /sys/class/dmi/id/sys_vendor) == QEMU ]]; then
    exec >/dev/ttyS0 2>&1
  fi
  echo BM_PHYSICAL_LATE_START
  /usr/bin/python3 -IB /cdrom/bm/entry.py late-save-check
  test ! -e /target/opt/bm
  install -d -m 0755 /target/opt/bm
  cp -R /cdrom/bm/. /target/opt/bm/
  cp /cdrom/autoinstall.yaml /target/opt/bm/autoinstall.yaml
  /usr/bin/python3 -IB /cdrom/bm/entry.py late-save
  curtin in-target --target=/target -- bash /opt/bm/physical-late.sh in-target
  echo BM_PHYSICAL_LATE_OK
  exit 0
fi
test "$1" = in-target
cd /opt/bm
/usr/bin/python3 -IB entry.py in-target-check
test ! -e /usr/sbin/sshd
test ! -e /usr/local/bin/codex
test ! -e /etc/ssh/sshd_config.d/00-bm-physical.conf
test ! -e /etc/systemd/system/bm-physical-firstboot.service
/usr/bin/python3 -IB entry.py packages-before
cd kit
sha256sum --quiet -c files.sha256
apt-get -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=- \
  --no-install-recommends --no-remove -y install ./apt/debs/*.deb >/var/log/bm-physical-apt.log 2>&1
cd /opt/bm
/usr/bin/python3 -IB entry.py packages-check
mkdir -p /run/sshd /etc/ssh/sshd_config.d
ssh-keygen -A >/dev/null
/usr/bin/python3 -IB entry.py install-public-key
set -o noclobber
printf '%s\n' 'PermitRootLogin no' 'PasswordAuthentication no' \
  'KbdInteractiveAuthentication no' 'PubkeyAuthentication yes' \
  'AuthorizedKeysFile /etc/ssh/bm-node-owner/%u' \
  'AuthorizedKeysCommand none' 'TrustedUserCAKeys none' 'AllowAgentForwarding no' \
  > /etc/ssh/sshd_config.d/00-bm-physical.conf
/usr/sbin/sshd -t
systemctl enable ssh.service
cd /opt/bm/kit
mirror=/opt/bm/node-v24.22.3-linux-x64.tar.gz
archive=node/v24.22.3/node-v24.22.3-linux-x64.tar.gz
test ! -e "$mirror" && test ! -L "$mirror"
(umask 022; set -C; cat "$archive" > "$mirror")
cmp "$archive" "$mirror"
test ! -e /opt/bm/codex && test ! -e /opt/bm/node
install -d -m 0755 /opt/bm/codex /opt/bm/node
tar -xzf codex/codex-package-x86_64-unknown-linux-musl.tar.gz -C /opt/bm/codex
tar -xzf "$mirror" -C /opt/bm/node --strip-components=1
echo '046cfe6da4cb02263537141873d63f8a7b457062aabc4a47d99a08c37ccec51b  /opt/bm/codex/bin/codex' | sha256sum --status -c -
echo 'a7ec1b37e6ff9d187e4198c5b6df9a4eb1c74dd31804fb3bac55cc4ceca1ac01  /opt/bm/node/bin/node' | sha256sum --status -c -
ln -s /opt/bm/codex/bin/codex /usr/local/bin/codex
test "$(codex --version)" = 'codex-cli 0.180.0'
test "$(/opt/bm/node/bin/node --version)" = v24.22.3
# 새로 복사한 공개 소스만 읽을 수 있게 한다. 공급물·계정·홈 권한은 유지한다.
find /opt/bm/source -type d -exec chmod 0755 {} +
find /opt/bm/source -type f -exec chmod 0644 {} +
install -m 0644 /opt/bm/bm-physical-firstboot.service /etc/systemd/system/bm-physical-firstboot.service
systemctl enable bm-physical-firstboot.service
echo BM_PHYSICAL_LOCAL_SETUP_REQUIRED
/usr/bin/python3 -IB /opt/bm/entry.py local-account-launch
/usr/bin/python3 -IB /opt/bm/entry.py local-account-check
echo BM_PHYSICAL_CONFIGURED
