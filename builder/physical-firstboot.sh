#!/bin/bash
set -euo pipefail
trap 'printf "BM_PHYSICAL_FIRSTBOOT_FAIL_%s\n" "$LINENO" >&2' ERR
exec >/dev/console 2>&1
if [[ $(cat /sys/class/dmi/id/sys_vendor) == QEMU ]]; then
  exec >/dev/ttyS0 2>&1
fi
cd /opt/bm
/usr/bin/python3 -IB entry.py firstboot-check
/usr/bin/python3 -IB entry.py local-account-check
/usr/bin/python3 -IB entry.py packages-check
/usr/sbin/sshd -t
systemctl is-enabled --quiet ssh.service
systemctl is-active --quiet ssh.service
test "$(systemctl show --value --property=PrivateNetwork snapd.service)" = no
effective=$(/usr/sbin/sshd -T -C user=bluemango,host=localhost,addr=127.0.0.1)
for expected in 'pubkeyauthentication yes' 'passwordauthentication no' \
                'kbdinteractiveauthentication no' 'permitrootlogin no' \
                'authorizedkeysfile /etc/ssh/bm-node-owner/%u' \
                'authorizedkeyscommand none' 'trustedusercakeys none' 'allowagentforwarding no'; do
  grep -Fqx "$expected" <<< "$effective"
done
test -x /usr/lib/openssh/sftp-server
test "$(codex --version)" = 'codex-cli 0.180.0'
test "$(/opt/bm/node/bin/node --version)" = v24.22.3
test "$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SecureBoot-* | tr -d ' ')" = 1
echo BM_PHYSICAL_FIRSTBOOT_PRELOGIN
printf 'BM_HOST_ID %s\n' "$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f2)"
echo BM_PHYSICAL_FIRSTBOOT_SSH_OK
