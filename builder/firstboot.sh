#!/bin/bash
set -euo pipefail
test "$(cat /sys/class/dmi/id/sys_vendor)" = QEMU
grep -qxE 'LAB-BOARD-0[12]' /sys/class/dmi/id/board_name
test -c /dev/virtio-ports/org.bmkit.lab
trap 'echo "BM_FIRSTBOOT_FAIL_$LINENO" > /dev/ttyS0' ERR
cd /opt/bm
test -d consumed
test "$(sha256sum manifest.json | cut -d' ' -f1)" = "$(cat grant)"
/usr/sbin/sshd -t
systemctl is-active --quiet ssh.service
systemctl is-enabled --quiet ssh.service
effective=$(/usr/sbin/sshd -T -C user=bluemango,host=localhost,addr=127.0.0.1)
for expected in 'pubkeyauthentication yes' 'passwordauthentication no' \
                'kbdinteractiveauthentication no' 'permitrootlogin no'; do
  grep -Fqx "$expected" <<< "$effective"
done
test -x /usr/lib/openssh/sftp-server
python3 -IB -c 'import runpy; runpy.run_path("labguard.py")["installed_home"](initial=False)'
test "$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SecureBoot-* | tr -d ' ')" = 1
sessions=$(who)
test -z "$(awk '$1=="bluemango" {print $1}' <<< "$sessions")"
echo BM_FIRSTBOOT_PRELOGIN > /dev/ttyS0
install -d -m 0755 /var/lib/bm-lab
file=$(mktemp /var/lib/bm-lab/state.XXXXXXXX)
printf '{"release":"noble-r9700-v1","ssh":"PASS","secure_boot":true}\n' > "$file"
mv -f "$file" /var/lib/bm-lab/state.json
printf 'BM_HOST_ID %s\n' "$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f2)" > /dev/ttyS0
echo BM_FIRSTBOOT_SSH_OK > /dev/ttyS0
