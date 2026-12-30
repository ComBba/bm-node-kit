#!/bin/bash
# bmkit.offline이 한 번만 생성하는 빈 컨테이너 전용
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
test -f /.dockerenv
test "$(dpkg --print-architecture)" = amd64
test "$(uname -m)" = x86_64
test ! -x /usr/sbin/sshd
if [[ ${1:-base} == desktop ]]; then
  test -x /usr/bin/ssh
  test -x /usr/bin/gnome-shell
else
  test ! -x /usr/bin/ssh
fi
test "$(wc -l < /proc/net/route)" = 1
for f in /sys/class/net/*/flags; do
  if [[ "$f" != /sys/class/net/lo/flags ]]; then
    test $(( $(cat "$f") & 1 )) = 0
  fi
done
echo '격리 확인 완료. 외부 인터페이스와 IPv4 경로 없음.'
cd /cache
sha256sum --quiet -c files.sha256
apt-get -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=- \
  --no-install-recommends --no-remove -y install ./apt/debs/*.deb >/tmp/install.log 2>&1
test -z "$(dpkg --audit)"
dpkg-query -W openssh-client openssh-server openssh-sftp-server gpg gpgv git python3 \
  build-essential curl tailscale libstdc++6 avahi-daemon libnss-mdns
mkdir -p /run/sshd /opt/codex /opt/node
ssh-keygen -A >/dev/null
sshd -t
test -x /usr/lib/openssh/sftp-server
command -v sftp ssh-keygen
ssh -V
gpg --version | sed -n '1p'
tailscale version | sed -n '1p'
tailscaled --version | sed -n '1p'
tar -xzf codex/codex-package-x86_64-unknown-linux-musl.tar.gz -C /opt/codex
ln -s /opt/codex/bin/codex /usr/local/bin/codex
test -x /opt/codex/bin/codex-exec-server
test -x /opt/codex/bin/codex-code-mode-host
/opt/codex/codex-path/rg --version | sed -n '1p'
/opt/codex/codex-resources/bwrap --version
codex --version
tar -xzf node/v24.22.3/node-v24.22.3-linux-x64.tar.gz -C /opt/node --strip-components=1
/opt/node/bin/node --version
test "$(codex --version)" = "codex-cli 0.180.0"
test "$(/opt/node/bin/node --version)" = "v24.22.3"
test "$(tailscale version | sed -n '1p')" = "1.106.6"
echo 'PASS 오프라인 설치와 실행'
