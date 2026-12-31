"""폐기용 amd64 컨테이너 한 개에서 등록되지 않은 VPN 프로세스만 재시작한다."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

from .offline import run_isolated
from .supply import check_blob, external_root, release_spec
from .validation import Invalid, require


PACKAGE = "apt/debs/tailscale_1.106.6_amd64.deb"
# 외부망을 제거해도 Docker 호스트 커널에 따라 비활성 터널이 보일 수 있다.
NO_NETWORK = r"""
test -r /sys/class/net/lo/flags
for path in /sys/class/net/*/flags; do
  flags=$(cat "$path")
  [[ "$flags" =~ ^0x[0-9a-fA-F]+$ ]]
  if test "$path" = /sys/class/net/lo/flags; then
    test "$((flags & 1))" = 1
  else
    test "$((flags & 1))" = 0
  fi
done
awk 'NR>1 && $1!="lo" {exit 1}' /proc/net/route
awk '$NF!="lo" {exit 1}' /proc/net/ipv6_route
"""
PROBE = r"""
set -euo pipefail
umask 077
test "$(id -u)" = 65534
""" + NO_NETWORK + r"""
export HOME=/tmp
cd /tmp
cat > selected.deb
printf '%s  selected.deb\n' "$1" | sha256sum --status -c -
dpkg-deb -x selected.deb package
daemon=/tmp/package/usr/sbin/tailscaled
client=/tmp/package/usr/bin/tailscale
test "$("$client" version | head -1)" = 1.106.6
socket=/tmp/test.sock
mkdir /tmp/state
start() {
  "$daemon" --tun=userspace-networking --port=0 --no-logs-no-support \
    --statedir=/tmp/state --state=mem: --socket="$socket" </dev/null >/dev/null 2>&1 &
  child=$!
  for _ in {1..80}; do
    kill -0 "$child"
    if test -S "$socket" && timeout 5 "$client" --socket="$socket" status --json 2>/dev/null \
       | grep -E '^[[:space:]]*"BackendState":[[:space:]]*"NeedsLogin",?$' >/dev/null; then
      return 0
    fi
    sleep 0.25
  done
  return 1
}
stop() {
  kill -TERM "$child"
  wait "$child"
  if timeout 5 "$client" --socket="$socket" status --json >/dev/null 2>&1; then
    return 1
  else
    test "$?" -eq 1
  fi
}
start
echo READY
stop
echo STOPPED
start
echo RECOVERED
stop
"""


def run(cache, release):
    pins, base = release_spec(release)
    root = external_root(cache)
    pin = pins[PACKAGE]
    check_blob(root, PACKAGE, pin)
    with (root / PACKAGE).open("rb") as src, tempfile.TemporaryFile() as result:
        run_isolated(None, base, ["bash", "-c", PROBE, "bm-vpn-lab", pin[1]],
                     stdin=src, stdout=result, timeout=240)
        result.seek(0)
        require(result.read(128) == b"READY\nSTOPPED\nRECOVERED\n", "PROBE")
    return {"release": release, "restart": "PASS", "registration": "BLOCKED", "physical": False}


def main():
    from .__main__ import Parser
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--lab", action="store_true", required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--release", required=True)
    try:
        args = parser.parse_args()
    except Invalid:
        print("입력 거부 [ARGUMENTS]", file=sys.stderr)
        return 2
    try:
        result = run(args.cache, args.release)
        print(json.dumps(result, sort_keys=True))
        return 3
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
        print("가상 VPN 재시작 중단 [VPN_LAB]", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
