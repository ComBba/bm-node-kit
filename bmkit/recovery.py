"""설치가 종료된 가상 NVMe의 독립 사본으로만 세 번 다시 부팅한다."""

from datetime import datetime
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import time

from .doctor import KST, guest_identity
from .lab import (FIRMWARE, check_space, confirm_metadata, copy_installed, preflight,
                  qemu, recovery_folder)
from .labcheck import (authenticate, client_identity, recorded_port, roundtrip, serial_id,
                       session, verified_host_record)
from .labguard import expected
from .ops import remote
from .monitor import Monitor, compare
from .supply import check_blob, external_root
from .validation import Invalid, evidence, load, require


def memory():
    # 게스트 5 GiB에 실행기 여유 1 GiB를 더한다. 지표가 없으면 시작하지 않는다.
    minimum = 6 * 1024**3
    if sys.platform == "darwin":
        status = subprocess.check_output(
            ["/usr/sbin/sysctl", "-n", "kern.memorystatus_vm_pressure_level", "hw.memsize"],
            stderr=subprocess.DEVNULL, timeout=10)
        report = subprocess.check_output(["/usr/bin/memory_pressure", "-Q"],
                                         stderr=subprocess.DEVNULL, timeout=10)
        total = re.fullmatch(rb"1\n([0-9]+)\n?", status)
        free = re.findall(rb"(?m)^System-wide memory free percentage: ([0-9]+)%$", report)
        require(total and len(free) == 1 and 32 <= int(free[0]) <= 100
                and int(total[1]) * int(free[0]) >= 100 * minimum, "MEMORY")
    else:
        require(sys.platform == "linux", "MEMORY")
        data = Path("/proc/meminfo").read_bytes()
        free = re.findall(rb"(?m)^MemAvailable:[ \t]+([0-9]+) kB$", data)
        require(len(free) == 1 and int(free[0]) * 1024 >= minimum, "MEMORY")


def resources(folder):
    extra = 256 * 1024**2 if sys.platform == "darwin" else 0
    check_space(folder, replica=True, extra=extra)
    memory()


def command(target, port, cycle):
    return qemu(target, None, "install", port, restart=cycle)


def confirm(log, fingerprint):
    require(serial_id(log) == fingerprint and log.count(b"BM_FIRSTBOOT_PRELOGIN") == 1
            and log.count(b"BM_FIRSTBOOT_SSH_OK") == 1
            and log.index(b"BM_FIRSTBOOT_PRELOGIN") < log.index(b"BM_HOST_ID ")
            < log.index(b"BM_FIRSTBOOT_SSH_OK"), "REBOOT")
    require(not any(marker in log for marker in (
        b"BM_GRANT_", b"BM_LATE_", b"BM_INSTALL_", b"BM_FIRSTBOOT_FAIL", b"BM_STOP_")), "REINSTALL")


def stamp():
    return time.monotonic(), datetime.now(KST).isoformat(timespec="milliseconds")


def measure(cycle, start, ready, connected, *, requested=None):
    times = (start, ready, connected) if requested is None else (requested, start, ready, connected)
    require(type(cycle) is int and 1 <= cycle <= 3
            and all(type(t) in (int, float) and math.isfinite(t) for t in times)
            and all(a <= b for a, b in zip(times, times[1:])), "TIMING")
    return {"cycle": cycle, "physical": False, "boot_seconds": round(ready-start, 3),
            "ssh_seconds": round(connected-ready, 3),
            "request_to_ssh_seconds": None if requested is None else round(connected-requested, 3),
            "cont_to_ssh_seconds": round(connected-start, 3),
            "power_on_to_ssh_seconds": None,
            "within_5_minutes_after_marker": connected-ready <= 300}


def check_access(config, node, manifest=None, runtime=None):
    require(session(config, guest_identity(node)) == "OK", "IDENTITY")
    connected = stamp()
    checks = ('systemctl is-active --quiet ssh.service && systemctl is-active --quiet tailscaled.service'
              ' && test "$(uname -r)" = 7.0.0-31-generic'
              ' && test "$(/opt/bm/node/bin/node --version)" = v24.22.3'
              """ && test "$(codex --version)" = 'codex-cli 0.180.0' && echo OK""")
    require(session(config, checks) == "OK", "TOOLS")
    if runtime is not None:
        state = remote(config, node, manifest, "check", runtime)
        require(state and state["current"] == runtime, "RUNTIME")
    roundtrip(config)
    return connected


def clone(root, manifest):
    source = root / "run-install"
    require(source.is_dir() and source.resolve() == source, "PROVENANCE")
    before, after = load(source / "install.writes.json", outside=True)
    compare(before, after, "install")
    image = source / "blank.raw"
    info = image.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == 32*1024**3, "DISK")
    check_blob(source, "OVMF_CODE_4M.ms.fd", FIRMWARE["OVMF_CODE_4M.ms.fd"])
    vars_info = (source / "OVMF_VARS_4M.ms.fd").lstat()
    require(stat.S_ISREG(vars_info.st_mode) and vars_info.st_nlink == 1
            and vars_info.st_size == FIRMWARE["OVMF_VARS_4M.ms.fd"][0], "FIRMWARE")
    folder = root / ("run-recovery-" + secrets.token_hex(8))
    folder.mkdir(mode=0o700)
    original = folder.lstat()
    copy_installed(root, folder, manifest, guard=resources)
    for name, (size, _) in FIRMWARE.items():
        data = evidence(source / name, size)
        require(len(data) == size and os.path.samestat(original, folder.lstat()), "FIRMWARE")
        with (folder / name).open("xb") as out:
            out.write(data)
    return folder


def copy_identity(folder):
    # 부팅하면서 디스크의 내용과 펌웨어 변수는 달라진다. 파일 자체의 교체는 허용하지 않는다.
    # 기존 고정 이름은 이전 측정 자료를 읽을 때에만 쓴다.
    require((folder.name == "run-recovery" or recovery_folder(folder))
            and folder.resolve() == folder and folder.is_dir(), "RECOVERY")
    members = {"blank.raw": 32*1024**3}
    members.update({name: size for name, (size, _) in FIRMWARE.items()})
    directory = folder.lstat()
    require(directory.st_uid == os.geteuid() and folder.parent.stat().st_dev == directory.st_dev,
            "RECOVERY")
    result = [(directory.st_dev, directory.st_ino)]
    for name, size in members.items():
        info = (folder / name).lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == size
                and info.st_uid == os.geteuid() and info.st_dev == directory.st_dev, "RECOVERY")
        result.append((info.st_dev, info.st_ino))
    return tuple(result)


def boot(folder, target, fingerprint, cycle, manifest, runtime, identity):
    require(recovery_folder(folder) and type(cycle) is int and 1 <= cycle <= 3, "CYCLE")
    suffix = folder.name.removeprefix("run-recovery-")
    access = folder.parent / f"reconnect-{suffix}-{cycle}"
    access.mkdir(mode=0o700)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    serial = folder / f"restart-{cycle}.log"
    require(not serial.exists() and not serial.is_symlink(), "OUTPUT")
    check_blob(folder, "OVMF_CODE_4M.ms.fd", FIRMWARE["OVMF_CODE_4M.ms.fd"])
    argv = command(target, port, cycle)
    resources(folder)
    require(copy_identity(folder) == identity, "REPLACED")
    requested, requested_at = stamp()
    with (folder / f"restart-{cycle}.stderr").open("xb") as log, \
         subprocess.Popen(argv, cwd=folder, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=log) as child:
        try:
            monitor = Monitor(child)
            require(monitor.state() == "prelaunch", "QMP")
            initial = monitor.snapshot("install")
            resources(folder)
            require(copy_identity(folder) == identity, "REPLACED")
            start, started_at = stamp()
            monitor.call("cont")
            while True:
                require(time.monotonic() - start < 1800 and monitor.state() == "running", "TIMEOUT")
                stream = serial.read_bytes()
                require(b"BM_FIRSTBOOT_FAIL" not in stream, "FIRSTBOOT")
                if b"BM_FIRSTBOOT_SSH_OK" in stream:
                    break
                time.sleep(1)
            ready, ready_at = stamp()
            confirm(stream, fingerprint)
            config = authenticate(access, port, fingerprint)
            connected, connected_at = check_access(config, target["node"], manifest, runtime)
            result = measure(cycle, start, ready, connected, requested=requested)
            result.update(requested_kst=requested_at, cont_kst=started_at,
                          marker_observed_kst=ready_at, ssh_completed_kst=connected_at,
                          verified_runtime=runtime)
            session(config, "sync")
            monitor.call("system_powerdown")
            end = time.monotonic() + 300
            while monitor.state() != "shutdown":
                require(time.monotonic() < end, "POWER_TIMEOUT")
                time.sleep(2)
            final = monitor.snapshot("install")
            compare(initial, final, "install")
            monitor.call("quit")
            require(child.wait(timeout=30) == 0, "QEMU_EXIT")
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=30)
    confirm(serial.read_bytes(), fingerprint)
    require(copy_identity(folder) == identity, "REPLACED")
    result["observed_kst"] = datetime.now(KST).isoformat(timespec="seconds")
    with (folder / f"restart-{cycle}.json").open("x") as file:
        json.dump({"result": result, "counters": [initial, final]}, file)
    print(json.dumps(result, sort_keys=True), flush=True)
    return result


def trusted_source(folder):
    # 원본 설치의 기존 신뢰 기록이 없으면 새로 생성하지 않는다.
    fingerprint = serial_id(evidence(folder / "install.log", 16*1024**2))
    key = evidence(folder / "known_hosts", 4096)
    require(verified_host_record(recorded_port(folder), key, fingerprint) == key, "HOST_CHANGED")
    return fingerprint, key


def run(prepared, node, release, sha256, runtime=None):
    root = external_root(prepared)
    resources(root)
    receipt = load(root / "receipt.json", outside=True)
    target = preflight(root, receipt, node, release, sha256)
    client_identity(root, confirm_metadata(root, receipt))
    require(target == expected(node) and runtime in (None, "installed", "mirror"), "SCOPE")
    resources(root)
    source = root / "run-install"
    fingerprint, key = trusted_source(source)
    folder = clone(root, receipt["manifest"])
    identity = copy_identity(folder)
    results = []
    for cycle in (1, 2, 3):
        resources(root)
        require(trusted_source(source) == (fingerprint, key), "HOST_CHANGED")
        require(copy_identity(folder) == identity, "REPLACED")
        results.append(boot(folder, target, fingerprint, cycle, receipt["manifest"], runtime, identity))
        require(copy_identity(folder) == identity, "REPLACED")
    require(all(row["within_5_minutes_after_marker"] for row in results), "TIMING")


def main():
    from .__main__ import Parser, lab_options
    parser = Parser(allow_abbrev=False)
    lab_options(parser)
    parser.add_argument("--node", choices=("node01", "node02"), required=True)
    parser.add_argument("--runtime", choices=("installed", "mirror"))
    try:
        args = parser.parse_args()
        run(args.prepared, args.node, args.release, args.sha256, args.runtime)
    except Invalid as exc:
        print(f"재기동 시험 중단 [{exc}]", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, RuntimeError, KeyError, subprocess.SubprocessError):
        print("재기동 시험 중단 [GUEST]", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
