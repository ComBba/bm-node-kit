"""설치가 종료된 가상 NVMe의 독립 사본으로만 세 번 다시 부팅한다."""

from datetime import datetime
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys
import time

from .doctor import KST, guest_identity
from .lab import (FIRMWARE, check_space, confirm_metadata, copy_installed, preflight,
                  qemu, recovery_folder, verify_installed)
from .labcheck import (authenticate, client_identity, recorded_port, roundtrip, serial_id,
                       session, verified_host_record)
from .labguard import expected
from .managed import VERSIONS, exclusive
from .ops import prior_result, recovery_check, remote
from .monitor import Monitor, compare, idle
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
    # 실행기가 SIGKILL을 받으면 finally가 실행되지 않는다. 부모 종료는 QEMU도 감지해야 한다.
    return qemu(target, None, "install", port, restart=cycle) + ["-run-with", "exit-with-parent=on"]


def confirm(log, fingerprint):
    lines = log.splitlines()
    require(serial_id(log) == fingerprint and log.count(b"BM_HOST_ID ") == 1
            and log.count(b"BM_FIRSTBOOT_PRELOGIN") == 1 and b"BM_FIRSTBOOT_PRELOGIN" in lines
            and log.count(b"BM_FIRSTBOOT_SSH_OK") == 1 and b"BM_FIRSTBOOT_SSH_OK" in lines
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


def check_access(config, node, manifest, runtime, *, guard, prior):
    guard()
    require(session(config, guest_identity(node)) == "OK", "IDENTITY")
    connected = stamp()
    checks = ('systemctl is-active --quiet ssh.service && systemctl is-active --quiet tailscaled.service'
              ' && test "$(uname -r)" = 7.0.0-31-generic'
              ' && test "$(/opt/bm/node/bin/node --version)" = v24.22.3'
              """ && test "$(codex --version)" = 'codex-cli 0.180.0' && echo OK""")
    guard()
    require(session(config, checks) == "OK", "TOOLS")
    action = "plan" if runtime is None else "check"
    state = remote(config, node, manifest, action, runtime, guard=guard)
    require(state and state["current"] == runtime and (prior is None or state == prior), "RUNTIME")
    guard()
    roundtrip(config)
    return connected, state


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


def serial_bytes(path, expected):
    # QEMU가 쓰는 중인 직렬 기록은 비어 있을 수 있다. 교체와 무제한 읽기는 허용하지 않는다.
    info = path.lstat()
    limit = 16 * 1024**2
    require(os.path.samestat(info, expected) and info.st_nlink == 1 and info.st_size <= limit
            and path.resolve() == path, "SERIAL")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        opened = os.fstat(file.fileno())
        require(os.path.samestat(expected, opened) and opened.st_nlink == 1, "SERIAL")
        data = file.read(limit + 1)
        require(len(data) <= limit, "SERIAL")
        return data


def stop_child(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=30)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=30)


def boot(folder, target, fingerprint, cycle, manifest, runtime, identity, unchanged, prior):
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
    unchanged()
    resources(folder)
    require(copy_identity(folder) == identity, "REPLACED")
    with serial.open("xb") as stream:
        serial_info = os.fstat(stream.fileno())
    requested, requested_at = stamp()
    with (folder / f"restart-{cycle}.stderr").open("xb") as log, \
         subprocess.Popen(argv, cwd=folder, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=log) as child:
        try:
            monitor = Monitor(child)
            require(monitor.state() == "prelaunch", "QMP")
            initial = monitor.snapshot("install")
            idle(initial, "install")
            unchanged()
            resources(folder)
            require(copy_identity(folder) == identity, "REPLACED")
            start, started_at = stamp()
            monitor.call("cont")
            while True:
                require(time.monotonic() - start < 1800 and monitor.state() == "running", "TIMEOUT")
                stream = serial_bytes(serial, serial_info)
                require(b"BM_FIRSTBOOT_FAIL" not in stream, "FIRSTBOOT")
                if re.search(rb"(?m)^BM_FIRSTBOOT_SSH_OK\r?\n", stream):
                    break
                time.sleep(1)
            ready, ready_at = stamp()
            confirm(stream, fingerprint)
            unchanged()
            config = authenticate(access, port, fingerprint)

            def guard():
                unchanged()
                key = evidence(access / "known_hosts", 4096)
                require(verified_host_record(port, key, fingerprint) == key, "HOST_CHANGED")

            (connected, connected_at), state = check_access(
                config, target["node"], manifest, runtime, guard=guard, prior=prior)
            result = measure(cycle, start, ready, connected, requested=requested)
            result.update(requested_kst=requested_at, cont_kst=started_at,
                          marker_observed_kst=ready_at, ssh_completed_kst=connected_at,
                          verified_runtime=runtime, verified_state=state,
                          verified_versions=dict(VERSIONS) if runtime else None, sftp=True)
            guard()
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
            stop_child(child)
    guard()
    confirm(serial_bytes(serial, serial_info), fingerprint)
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


def original_files(folder):
    # 디스크 전체 해시는 복제 직전과 마지막 종료 후에 대조한다.
    members = {}
    for name in ("blank.raw", "install.comparison.json", "spent", *FIRMWARE):
        info = (folder / name).lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == os.geteuid(), "ORIGINAL")
        members[name] = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    return members


def run(prepared, node, release, sha256, runtime=None):
    root = external_root(prepared)
    resources(root)
    receipt = load(root / "receipt.json", outside=True)
    target = preflight(root, receipt, node, release, sha256)
    manifest = confirm_metadata(root, receipt)
    require(target == expected(node) and runtime in (None, "installed", "mirror"), "SCOPE")
    source = root / "run-install"
    with exclusive(source):
        trusted = trusted_source(source)
        original = original_files(source)
        history = source / "last-operation.json"
        saved = prior_result(history, receipt, node, release)
        prior = json.loads(saved)["result"]["state"] if saved else None
        require(prior is None or prior["current"] == runtime, "RUNTIME")

        def unchanged():
            require(original_files(source) == original, "ORIGINAL")
            require(load(root / "receipt.json", outside=True) == receipt
                    and evidence(source / "spent", 65) == (receipt["manifest"] + "\n").encode(),
                    "PROVENANCE")
            require(trusted_source(source) == trusted, "HOST_CHANGED")
            require(recovery_check(source / "recovery-check.json", receipt) is None, "PENDING")
            require(prior_result(history, receipt, node, release) == saved, "HISTORY_CHANGED")
            client_identity(root, manifest)

        unchanged()
        resources(root)
        folder = clone(root, receipt["manifest"])
        identity = copy_identity(folder)
        results = []
        for cycle in (1, 2, 3):
            unchanged()
            resources(root)
            require(copy_identity(folder) == identity, "REPLACED")
            results.append(boot(folder, target, trusted[0], cycle, receipt["manifest"], runtime,
                                identity, unchanged, prior))
            require(copy_identity(folder) == identity, "REPLACED")
            # 초기 설치에는 마지막 운영 기록이 없다. 첫 관측의 백업도 이후 두 회차에 고정한다.
            if prior is None:
                prior = results[-1]["verified_state"]
        unchanged()
        verify_installed(source)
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
