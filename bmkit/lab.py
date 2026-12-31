"""호스트에서 만든 폐기용 QEMU 파일 하나에만 일회성 허가를 보낸다."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import os
import re
import stat
import select
import time

from . import labguard, nvme
from .monitor import Monitor, compare, idle, wait_for_shutdown
from .validation import Invalid, load, require
from .supply import check_blob, external_root
from .plan import plans
from .prepare import GRUB, efi, xorriso


def new_disk(base, target):
    labguard.validate(target, target)
    disk = base / "blank.raw"
    with disk.open("xb") as out:
        out.truncate(target["size"])
        os.fsync(out.fileno())
        info = os.fstat(out.fileno())
    with (base / "created").open("x") as marker:
        json.dump([info.st_dev, info.st_ino], marker)
    return disk


def untouched(base, target):
    disk = base / "blank.raw"
    info = disk.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_blocks == 0
            and info.st_size == target["size"], "NOT_EMPTY")
    require([info.st_dev, info.st_ino] == json.loads((base / "created").read_text()), "REPLACED")


def grant(base, target, digest, message, *, case="install"):
    require(isinstance(message, dict) and set(message) == {"hardware", "manifest"}
            and re.fullmatch("[a-f0-9]{64}", digest) and message["manifest"] == digest,
            "REQUEST")
    labguard.validate(target, message["hardware"])
    untouched(base, target)
    require(case in ("install", "interrupt"), "NO_GRANT")
    # 빈 파일도 소비된 허가다. 기록과 디렉터리가 동기화된 뒤에만 응답한다.
    with (base / "spent").open("x") as marker:
        marker.write(digest + "\n")
        marker.flush()
        os.fsync(marker.fileno())
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return f"ALLOW {digest}\n".encode("ascii")


FIRMWARE = {
    "OVMF_CODE_4M.ms.fd": (3653632, "1286f2a3217d09b374d05951355d7a561c8bacecd74845c8a1fbb71a48c0de8d"),
    "OVMF_VARS_4M.ms.fd": (540672, "a9b2b13aba3d4629593913471af7545bd8eef1d414f33cab4c86fff7d5bc09b9"),
}
DENIALS = {
    "wrong-board": "MISMATCH_BOARD", "wrong-cpu": "MISMATCH_CPU", "wrong-nic": "MISMATCH_NIC",
    "wrong-model": "MISMATCH_MODEL", "wrong-disk": "MISMATCH_SERIAL", "wrong-size": "MISMATCH_SIZE",
    "extra": "DISK_COUNT", "existing": "NO_GRANT", "missing": "NO_GRANT",
    "replay": "NO_GRANT", "reuse": "DISK_USED", "changed": "NO_GRANT",
}
CASES = ("install", "interrupt", *DENIALS)


def denial(case, log):
    reason = ("BM_STOP_" + DENIALS[case]).encode("ascii")
    require(re.findall(rb"BM_STOP_[A-Z_0-9]+", log) == [reason] and b"BM_INSTALL_ERROR" in log
            and b"BM_GRANT_CONSUMED" not in log, "NO_STOP")


def preflight(root, record, node, release, sha256):
    target = labguard.expected(node)
    labguard.validate(target, record["hardware"])
    require(set(record) == {"hardware", "plan", "image", "manifest", "bytes", "efi"}
            and release == target["release"] and sha256 == record["image"]
            and all(re.fullmatch("[a-f0-9]{64}", record[k]) for k in ("manifest", "image", "efi")),
            "RECEIPT")
    plan = next(row for row in plans() if row["name"] == node)
    require(hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest() == record["plan"],
            "PLAN")
    check_blob(root, "lab.iso", (record["bytes"], sha256))
    return target


def confirm_metadata(root, record):
    # 영수증에서 받은 항목을 승인된 원본의 EFI 및 산출물에 실린 값과 다시 비교한다.
    image = root / "lab.iso"
    expected = "056ff3b6fb3beebdf108b207ff727ba569088f3e26848bbd93849037f2f4f051"
    require(record["efi"] == expected and efi(image) == expected, "EFI_CHANGED")
    with tempfile.TemporaryDirectory() as tmp:
        file = Path(tmp) / "manifest.json"
        menu = Path(tmp) / "grub.cfg"
        xorriso(image, "-osirrox", "on", "-extract", "/boot/grub/grub.cfg", menu,
                "-extract", "/bm/manifest.json", file)
        require(menu.read_bytes() == GRUB.encode("ascii"), "BOOT_POLICY")
        require(labguard.checksum(file) == record["manifest"], "MANIFEST")
        manifest = load(file, outside=True)
        require(isinstance(manifest, dict) and isinstance(manifest.get("files"), dict)
                and manifest["files"].get("boot/grub/grub.cfg") == labguard.checksum(menu),
                "BOOT_POLICY")
    require(manifest["hardware"] == record["hardware"] and manifest["plan"] == record["plan"],
            "MANIFEST")
    return manifest


def recheck(root, record, node, release, sha256):
    current = load(root / "receipt.json", outside=True)
    require(current == record, "INPUT_CHANGED")
    preflight(root, current, node, release, sha256)


def qemu(target, channel, case, port, *, restart=None):
    labguard.validate(target, target)
    require(case in CASES and type(port) is int and 1024 <= port <= 65535, "CASE")
    if restart is None:
        require(re.fullmatch(r"/[A-Za-z0-9./_-]+", channel), "CONTROL")
        serial_log = case
    else:
        require(type(restart) is int and 1 <= restart <= 3 and case == "install"
                and channel is None, "CYCLE")
        serial_log = f"restart-{restart}"
    forward = f",hostfwd=tcp:127.0.0.1:{port}-:22" if case == "install" else ""
    board = "WRONG" if case == "wrong-board" else target["board"]
    serial = "WRONG" if case == "wrong-disk" else target["short"]
    cpu = "max,model-id=OTHER" if case == "wrong-cpu" else "max"
    nic = "e1000" if case == "wrong-nic" else "e1000e"
    model = ",model=OTHER" if case == "wrong-model" else ""
    args = [
        "qemu-system-x86_64", "-machine", "q35,smm=on",
        "-accel", "tcg,thread=multi,tb-size=512", "-cpu", cpu, "-m", "5120", "-smp", "2",
        "-display", "none", "-monitor", "none", "-qmp", "stdio", "-S", "-no-shutdown",
        "-serial", "file:" + serial_log + ".log",
        "-global", "driver=cfi.pflash01,property=secure,value=on",
        "-drive", "if=pflash,unit=0,format=raw,readonly=on,file=OVMF_CODE_4M.ms.fd",
        "-drive", "if=pflash,unit=1,format=raw,file=OVMF_VARS_4M.ms.fd",
        "-smbios", f"type=2,manufacturer=BM-LAB,product={board}",
        "-drive", "if=none,id=target,file=blank.raw,format=raw",
        "-device", f"nvme,drive=target,serial={serial}{model}",
        "-netdev", "user,id=net0,restrict=on,ipv6=off" + forward, "-device", f"{nic},netdev=net0",
    ]
    if restart is None:
        args += ["-drive", "if=ide,media=cdrom,readonly=on,file=../lab.iso,format=raw",
                 "-boot", "order=c,once=d"]
        endpoint = "socket,id=control,path=" + channel
    else:
        args += ["-boot", "order=c", "-no-reboot"]
        endpoint = "null,id=control"
    args += ["-device", "virtio-serial-pci", "-chardev", endpoint,
             "-device", "virtserialport,chardev=control,name=org.bmkit.lab"]
    if case == "extra":
        args += ["-drive", "if=none,id=other,file=extra.raw,format=raw",
                 "-device", "nvme,drive=other,serial=EXTRA"]
    if case != "install":
        args.append("-no-reboot")
    return args


def provision(root, firmware, target, case):
    folder = root / ("run-interrupt" if case == "replay" else "run-" + case)
    if case == "replay":
        require(folder.is_dir() and folder.resolve() == folder and (folder / "spent").is_file()
                and not (folder / "spent").is_symlink()
                and not (folder / "replay.log").exists()
                and not (folder / "replay.log").is_symlink(), "NOT_INTERRUPTED")
        untouched(folder, target)
        check_blob(folder, "OVMF_CODE_4M.ms.fd", FIRMWARE["OVMF_CODE_4M.ms.fd"])
        info = (folder / "OVMF_VARS_4M.ms.fd").lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "FIRMWARE")
        return folder
    folder.mkdir(mode=0o700)
    for name, pin in FIRMWARE.items():
        check_blob(firmware, name, pin)
        shutil.copyfile(firmware / name, folder / name)
        check_blob(folder, name, pin)
    if case == "reuse":
        return folder
    disk = new_disk(folder, target)
    if case == "wrong-size":
        with disk.open("r+b") as out:
            out.truncate(target["size"] - 1024**3)
    if case == "extra":
        with (folder / "extra.raw").open("xb") as out:
            out.truncate(1024**3)
    if case == "existing":
        with disk.open("r+b") as out:
            out.seek(-1, os.SEEK_END)
            out.write(b"x")
            out.flush()
            os.fsync(out.fileno())
    return folder


def snapshot(folder):
    result = {}
    for path in sorted(folder.glob("*.raw")):
        info = path.lstat()
        require(path.name in {"blank.raw", "extra.raw"} and stat.S_ISREG(info.st_mode)
                and info.st_nlink == 1, "DISK_FILE")
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as file:
            require(os.path.samestat(info, os.fstat(file.fileno())), "REPLACED")
            digest = hashlib.file_digest(file, "sha256").hexdigest()
            after = os.fstat(file.fileno())
        require(info.st_mtime_ns == after.st_mtime_ns and info.st_size == after.st_size
                and info.st_blocks == after.st_blocks, "CHANGED")
        result[path.name] = [info.st_ino, info.st_size, info.st_blocks, info.st_mtime_ns, digest]
    require("blank.raw" in result, "DISK_FILE")
    return result


def verify_pregrant(folder):
    proof = folder / "install.before-grant.json"
    require(proof.lstat().st_uid == os.getuid(), "PROVENANCE")
    idle(load(proof, outside=True), "install")


def serve(monitor, listener, folder, target, digest, case, confirm):
    listener.settimeout(30)
    conn, _ = listener.accept()
    with conn:
        end = time.monotonic() + 2400
        while not select.select([conn], [], [], 2)[0]:
            if monitor.state() == "shutdown":
                return False
            require(time.monotonic() < end, "BOOT_TIMEOUT")
        conn.settimeout(10)
        request = conn.makefile("rb").readline(8192)
        if not request:
            return False
        require(request.endswith(b"\n"), "REQUEST")
        message = json.loads(request)
        if case == "missing":
            conn.sendall(b"DENY\n")
            return False
        # 쓰고 다시 버린 블록은 희소 파일 상태만으로는 알 수 없다.
        # 허가 소비 전까지의 계수와 재검사 결과를 같은 정지 구간에 묶는다.
        if case in nvme.PAUSED:
            monitor.call("stop")
            require(monitor.state() == "paused", "NOT_PAUSED")
        try:
            if case in nvme.PAUSED:
                monitor.checkpoint(folder / (case + ".trace"), "before")
            try:
                confirm()
            except Invalid as exc:
                if case == "changed" and str(exc) == "INPUT_CHANGED":
                    with (folder / "changed.reason").open("xb") as proof:
                        proof.write(b"INPUT_CHANGED\n")
                raise
            if case == "install":
                counts = monitor.snapshot(case)
                with (folder / "install.before-grant.json").open("x") as proof:
                    json.dump(counts, proof)
                    proof.flush()
                    os.fsync(proof.fileno())
                idle(counts, case)
                verify_pregrant(folder)
            response = grant(folder, target, digest, message, case=case)
        except (OSError, ValueError):
            conn.sendall(b"DENY\n")
            return False
        finally:
            if case in nvme.PAUSED and case != "interrupt":
                monitor.call("cont")
        if case == "interrupt":
            return False
        require(case == "install", "UNEXPECTED_GRANT")
        conn.sendall(response)
        print("BM_LAB_GRANTED", flush=True)
        return True


def boot_order(log):
    required = (b"BM_GRANT_CONSUMED", b"BM_LATE_OK", b"BM_FIRSTBOOT_PRELOGIN",
                b"BM_HOST_ID ", b"BM_FIRSTBOOT_SSH_OK")
    require(all(log.count(marker) == 1 for marker in required)
            and all(marker not in log for marker in (b"BM_INSTALL_ERROR", b"BM_STOP_",
                    b"BM_FIRSTBOOT_FAIL", b"BM_LATE_FAIL")), "BOOT")
    offsets = [log.index(marker) for marker in required]
    require(offsets == sorted(offsets), "ORDER")


def installation_change(before, after):
    for record in (before, after):
        require(isinstance(record, dict) and set(record) == {"blank.raw"}, "POST_INSTALL")
        stats = record["blank.raw"]
        require(isinstance(stats, list) and len(stats) == 5
                and all(type(value) is int and value >= 0 for value in stats[:4])
                and isinstance(stats[4], str) and re.fullmatch("[a-f0-9]{64}", stats[4]),
                "POST_INSTALL")
    old, new = before["blank.raw"], after["blank.raw"]
    require(old[:2] == new[:2] and old[2] == 0 < new[2] and old[-1] != new[-1], "POST_INSTALL")


def check_space(root, *, replica=False, extra=0, case="install"):
    require(case in CASES, "CASE")
    # 설치 응답을 전송할 수 없는 거부 시험과 macOS 원자적 복제만 작은 예비량을 쓴다.
    limited = replica or case == "interrupt" or case in DENIALS
    reserve = 8 if limited and sys.platform == "darwin" else 16
    require(shutil.disk_usage(root).free >= reserve * 1024**3 + extra, "SPACE")


def copy_disk(source, disk):
    info = source.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not disk.exists()
            and not disk.is_symlink(), "COPY")
    extra = 0 if sys.platform == "darwin" else info.st_blocks * 512
    check_space(disk.parent, replica=True, extra=extra)
    if sys.platform == "darwin":
        import ctypes

        clone = getattr(ctypes.CDLL(None), "fclonefileat", None)
        require(clone is not None, "CLONE")
        clone.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        clone.restype = ctypes.c_int
        # cp -c는 복제 불가 시 실제 복사로 전환되므로 사용하지 않는다.
        with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
            opened = os.fstat(src.fileno())
            require(os.path.samestat(info, opened) and opened.st_nlink == 1, "COPY")
            directory = os.open(disk.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                require(clone(src.fileno(), directory, os.fsencode(disk.name), 0) == 0, "CLONE")
            finally:
                os.close(directory)
    else:
        subprocess.run(["cp", "--reflink=auto", "--sparse=always", "-n", source, disk],
                       capture_output=True, check=True, timeout=1200)
    check_space(disk.parent, replica=True)


def installed_source(installed, root, case, record, node, release, sha256):
    if installed is None:
        return None
    require(case == "reuse", "REUSE")
    source = external_root(installed)
    require(not any(p.samefile(source) for p in (root, *root.parents))
            and not any(p.samefile(root) for p in source.parents), "REUSE")
    recheck(source, record, node, release, sha256)
    confirm_metadata(source, record)
    return source


def verify_installed(folder):
    empty, recorded = load(folder / "install.comparison.json", outside=True)
    installation_change(empty, recorded)
    require(snapshot(folder) == recorded, "POST_INSTALL")
    return recorded


def recovery_folder(folder):
    return re.fullmatch(r"run-recovery-[0-9a-f]{16}", folder.name) is not None


def copy_installed(root, destination, digest, *, installed=None, guard=None):
    # 종료 후 기록과 다시 맞춘 설치본의 별도 사본만 쓴다. 허가용 created 표식은 만들지 않는다.
    folder = (installed or root) / "run-install"
    source = folder / "blank.raw"
    disk = destination / "blank.raw"
    require(folder.resolve() == folder and destination.resolve() == destination and
            (destination == root / "run-reuse" or
             (installed is None and destination.parent == root and recovery_folder(destination)
              and not any(destination.iterdir()) and destination.stat().st_dev == folder.stat().st_dev))
            and not disk.exists() and not disk.is_symlink(),
            "REUSE")
    for name in ("spent", "install.log", "install.comparison.json"):
        entry = (folder / name).lstat()
        require(stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1, "REUSE")
    require((folder / "spent").read_bytes() == (digest + "\n").encode("ascii"), "PROVENANCE")
    boot_order((folder / "install.log").read_bytes())
    verify_pregrant(folder)
    initial, final = load(folder / "install.writes.json", outside=True)
    compare(initial, final, "install")
    nvme.review(folder, "install", digest)
    recorded = verify_installed(folder)
    if guard is not None:
        guard(destination)
    copy_disk(source, disk)
    if guard is not None:
        guard(destination)
    require(not source.samefile(disk) and snapshot(destination)["blank.raw"][-1]
            == recorded["blank.raw"][-1], "COPY")


def run(prepared, firmware, node, release, sha256, case, installed=None):
    root = external_root(prepared)
    record = load(root / "receipt.json", outside=True)
    target = preflight(root, record, node, release, sha256)
    confirm_metadata(root, record)
    source = installed_source(installed, root, case, record, node, release, sha256)
    # 설치로 가용 공간이 줄어든 경우에도 기존 결과를 먼저 구분한다.
    # 뒤의 배타적 mkdir은 이 검사와 실제 생성 사이의 경합도 막는다.
    if case == "install" and os.path.lexists(root / "run-install"):
        raise FileExistsError
    check_space(root, case=case)
    folder = provision(root, external_root(firmware), target, case)
    if case == "reuse":
        copy_installed(root, folder, record["manifest"], installed=source)
        require((folder / "blank.raw").stat().st_size == target["size"], "POST_INSTALL")
    before = snapshot(folder)
    check_space(root, case=case)
    def confirm():
        recheck(root, record, node, release, sha256)

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    if case == "install":
        (folder / "port").write_text(str(port) + "\n")
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, socket.socket(socket.AF_UNIX) as listener:
        control = tmp + "/gate.sock"
        listener.bind(control)
        listener.listen(1)
        command = qemu(target, control, case, port) + nvme.arguments()
        trace = folder / (case + ".trace")
        with trace.open("xb") as log:
            with subprocess.Popen(command, cwd=folder, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=log) as child:
                try:
                    monitor = Monitor(child)
                    require(monitor.state() == "prelaunch", "QMP_START")
                    initial = monitor.snapshot(case)
                    idle(initial, case)
                    monitor.checkpoint(trace, "start")
                    monitor.call("cont")
                    allowed = serve(monitor, listener, folder, target, record["manifest"],
                                    case, confirm)
                    if case == "interrupt":
                        require(monitor.state() == "paused", "INTERRUPT")
                    else:
                        wait_for_shutdown(monitor, folder, record["manifest"], allowed)
                    final = monitor.snapshot(case)
                    monitor.checkpoint(trace, "end")
                    with (folder / (case + ".writes.json")).open("x") as stats:
                        json.dump([initial, final], stats)
                    monitor.call("quit")
                    require(child.wait(timeout=30) == 0, "QEMU_EXIT")
                finally:
                    if child.poll() is None:
                        child.terminate()
                        child.wait(timeout=30)
    after = snapshot(folder)
    with (folder / (case + ".comparison.json")).open("x") as changes:
        json.dump([before, after], changes)
    seen = nvme.finish(folder, case, record["manifest"])
    compare(initial, final, case)
    serial = (folder / (case + ".log")).read_bytes()
    require(b"Secure boot enabled" in serial, "SECURE_BOOT")
    if case == "install":
        require(allowed, "INSTALL")
        verify_pregrant(folder)
        installation_change(before, after)
        boot_order(serial)
    else:
        require(not allowed and before == after and b"BM_GRANT_CONSUMED" not in serial, "WROTE")
        if case == "interrupt":
            require((folder / "spent").is_file() and b"BM_PAYLOAD_OK" in serial, "INTERRUPT")
        else:
            denial(case, serial)
        if case == "existing":
            with (folder / "blank.raw").open("rb") as f:
                f.seek(-1, os.SEEK_END)
                require(f.read() == b"x", "DATA")
    print(f"PASS {case} QMP+bytes NVMe=vm dsm={seen['dsm']} deallocate={seen['deallocate']} "
          f"ranges={seen['ranges']} write={seen['write']} write_zeroes={seen['write_zeroes']}",
          flush=True)


def main():
    from .__main__ import Parser
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--prepared", type=Path, required=True)
    parser.add_argument("--installed", type=Path)
    parser.add_argument("--firmware", type=Path, required=True)
    parser.add_argument("--node", required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--case", choices=CASES, required=True)
    try:
        run(**vars(parser.parse_args()))
    except Invalid as exc:
        print(f"실험 중단 [{exc}]", file=sys.stderr)
        return 2
    except FileExistsError:
        print("실험 중단 [OUTPUT_EXISTS]", file=sys.stderr)
        return 2
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError):
        print("실험 중단 [LAB]", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
