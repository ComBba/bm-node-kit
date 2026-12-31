"""QEMU 11.1.2의 NVMe 명령과 해제 범위 관측. 전체 VM만 집계한다."""

from collections import Counter
import hashlib
import io
import json
import os
import re

from .validation import evidence, load, require


EVENTS = ("qmp_enter_query_name", "qmp_enter_cont", "qmp_enter_quit",
          "pci_nvme_io_cmd", "pci_nvme_write", "pci_nvme_dsm",
          "pci_nvme_dsm_deallocate", "pci_nvme_identify_ctrl")
CHECK = b"qmp_enter_query_name {}\n"
CONTINUE = b"qmp_enter_cont {}\n"
QUIT = b"qmp_enter_quit {}\n"
START = (CHECK, CONTINUE)
PAUSED = ("install", "existing", "replay", "interrupt", "changed")
PHASES = {"complete": START + (CHECK, QUIT),
          "before": START + (CHECK,),
          "interrupt": START + (CHECK, CHECK, QUIT),
          "install": START + (CHECK, CONTINUE, CHECK, QUIT)}
NAMES = {0: "flush", 1: "write", 2: "read", 8: "write_zeroes", 9: "dsm"}
COMMAND = re.compile(
    rb"pci_nvme_io_cmd cid ([0-9]+) nsid 0x([0-9a-f]+) sqid [0-9]+ "
    rb"opc 0x([0-9a-f]+) opname 'NVME_NVM_CMD_([A-Z_]+)'\n")
WRITE = re.compile(
    rb"pci_nvme_write cid ([0-9]+) opname 'NVME_NVM_CMD_(WRITE|WRITE_ZEROES)' "
    rb"nsid ([0-9]+) nlb [1-9][0-9]* count [1-9][0-9]* lba 0x[0-9a-f]+\n")
DSM = re.compile(rb"pci_nvme_dsm nr ([0-9]+) attr 0x([0-9a-f]+)\n")
RANGE = re.compile(rb"pci_nvme_dsm_deallocate slba [0-9]+ nlb [1-9][0-9]*\n")


def quiet(counts):
    require(not any(counts[k] for k in ("write", "write_zeroes", "deallocate", "ranges")),
            "NVME_ACTIVITY")


def scan(data, *, phase="complete"):
    """명령 트레이스와 별도 쓰기·DSM 이벤트가 모두 일치해야 수치를 반환한다."""
    require(phase in PHASES, "TRACE_PHASE")
    markers = PHASES[phase]
    counts = dict.fromkeys((*NAMES.values(), "deallocate", "ranges"), 0)
    writes = Counter()
    boundary = identified = attributes = ranges = 0
    for line in io.BytesIO(data):
        require(len(line) <= 512 and line.endswith(b"\n"), "TRACE_LINE")
        if line in (CHECK, CONTINUE, QUIT):
            require(boundary < len(markers) and line == markers[boundary], "TRACE_MARKER")
            if line == CHECK and boundary:
                require(identified and counts["read"] and not writes and not attributes
                        and not ranges, "TRACE_INCOMPLETE")
                if boundary == 2 and phase != "complete":
                    quiet(counts)
            boundary += 1
            continue

        require(0 < boundary < len(markers) and markers[boundary-1] == CONTINUE, "TRACE_ORDER")
        if line == b"pci_nvme_identify_ctrl identify controller\n":
            identified += 1
        elif cmd := COMMAND.fullmatch(line):
            cid, ns, code, name = cmd.groups()
            key = NAMES.get(int(code, 16))
            require(key and key.upper().encode() == name, "TRACE_OPCODE")
            counts[key] += 1
            if key == "dsm":
                attributes += 1
            elif key in ("write", "write_zeroes"):
                writes[int(cid), int(ns, 16), name] += 1
        elif record := WRITE.fullmatch(line):
            cid, name, ns = record.groups()
            item = (int(cid), int(ns), name)
            require(writes[item] > 0, "TRACE_WRITE")
            writes[item] -= 1
            if not writes[item]:
                del writes[item]
        elif dsm := DSM.fullmatch(line):
            nr, attr = int(dsm[1]), int(dsm[2], 16)
            require(attributes and 1 <= nr <= 256 and attr < 8, "TRACE_DSM")
            attributes -= 1
            if attr & 4:
                counts["deallocate"] += 1
                ranges += nr
        else:
            # 범위 행에는 장치 식별자와 명령 ID가 없다. 동시 요청은 전체 수만 대조한다.
            require(RANGE.fullmatch(line) and ranges, "TRACE_RANGE")
            ranges -= 1
            counts["ranges"] += 1
    require(boundary == len(markers), "TRACE_INCOMPLETE")
    return {"status": "PASS", "scope": "vm", **counts}


def arguments():
    return ["-msg", "timestamp=off"] + [v for name in EVENTS for v in ("-trace", name)]


def check_marker(path, phase):
    data = evidence(path, 256*1024**2)
    if phase == "start":
        require(data == CHECK, "TRACE_START")
    elif phase == "before":
        scan(data, phase="before")
    else:
        require(phase == "end" and data.endswith(CHECK), "TRACE_END")


def summary(folder, case, digest):
    raw = evidence(folder / (case + ".trace"), 256*1024**2)
    phase = "install" if case in PAUSED else "complete"
    counts = scan(raw, phase="interrupt" if case == "interrupt" else phase)
    if case != "install":
        quiet(counts)
    else:
        _, final = load(folder / "install.writes.json", outside=True)
        require(counts["write"] == final["target"]["wr_operations"], "TRACE_WRITES")
    record = {"case": case, "manifest": digest, "qemu": "11.1.2",
              "events": EVENTS, "trace": hashlib.sha256(raw).hexdigest()}
    sources = ["log", "comparison.json", "writes.json"]
    if case == "changed":
        require(evidence(folder / "changed.reason", 32) == b"INPUT_CHANGED\n", "NO_INPUT_CHANGE")
        sources.append("reason")
    if case == "install" and os.path.lexists(folder / "install.before-grant.json"):
        sources.append("before-grant.json")
    for suffix in sources:
        data = evidence(folder / (case + "." + suffix), 16*1024**2)
        record[suffix] = hashlib.sha256(data).hexdigest()
    return counts, (json.dumps(record, sort_keys=True) + "\n").encode("ascii")


def finish(folder, case, digest):
    counts, record = summary(folder, case, digest)
    with (folder / (case + ".nvme.json")).open("xb") as out:
        out.write(record)
        out.flush()
        os.fsync(out.fileno())
    return counts


def review(folder, case, digest):
    proof = folder / (case + ".nvme.json")
    if not os.path.lexists(proof) and not os.path.lexists(folder / (case + ".trace")):
        require(case != "changed", "TRACE_INCOMPLETE")
        return {"status": "NOT_RUN", "scope": "vm"}
    counts, expected = summary(folder, case, digest)
    require(evidence(proof, 4096) == expected, "TRACE_RECORD")
    return counts
