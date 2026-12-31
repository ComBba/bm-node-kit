"""자식 QEMU의 전용 파이프로만 가상 NVMe 쓰기 전후를 대조한다."""

import json
import os
import select
import stat
import time

from . import nvme
from .validation import require


# QMP 원자료는 그대로 보존한다. NVMe DSM 해제와 Write Zeroes는 이 통계로 셀 수 없다.
WRITES = ("wr_operations", "wr_bytes", "failed_wr_operations", "invalid_wr_operations",
          "unmap_operations", "unmap_bytes", "failed_unmap_operations", "invalid_unmap_operations")


def counters(rows, case):
    expected = {"target", "other"} if case == "extra" else {"target"}
    result = {}
    for row in rows:
        device = row.get("device")
        if device not in {"target", "other"}:
            continue
        stats = row["stats"]
        require(device not in result and stats.get("account_invalid") is True
                and stats.get("account_failed") is True, "ACCOUNTING")
        require(all(type(stats.get(k)) is int and stats[k] >= 0 for k in WRITES), "STATS")
        result[device] = {key: stats[key] for key in WRITES}
    require(result.keys() == expected, "DEVICES")
    return result


def validate_counters(table, case):
    # 사후 검증에서 읽은 JSON도 실행 중 QMP와 동일한 계수 집합이어야 한다.
    expected = {"target", "other"} if case == "extra" else {"target"}
    require(isinstance(table, dict) and table.keys() == expected, "DEVICES")
    for row in table.values():
        require(isinstance(row, dict) and row.keys() == set(WRITES)
                and all(type(n) is int and n >= 0 for n in row.values()), "STATS")


def idle(table, case):
    validate_counters(table, case)
    require(all(not any(stats.values()) for stats in table.values()), "INITIAL_IO")


def compare(before, after, case):
    idle(before, case)
    validate_counters(after, case)
    if case == "install":
        target = after["target"]
        require(target["wr_operations"] > 0 and target["wr_bytes"] > 0, "NO_IO")
        require(not any(n for k, n in target.items() if k.startswith(("failed_", "invalid_"))),
                "IO_ERROR")
    else:
        require(before == after, "WRITES")


class Monitor:
    def __init__(self, child):
        self.child = child
        self.buffer = b""
        self.index = 0
        require("QMP" in self.read(time.monotonic() + 30), "QMP")
        self.call("qmp_capabilities")

    def read(self, deadline):
        while b"\n" not in self.buffer:
            remaining = deadline - time.monotonic()
            require(remaining > 0 and select.select([self.child.stdout], [], [], remaining)[0],
                    "QMP_TIMEOUT")
            data = os.read(self.child.stdout.fileno(), 65536)
            require(data and len(self.buffer) < 1024**2, "QMP_IO")
            self.buffer += data
        line, _, self.buffer = self.buffer.partition(b"\n")
        return json.loads(line)

    def call(self, operation, event=None):
        require(operation in {"qmp_capabilities", "query-blockstats", "query-status",
                              "query-name", "query-version", "trace-event-get-state",
                              "stop", "cont", "system_powerdown", "quit"}, "OPERATION")
        msg = {"execute": operation}
        if operation == "trace-event-get-state":
            require(event in nvme.EVENTS, "TRACE_EVENT")
            msg["arguments"] = {"name": event}
        else:
            require(event is None, "OPERATION")
        self.index += 1
        data = json.dumps(msg | {"id": self.index}).encode() + b"\n"
        self.child.stdin.write(data)
        self.child.stdin.flush()
        end = time.monotonic() + 30
        while True:
            row = self.read(end)
            if "event" in row:
                continue
            require(row.get("id") == self.index and "return" in row, "QMP_REPLY")
            return row["return"]

    def checkpoint(self, path, phase):
        version = self.call("query-version")["qemu"]
        require(version == {"major": 11, "minor": 1, "micro": 2}
                and all(type(n) is int for n in version.values()), "TRACE_VERSION")
        for event in nvme.EVENTS:
            rows = self.call("trace-event-get-state", event)
            require(rows == [{"name": event, "state": "enabled"}], "TRACE_DISABLED")
        # 이 읽기 전용 호출의 실제 log 이벤트가 기록돼야 구간 경계가 성립한다.
        self.call("query-name")
        nvme.check_marker(path, phase)

    def state(self):
        return self.call("query-status")["status"]

    def snapshot(self, case):
        return counters(self.call("query-blockstats"), case)


def complete_request(path, digest):
    expected = (digest + "\n").encode("ascii")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid(),
            "POWER_REQUEST")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        current = os.fstat(file.fileno())
        require(os.path.samestat(info, current) and current.st_nlink == 1, "POWER_REQUEST")
        data = file.read(len(expected)+1)
    # 배타적으로 생성한 직후에는 아직 쓰기 버퍼의 일부만 보일 수 있다.
    require(expected.startswith(data), "POWER_REQUEST")
    return data == expected


def wait_for_shutdown(monitor, folder, digest, allowed):
    end = time.monotonic() + (21600 if allowed else 180)
    request = folder / "poweroff"
    sent = False
    while monitor.state() != "shutdown":
        require(time.monotonic() < end, "POWER_TIMEOUT")
        if allowed and not sent and os.path.lexists(request) and complete_request(request, digest):
            monitor.call("system_powerdown")
            end = time.monotonic() + 300
            sent = True
        time.sleep(2)
