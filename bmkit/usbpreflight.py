"""Windows의 읽기 전용 USB 재열거. 관리자 권한 획득과 기록은 수행하지 않는다."""

import json
import os
from pathlib import Path
import subprocess

from .physical import usb_files, usb_target
from .validation import require

SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$assignment = [Console]::In.ReadToEnd() | ConvertFrom-Json
$serials = @($assignment.node01, $assignment.node02)
$inspectSerials = $serials
if($assignment.selected_serial) {$inspectSerials = @($assignment.selected_serial)}
$rows = @(Get-Disk)
$disks = @($rows | ForEach-Object {
    [ordered]@{number=[int]$_.Number; serial=[string]$_.SerialNumber;
        model=[string]$_.FriendlyName; bytes=[long]$_.Size; bus=[string]$_.BusType;
        boot=[bool]$_.IsBoot; system=[bool]$_.IsSystem;
        online=([string]$_.OperationalStatus -ceq 'Online'); readonly=[bool]$_.IsReadOnly}
})
$volumes = @(
    foreach($disk in $rows) {
        if($inspectSerials -cnotcontains [string]$disk.SerialNumber) {continue}
        foreach($partition in @(Get-Partition -DiskNumber $disk.Number)) {
            $volume = @(Get-Volume -Partition $partition)
            if($volume.Count -ne 1 -or -not $partition.DriveLetter) {throw 'USB_VOLUME'}
            $root = [string]$partition.DriveLetter + ':\'
            $entries = @(Get-ChildItem -LiteralPath $root -Force | ForEach-Object {
                $reparse = [bool]($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
                $entry = [ordered]@{name=$_.Name; directory=[bool]$_.PSIsContainer;
                                    reparse=$reparse}
                if(-not $_.PSIsContainer -and -not $reparse) {
                    $entry.bytes = [long]$_.Length
                    if($_.Name -ceq 'Introducing the New SANDISK App.pdf') {
                        $stream = [IO.File]::OpenRead($_.FullName)
                        $hash = [Security.Cryptography.SHA256]::Create()
                        try {
                            $entry.sha256 = [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
                        } finally {$hash.Dispose(); $stream.Dispose()}
                    }
                }
                $entry
            })
            [ordered]@{serial=[string]$disk.SerialNumber; number=[int]$disk.Number;
                partition=[int]$partition.PartitionNumber; letter=[string]$partition.DriveLetter;
                guid=[string]$volume[0].Path; offset=[long]$partition.Offset; bytes=[long]$partition.Size;
                filesystem=[string]$volume[0].FileSystem; entries=$entries}
        }
    }
)
[ordered]@{disks=$disks; volumes=$volumes} | ConvertTo-Json -Depth 8 -Compress
"""


def inventory(assignment, node=None):
    require(os.name == "nt", "WINDOWS_ONLY")
    require(node is None or node in ("node01", "node02"), "NODE")
    # PATH에서 같은 이름 프로그램을 선택하지 않는다. 전역 설정이나 권한은 바꾸지 않는다.
    root = Path(os.environ["SystemRoot"])
    executable = root / "System32/WindowsPowerShell/v1.0/powershell.exe"
    require(executable.is_file(), "WINDOWS_POWERSHELL")
    result = subprocess.run([str(executable), "-NoProfile", "-NonInteractive", "-Command", SCRIPT],
                            input=json.dumps({**assignment, **({"selected_serial": assignment[node]} if node else {})}),
                            capture_output=True, encoding="utf-8",
                            timeout=60, check=False)
    require(result.returncode == 0, "USB_QUERY")
    try:
        value = json.loads(result.stdout)
    except (ValueError, RecursionError) as exc:
        raise ValueError("USB_QUERY") from exc
    require(isinstance(value, dict) and set(value) == {"disks", "volumes"}, "USB_QUERY")
    return value


def _selected(value, assignment, node, backup):
    require(isinstance(value, dict) and set(value) == {"disks", "volumes"}, "USB_QUERY")
    number = usb_target(value["disks"], assignment, node)
    require(isinstance(value["volumes"], list)
            and all(isinstance(row, dict) for row in value["volumes"]), "USB_VOLUME")
    volumes = [row for row in value["volumes"] if row.get("serial") == assignment[node]]
    require(len(volumes) == 1, "USB_VOLUME")
    volume = volumes[0]
    require(type(volume.get("number")) is int and volume["number"] == number
            and type(volume.get("partition")) is int and volume["partition"] == 1
            and volume.get("filesystem") == "FAT32" and isinstance(volume.get("letter"), str)
            and len(volume["letter"]) == 1 and "A" <= volume["letter"] <= "Z", "USB_VOLUME")
    usb_files(volume.get("entries"), backup)
    disk, = [row for row in value["disks"] if row.get("serial") == assignment[node]]
    return disk, volume


def check(assignment, node, preserved_pdf):
    """두 번의 실제 관측이 일치해야 통과한다. 통과해도 쓰기 허가는 아니다."""
    first = _selected(inventory(assignment, node), assignment, node, preserved_pdf)
    second = _selected(inventory(assignment, node), assignment, node, preserved_pdf)
    require(first == second, "USB_CHANGED")
    return {"status": "PASS", "number": second[0]["number"], "letter": second[1]["letter"],
            "physical_write": False, "internal_write": False}
