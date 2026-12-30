"""모의 관측값의 다음 동작을 판정한다. 실물 승인과 쓰기 기능은 없다."""

from hashlib import sha256


def simulate(plan, identity, facts):
    def result(verdict, reasons):
        return dict(verdict=verdict, reasons=reasons, synthetic=True, write_allowed=False)

    release = plan["release"]
    serial = identity["ssd_serial"]
    expected = dict(node=plan["name"], serial=serial, release=release)
    if facts["approval"] != expected:
        return result("STOP", ["NO_APPROVAL"])

    reasons = []
    if facts["wiring"] != plan["power_steps"]:
        reasons.append("WIRING")
    for key in ("node", "board", "cpu"):
        if facts[key] != plan["name" if key == "node" else key]:
            reasons.append(key.upper())
    disks = facts["disks"]
    if len({d["serial"].upper() for d in disks}) != len(disks):
        reasons.append("DUPLICATE_DEVICE")
    if len(disks) > 1:
        reasons.append("EXTRA_DISK")
    if not disks or any(d["serial"] != serial or d["model"] != plan["system_disk"]
                        or d["bus"] != "nvme" or d["bytes"] != 2_000_398_934_016
                        for d in disks):
        reasons.append("SSD")
    if any(not d["blank"] for d in disks):
        reasons.append("DATA")
    for field, code in [("key_present", "PUBLIC_KEY"), ("ssh_present", "SSH"),
                        ("codex_present", "CODEX"), ("nic", "NIC"), ("compatible", "UNVERIFIED")]:
        if not facts[field]:
            reasons.append(code)
    for field in ("bundle", "medium"):
        if facts[field + "_sha256"] != sha256(f"test-{field}-v1".encode()).hexdigest():
            reasons.append(field.upper())
    remote = [reason for ok, reason in (
        (facts["online"], "OFFLINE"), (facts["github"], "GITHUB"),
        (facts["remote_release"] == release, "REMOTE_VERSION"),
        (facts["remote_verified"], "REMOTE_SIGNATURE")) if not ok]
    if remote and (not facts["local_verified"] or facts["local_release"] != release):
        reasons.append("LOCAL_INVALID")
    if reasons:
        return result("STOP", reasons)
    if not facts["dhcp"]:
        return result("WAIT", ["DHCP"] + remote)
    if facts["gpu_count"] != plan["gpu_count"]:
        return result("SSH_ONLY", ["GPU_COUNT"] + remote)
    if not facts["online"] and not facts["orca_cached"]:
        return result("SSH_ONLY", ["ORCA"] + remote)
    if not facts["authenticated"]:
        return result("WAIT", ["AUTH"] + remote)
    return result("LOCAL" if remote else "NEXT", remote)
