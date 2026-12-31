"""실물 장치·키·ISO가 없는 빌더 경계 시험."""

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class Media(unittest.TestCase):
    def setUp(self):
        from bmkit import prepare, labguard
        self.make = prepare
        self.guard = labguard
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_no_default_disk_or_interactive_fallback(self):
        for node in ("node01", "node02"):
            cfg = self.make.config(node)["autoinstall"]
            self.assertEqual(cfg["version"], 1)
            self.assertEqual(cfg["identity"]["hostname"], node)
            self.assertEqual(cfg["identity"]["password"], "!")
            self.assertEqual(cfg["source"]["id"], "ubuntu-desktop-minimal")
            self.assertNotIn("interactive-sections", cfg)
            self.assertFalse(cfg["user-data"]["ssh_deletekeys"])
            self.assertFalse(cfg["refresh-installer"]["update"])
            self.assertEqual(cfg["apt"]["fallback"], "offline-install")
            self.assertEqual(cfg["timezone"], "Asia/Seoul")
            self.assertEqual(cfg["shutdown"], "reboot")
            self.assertIn("labguard.py", str(cfg["early-commands"]))
            self.assertIn("late.sh", str(cfg["late-commands"]))
            self.assertIn("poweroff", str(cfg["error-commands"]))
            self.assertNotIn("layout", cfg["storage"])
            self.assertEqual(cfg["storage"]["config"][0]["match"], {"serial": "BM-NO-TARGET"})
            self.assertNotIn("wipe", str(cfg["storage"]))

    def test_autoinstall_kernel_path_and_read_only_option(self):
        grub = self.make.GRUB
        self.assertIn("set timeout=0", grub)
        lines = [line for line in grub.splitlines() if line.strip().startswith("linux ")]
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertIn(" autoinstall subiquity.autoinstallpath=/cdrom/autoinstall.yaml ", line)
            self.assertIn("console=ttyS0,115200n8", line)
            self.assertNotIn("insecure", line)
        self.assertNotIn("bm.readonly", lines[0])
        self.assertIn("bm.readonly=1", lines[1])

    def test_preflight_fails_without_lab_and_for_unknown_release(self):
        for args in ([], ["--lab", "--release", "latest"], ["--lab", "--node", "device"]):
            result = subprocess.run([sys.executable, "-B", "-m", "bmkit", "prepare", "--node",
                                     "node02", "--release", "noble-r9700-v1", "--cache",
                                     str(self.root), "--output", str(self.root / "new"), *args],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(str(self.root), result.stdout + result.stderr)
            self.assertEqual(list(self.root.iterdir()), [])

    def test_new_output_only_and_no_repository_cache_alias(self):
        from bmkit.validation import ROOT
        outside = self.root / "sandbox"
        self.assertEqual(self.make.new_folder(outside), outside)
        (outside / "sentinel").write_bytes(b"safe")
        alias = self.root / "alias"
        alias.symlink_to(outside)
        for bad in (outside, alias, ROOT / "build", self.root / "missing" / "nested"):
            with self.assertRaises((ValueError, OSError)):
                self.make.new_folder(bad)
        self.assertEqual((outside / "sentinel").read_bytes(), b"safe")

    def test_payload_binds_node_plan_release_scripts_and_bytes(self):
        files = {"autoinstall.yaml": b"x", "bm/labguard.py": b"source",
                 "bm/late.sh": b"run", "boot/grub/grub.cfg": b"menu",
                 "bm/kit/files.sha256": b"data"}
        for name, data in files.items():
            p = self.root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        manifest = self.make.manifest(self.root, "node02")
        self.assertEqual(manifest["hardware"], self.guard.expected("node02"))
        self.assertNotEqual(manifest["plan"], self.make.manifest(self.root, "node01")["plan"])
        self.assertEqual(set(files), set(manifest["files"]))
        self.guard.verify_payload(self.root, manifest)
        for path, original in files.items():
            p = self.root / path
            p.write_bytes(bytes(len(original)))
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.guard.verify_payload(self.root, manifest)
            p.write_bytes(original)
        for bad in ("../outside", "/absolute", "bm/../input"):
            with self.assertRaises(ValueError):
                self.guard.verify_payload(self.root, manifest | {"files": {bad: "x"}})

    def test_stage_must_match_lock_before_storage_even_if_manifest_was_rebuilt(self):
        kit = self.root / "bm/kit"
        kit.mkdir(parents=True)
        entry = kit / "package"
        entry.write_bytes(b"original")
        checksum = self.guard.checksum(entry)
        listing = kit / "files.sha256"
        good = checksum + "  package\n"
        listing.write_text(good)
        manifest = self.make.manifest(self.root, "node02")
        self.guard.verify_kit(self.root, manifest)
        for damage in (good + good, "", good.replace("package", "../package"), good + "invalid"):
            listing.write_text(damage)
            with self.assertRaises(ValueError):
                self.guard.verify_kit(self.root, self.make.manifest(self.root, "node02"))
        listing.write_text(good)
        entry.write_bytes(b"modified")
        with self.assertRaises(ValueError):
            self.guard.verify_kit(self.root, self.make.manifest(self.root, "node02"))
        entry.write_bytes(b"original")
        (kit / "unsolicited.deb").write_bytes(b"bad")
        with self.assertRaises(ValueError):
            self.guard.verify_kit(self.root, self.make.manifest(self.root, "node02"))

    def test_other_install_variants_and_modified_source_metadata_cannot_reuse_bundle(self):
        cfg = self.make.config("node02")["autoinstall"]
        for name in ("ubuntu-desktop", "ubuntu-server", "ubuntu-desktop-minimal*"):
            with self.assertRaises(ValueError):
                self.make.check_source(name, self.make.SOURCES_SHA256)
        with self.assertRaises(ValueError):
            self.make.check_source(cfg["source"]["id"], "0"*64)
        self.make.check_source(cfg["source"]["id"], self.make.SOURCES_SHA256)

    def test_reject_missing_or_changed_boot_records(self):
        self.make.boot_record("El Torito   GPT   \nEl Torito boot img : 2  UEFI  y")
        for bad in ("", "GPT UEFI", "El Torito boot img : 1 BIOS y", "El Torito GPT"):
            with self.assertRaises(ValueError):
                self.make.boot_record(bad)

    def test_static_handoff_preserves_first_contact_and_has_no_gpu_operation(self):
        from bmkit.validation import ROOT
        late = (ROOT / "builder/late.sh").read_text()
        first = (ROOT / "builder/firstboot.sh").read_text()
        self.assertIn("--no-remove", late)
        self.assertIn("sshd -t", late)
        self.assertIn("ssh-keygen -A", late)
        self.assertIn("BM_FIRSTBOOT", first)
        self.assertIn("systemctl is-active", first)
        for bad in ("authorized_keys >", "userdel ", "mkfs", "tailscale up", "modprobe ", "rocm"):
            self.assertNotIn(bad, late + first)

    def test_boot_evidence_requires_no_interactive_login_and_explicit_serial_output(self):
        from bmkit.validation import ROOT
        first = (ROOT / "builder/firstboot.sh").read_text()
        late = (ROOT / "builder/late.sh").read_text()
        for token in ("who", "BM_FIRSTBOOT_PRELOGIN", "BM_FIRSTBOOT_FAIL", "BM_HOST_ID",
                      "BM_FIRSTBOOT_SSH_OK > /dev/ttyS0", "/usr/sbin/sshd -T"):
            self.assertIn(token, first)
        self.assertLess(first.index("BM_HOST_ID"), first.index("BM_FIRSTBOOT_SSH_OK"))
        self.assertLess(first.index("BM_FIRSTBOOT_PRELOGIN"), first.index("BM_HOST_ID"))
        self.assertIn("BM_LATE_FAIL", late)
        self.assertNotIn("set -x", late + first)
        self.assertNotIn("BASH_COMMAND", late + first)
        self.assertNotIn("authorized_keys >", late + first)

    def test_firstboot_order_follows_user_and_ssh_stages_without_multi_user_cycle(self):
        from configparser import ConfigParser
        from bmkit.validation import ROOT
        service = ConfigParser(interpolation=None)
        service.read(ROOT / "builder/bm-firstboot.service")
        self.assertEqual(service["Install"]["WantedBy"], "multi-user.target")
        ordered = set(service["Unit"]["After"].split())
        self.assertIn("ssh.service", ordered)
        self.assertIn("cloud-init.service", ordered)
        self.assertIn("ssh.service", service["Unit"]["Requires"].split())
        # 이 Desktop의 cloud-final은 multi-user.target 다음에야 실행된다.
        edges = {"multi-user.target": {"bm-firstboot.service"}, "bm-firstboot.service": ordered,
                 "cloud-final.service": {"multi-user.target"}, "ssh.service": {"cloud-init.service"}}
        from graphlib import TopologicalSorter
        order = list(TopologicalSorter(edges).static_order())
        self.assertLess(order.index("ssh.service"), order.index("bm-firstboot.service"))
        self.assertLess(order.index("bm-firstboot.service"), order.index("multi-user.target"))
        self.assertNotIn("cloud-final.service", service["Unit"].get("Wants", "").split())

    def test_windows_entry_is_only_a_system_wsl_launcher(self):
        from bmkit.validation import ROOT
        text = (ROOT / "PREPARE.cmd").read_text(encoding="ascii")
        self.assertIn(r"%SystemRoot%\System32\wsl.exe", text)
        self.assertIn("DisableDelayedExpansion", text)
        self.assertIn("if not exist", text)
        self.assertIn("exit /b 2", text)
        self.assertIn('--cd "%~dp0." --exec python3 -B -m bmkit prepare %*', text)
        self.assertEqual(text.splitlines()[-1], "exit /b %errorlevel%")
        for forbidden in ("--install", "--mount", "diskpart", "format ", "powershell", "sudo"):
            self.assertNotIn(forbidden, text.lower())

    def test_both_boot_entries_limit_casper_to_one_verified_read_only_cd(self):
        self.assertEqual(self.make.BOOT.get("casper/initrd"),
                         "26edba6a03a2424ddcb1a7a971acf137933a7fade74cf961594931976024550d")
        lines = [line.split() for line in self.make.GRUB.splitlines()
                 if line.strip().startswith("linux ")]
        self.assertEqual(len(lines), 2)
        for args in lines:
            for value in ("live-media=/dev/sr0", "LIVEMEDIA_TIMEOUT=60", "nopersistent", "noresume"):
                self.assertEqual(args.count(value), 1)
                self.assertLess(args.index(value), args.index("---"))
            self.guard.live_source(args, "/dev/sr0 iso9660 ro,noatime")
            for bad in ("/dev/sr1 iso9660 ro", "/dev/nvme0n1p2 ext4 ro",
                        "/dev/sr0 iso9660 rw", "/dev/sr0 ext4 ro", ""):
                with self.assertRaises(ValueError):
                    self.guard.live_source(args, bad)

    def test_casper_timeout_override_or_persistence_cannot_acquire_permission(self):
        argv = "live-media=/dev/sr0 LIVEMEDIA_TIMEOUT=60 nopersistent noresume ---".split()
        self.guard.live_source(argv, "/dev/sr0 iso9660 ro,relatime")
        for missing in argv[:4]:
            with self.assertRaises(ValueError):
                self.guard.live_source([word for word in argv if word != missing],
                                       "/dev/sr0 iso9660 ro")
        for extra in ("live-media=/dev/sr0", "live-media=/dev/sr1", "LIVEMEDIA_TIMEOUT=0",
                      "persistent", "resume=/dev/test", "todisk=/dev/test", "url=example.iso"):
            with self.subTest(argument=extra), self.assertRaises(ValueError):
                self.guard.live_source(argv + [extra], "/dev/sr0 iso9660 ro")

    def test_single_installer_identity_and_fixed_home(self):
        from bmkit import labcheck, workspace
        from bmkit.validation import ROOT
        cfg = self.make.config("node02")["autoinstall"]
        self.assertEqual(cfg["identity"]["username"], "bluemango")
        self.assertNotIn("users", cfg["user-data"])
        self.assertEqual(workspace.PARENT, Path("/home") / cfg["identity"]["username"])
        self.assertEqual(labcheck.DEST, cfg["identity"]["username"] + "@" + labcheck.HOST)
        late = (ROOT / "builder/late.sh").read_text()
        first = (ROOT / "builder/firstboot.sh").read_text()
        self.assertLess(late.index("installed_home"), late.index("BM_LATE_APT"))
        self.assertIn("/etc/ssh/bm-lab/bluemango", late)
        self.assertIn("user=bluemango,", first)
        self.assertLess(first.index("installed_home"), first.index("BM_FIRSTBOOT_PRELOGIN"))

    def test_private_build_exposes_only_verified_node_archive_without_replacement(self):
        from bmkit import doctor, managed
        from bmkit.supply import NODE
        late = (self.make.ROOT / "builder/late.sh").read_text()
        dest = Path("/opt/bm") / NODE
        self.assertEqual(managed.MIRROR, dest)
        self.assertIn(str(dest), doctor.commands("noble-r9700-v1")["node_mirror"])
        self.assertLess(late.index("sha256sum --quiet -c files.sha256"), late.index("mirror="))
        code = late[late.index("mirror="):late.index("mkdir /opt/bm/codex")]
        self.assertIn(str(dest), code)
        kit = self.root / "kit"
        source = kit / "node/v24.22.3" / NODE
        source.parent.mkdir(mode=0o700, parents=True)
        source.write_bytes(b"synthetic archive")
        before = source.stat().st_mode, kit.stat().st_mode
        target = self.root / NODE

        def handoff():
            return subprocess.run(["bash", "-ec", 'umask 077\n' + code.replace(str(dest), '"$1"'),
                                   "test", str(target)], cwd=kit, capture_output=True).returncode

        self.assertEqual(handoff(), 0)
        self.assertEqual(target.read_bytes(), source.read_bytes())
        self.assertEqual(target.stat().st_mode & 0o777, 0o644)
        self.assertEqual(before, (source.stat().st_mode, kit.stat().st_mode))
        target.write_bytes(b"keep")
        self.assertNotEqual(handoff(), 0)
        self.assertEqual(target.read_bytes(), b"keep")
        target.rename(self.root / "saved")
        target.symlink_to(self.root / "missing")
        self.assertNotEqual(handoff(), 0)
        self.assertTrue(target.is_symlink())
        self.assertFalse(target.exists())

    def test_home_check_is_read_only_even_on_repetition_and_conflicts(self):
        import pwd
        from types import SimpleNamespace
        from unittest.mock import patch
        home = self.root / "bluemango"
        account = dict(pw_name="bluemango", pw_uid=1000, pw_gid=1000, pw_dir=str(home))

        def validate(*users, initial=True, mode=None):
            original = Path.lstat

            def guest_stat(path):
                info = original(path)
                if path != home:
                    return info
                return SimpleNamespace(st_uid=1000, st_gid=1000,
                                       st_mode=info.st_mode if mode is None else mode)

            with (patch.object(Path, "lstat", guest_stat),
                  patch.object(self.guard, "HOME_ROOT", self.root),
                  patch.object(pwd, "getpwall", return_value=[SimpleNamespace(**u) for u in users])):
                self.guard.installed_home(initial=initial)
        with self.assertRaises((ValueError, FileNotFoundError)):
            validate(account)
        self.assertFalse(home.exists())
        home.mkdir(mode=0o700)
        memo = home / "memo"
        memo.write_text("keep")
        before = home.stat(), memo.stat()
        for u in ([], [account, account], [account | {"pw_name": "other"}],
                  [account | {"pw_dir": str(self.root)}], [account | {"pw_uid": 1001}],
                  [account | {"pw_gid": 1001}], [account | {"pw_uid": 0}]):
            with self.subTest(users=len(u)), self.assertRaises(ValueError):
                validate(*u)
        for mode in (0o770, 0o702, 0o500, 0o600, 0o300):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "^HOME$"):
                validate(account, mode=0o040000 | mode)
        for _ in range(2):
            validate(account)
        self.assertEqual(before, (home.stat(), memo.stat()))
        (home / "bm-setup").mkdir()
        with self.assertRaises(ValueError):
            validate(account)
        validate(account, initial=False)
        self.assertEqual(memo.read_text(), "keep")
        home.rename(self.root / "original")
        home.symlink_to(self.root / "original")
        with self.assertRaises(ValueError):
            validate(account, initial=False)
        self.assertTrue(home.is_symlink())
        self.assertEqual(memo.read_text(), "keep")
