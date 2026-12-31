import base64
import hashlib
import tempfile
from pathlib import Path
import unittest

from bmkit.validation import Invalid


class LabCheck(unittest.TestCase):
    def setUp(self):
        from bmkit import labcheck
        self.check = labcheck
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_reject_host_id_missing_changed_or_ambiguous(self):
        synthetic = hashlib.sha256(b"synthetic").digest()
        value = "SHA256:" + base64.b64encode(synthetic).decode().rstrip("=")
        good = b"BM_HOST_ID " + value.encode() + b"\r\n"
        self.assertEqual(self.check.serial_id(good), value)
        for bad in (b"", good + good, b"BM_HOST_ID fake", b"BM_HOST_ID \n",
                    b"BM_HOST_ID " + b"a"*43):
            with self.assertRaises(Invalid):
                self.check.serial_id(bad)

    def test_host_key_must_match_out_of_band_id_and_previous_record(self):
        data = b"synthetic public record"
        raw = base64.b64encode(data)
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        row = b"[127.0.0.1]:23456 " + b"ssh-ed25519 " + raw + b"\n"
        for bad in (row*2, row.replace(b"23456", b"23457"), b"invalid",
                    row.replace(raw, b"invalid!"), row.replace(b"ed25519", b"rsa")):
            with self.assertRaises(Invalid):
                self.check.trust(self.root, 23456, bad, fp)
        with self.assertRaises(Invalid):
            self.check.trust(self.root, 23456, row, "invalid")
        self.assertFalse(list(self.root.iterdir()))
        self.check.trust(self.root, 23456, row, fp)
        self.check.trust(self.root, 23456, row, fp)
        known = self.root / "known_hosts"
        known.write_bytes(b"prior\n")
        with self.assertRaises(Invalid):
            self.check.trust(self.root, 23456, row, fp)
        self.assertEqual(known.read_bytes(), b"prior\n")

    def test_new_sessions_ignore_local_config_and_agent(self):
        options = self.check.options(self.root, 23456)
        for value in ("/dev/null", "BatchMode=yes", "IdentityAgent=none",
                      "StrictHostKeyChecking=yes", "ControlPath=none", "ControlMaster=no",
                      "IdentitiesOnly=yes", "ForwardAgent=no", "Port=23456"):
            self.assertIn(value, options)
        for bad in (-1, 80, 65536, "other"):
            with self.assertRaises(Invalid):
                self.check.options(self.root, bad)

    def test_install_summary_must_confirm_no_removals(self):
        good = "13 upgraded, 44 newly installed, 0 to remove and 0 not upgraded."
        self.check.no_removals(good)
        for bad in ("", good.replace("0 to remove", "10 to remove"),
                    good + "\n" + good, "0 to remove", "missing"):
            with self.assertRaises(Invalid):
                self.check.no_removals(bad)

    def test_target_checks_include_epoch_architecture_and_language(self):
        from bmkit.supply import release_files
        expected = self.check.packages(release_files("noble-r9700-v1"))
        self.assertEqual(len(expected), 57)
        self.assertEqual(expected["openssh-server"], ("1:9.6p1-3ubuntu13.20", "amd64"))
        self.assertEqual(expected["git-man"][1], "all")
        valid = "".join(f"{key} {ver} {arch} installed\n" for key, (ver, arch) in expected.items())
        self.check.assert_packages(valid, expected)
        for altered in (valid + valid, valid.replace(" installed", " unpacked", 1),
                        valid.replace("amd64", "arm64", 1), valid.replace("1:9.6", "9.6"),
                        valid.partition("\n")[2]):
            with self.assertRaises(Invalid):
                self.check.assert_packages(altered, expected)

    def test_poweroff_request_is_local_exclusive_and_bound_to_spent_record(self):
        folder = self.root / "run-install"
        folder.mkdir()
        digest = "a"*64
        path = folder / "poweroff"
        with self.assertRaises((Invalid, OSError)):
            self.check.request_poweroff(self.root)
        self.assertFalse(path.exists())
        spent = folder / "spent"
        spent.write_text("incorrect")
        with self.assertRaises(Invalid):
            self.check.request_poweroff(self.root)
        self.assertFalse(path.exists())
        spent.write_text(digest + "\n")
        self.check.request_poweroff(self.root)
        self.assertEqual(path.read_text(), digest + "\n")
        with self.assertRaises((OSError, Invalid)):
            self.check.request_poweroff(self.root)
        self.assertEqual(path.read_text(), digest + "\n")

    def test_shutdown_never_sent_if_ssh_verification_failed(self):
        from unittest.mock import patch
        with patch.object(self.check, "connect", return_value=[]), \
             patch.object(self.check, "session", return_value="wrong"), \
             patch.object(self.check, "request_poweroff") as request:
            with self.assertRaises(Invalid):
                self.check.verify_guest(self.root, "node02", "noble-r9700-v1", "a"*64, poweroff=True)
            request.assert_not_called()

    def test_only_one_complete_install_and_authenticated_prelogin_sequence(self):
        stages = [b"BM_GRANT_CONSUMED", b"BM_LATE_OK", b"BM_FIRSTBOOT_PRELOGIN",
                  b"BM_HOST_ID ", b"BM_FIRSTBOOT_SSH_OK"]
        self.check.boot_order(b"\n".join(stages))
        for bad in (stages[1:], stages[:-1], stages[:2] + stages[3:], stages*2,
                    stages[::-1], stages + [b"BM_INSTALL_ERROR"], stages + [b"BM_STOP_DISK"]):
            with self.assertRaises(Invalid):
                self.check.boot_order(b"\n".join(bad))

    def test_ssh_keyscan_banner_is_not_a_second_key_or_persisted(self):
        data = b"synthetic host"
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        row = b"[127.0.0.1]:23456 " + b"ssh-ed25519 " + base64.b64encode(data) + b"\n"
        banner = b"# 127.0.0.1:23456 SSH-2.0-OpenSSH_synthetic local\n"
        self.check.trust(self.root, 23456, banner + row, fp)
        self.assertEqual((self.root / "known_hosts").read_bytes(), row)
        self.check.trust(self.root, 23456, row, fp)
        for wrong in (banner, banner + row*2, b"invalid\n" + row, banner + row + b"other\n"):
            with self.assertRaises(Invalid):
                self.check.trust(self.root, 23456, wrong, fp)
        self.assertEqual((self.root / "known_hosts").read_bytes(), row)

    def test_client_pair_matches_the_public_key_in_the_approved_image(self):
        from unittest.mock import patch
        private = self.root / "lab-key"
        public = self.root / "lab-key.pub"
        import os
        with os.fdopen(os.open(private, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as out:
            out.write(b"synthetic")
        key = b"ssh-ed25519 " + base64.b64encode(b"synthetic") + b" lab\n"
        public.write_bytes(key)
        manifest = {"files": {"bm/lab-key.pub": hashlib.sha256(key).hexdigest()}}
        with patch.object(self.check.subprocess, "run") as derive:
            derive.return_value.stdout = key
            self.check.client_identity(self.root, manifest)
            self.assertIn("-y", derive.call_args.args[0])
            derive.return_value.stdout = key.replace(b"ssh-ed25519", b"other")
            with self.assertRaises(Invalid):
                self.check.client_identity(self.root, manifest)
            derive.reset_mock()
            public.write_bytes(key.replace(b"lab", b"new"))
            with self.assertRaises(Invalid):
                self.check.client_identity(self.root, manifest)
            derive.assert_not_called()
            public.write_bytes(key)
            (self.root / "lab-key-cert.pub").touch()
            with self.assertRaises(Invalid):
                self.check.client_identity(self.root, manifest)
            derive.assert_not_called()

    def test_no_connection_using_linked_or_malformed_installation_records(self):
        from unittest.mock import patch
        folder = self.root / "run-install"
        folder.mkdir(mode=0o700)
        digest = "a"*64
        (self.root / "receipt.json").write_text('{"manifest":"' + digest + '"}')
        serial = (b"BM_GRANT_CONSUMED\nBM_LATE_OK\nBM_FIRSTBOOT_PRELOGIN\n"
                  b"BM_HOST_ID SHA256:" + b"a"*43 + b"\nBM_FIRSTBOOT_SSH_OK\n")
        import json
        from bmkit.monitor import WRITES
        entries = {"spent": digest.encode() + b"\n", "install.log": serial, "port": b"23456\n",
                   "install.before-grant.json": json.dumps(
                       {"target": dict.fromkeys(WRITES, 0)}).encode()}

        def connect():
            return self.check.connect(self.root, "node02", "noble-r9700-v1", "0"*64)

        with patch.object(self.check, "preflight"), patch.object(self.check, "confirm_metadata"), \
             patch.object(self.check, "client_identity"), patch.object(self.check, "trust"), \
             patch.object(self.check.subprocess, "run") as auth:
            for name, content in entries.items():
                (folder / name).write_bytes(content)
            connect()
            auth.assert_called_once()
            auth.reset_mock()
            for name in entries:
                path = folder / name
                other = self.root / name
                path.rename(other)
                for make in (path.symlink_to, path.hardlink_to):
                    make(other)
                    with self.subTest(name=name, link=make.__name__), self.assertRaises(Invalid):
                        connect()
                    path.unlink()
                other.rename(path)
            for name, malformed in (("spent", digest.encode()), ("port", b" 23456\n"),
                                    ("port", b"+23456\n"), ("port", b"23456\n\n"),
                                    ("install.before-grant.json", b"{}")):
                (folder / name).write_bytes(malformed)
                with self.subTest(name=name, kind=malformed[:1]), self.assertRaises(Invalid):
                    connect()
                (folder / name).write_bytes(entries[name])
            auth.assert_not_called()

    def test_ssh_does_not_expand_path_as_other_known_hosts(self):
        with_space = self.root / "scratch space" / "run-install"
        self.assertIn('UserKnownHostsFile="' + str(with_space / "known_hosts") + '"',
                      self.check.options(with_space, 23456))
        for name in ("unexpected%h", "line\nbreak", 'quote"', "path\\name", "path$variable"):
            with self.subTest(name=name), self.assertRaises(Invalid):
                self.check.options(self.root / name, 23456)

    def test_openssh_never_selects_default_identities_if_lab_file_disappears(self):
        import subprocess
        folder = self.root / "space inside" / "run-install"
        folder.mkdir(parents=True)
        identity = folder.parent / "lab-key"
        options = self.check.options(folder, 23456)

        # -G는 설정을 출력하고 종료한다. 키 생성·읽기·접속 없이 경로 선택만 본다.
        for present in (False, True):
            with self.subTest(present=present):
                if present:
                    identity.touch(mode=0o600)
                result = subprocess.run(["ssh", "-G", *options, "-T", self.check.DEST],
                                        stdin=subprocess.DEVNULL, capture_output=True, check=True,
                                        timeout=10, text=True)
                paths = [line.split(" ", 1)[1] for line in result.stdout.splitlines()
                         if line.startswith("identityfile ")]
                self.assertTrue(paths == [str(identity)], "LAB_IDENTITY_ONLY")
                self.assertTrue("identityagent none" in result.stdout.splitlines())
                self.assertEqual(identity.exists(), present)

    def test_linked_trust_storage_stops_before_keyscan(self):
        import os
        from unittest.mock import patch
        record = self.root / "prior"
        record.write_bytes(b"preserve")
        known = self.root / "known_hosts"
        for make in (os.link, os.symlink):
            make(record, known)
            with self.subTest(link=make.__name__), patch.object(self.check.subprocess, "run") as scan:
                with self.assertRaisesRegex(Invalid, "HOST_FILE"):
                    self.check.authenticate(self.root, 23456, "synthetic")
                scan.assert_not_called()
                self.assertEqual(record.read_bytes(), b"preserve")
            known.unlink()

    def test_recorded_port_numeric_boundaries(self):
        for value in (1000, 1023, 1024, 65535, 65536, 99999):
            with self.subTest(port=value):
                (self.root / "port").write_text(f"{value}\n")
                if 1024 <= value <= 65535:
                    self.assertEqual(self.check.recorded_port(self.root), value)
                else:
                    with self.assertRaisesRegex(Invalid, "PORT"):
                        self.check.recorded_port(self.root)
