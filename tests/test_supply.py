import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from bmkit.validation import Invalid

VERSION = "noble-r9700-v1"


class Supply(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name).resolve()

    def test_cli_requires_exact_version_and_independent_evidence(self):
        for version, code in [("latest", "RELEASE"), ("main", "RELEASE"),
                              (VERSION, "NO_VERIFIED_CACHE")]:
            with self.subTest(version=version):
                result = subprocess.run([sys.executable, "-B", "-m", "bmkit.supply",
                                         "--release", version, "--cache", str(self.path)],
                                        capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(code, result.stderr)
                self.assertNotIn(str(self.path), result.stderr)

    def test_streaming_cache_rejects_corruption_and_aliases(self):
        from bmkit.supply import check_blob
        pin = [3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"]
        f = self.path / "blob"
        f.write_bytes(b"abc")
        check_blob(self.path, "blob", pin)
        for bad in [b"abd", b"", b"abcd"]:
            f.write_bytes(bad)
            with self.assertRaises(Invalid):
                check_blob(self.path, "blob", pin)
        f.write_bytes(b"abc")
        alias = self.path / "link"
        alias.symlink_to(f)
        for name in ["link", "../" + self.path.name + "/blob", str(f)]:
            with self.assertRaises(Invalid):
                check_blob(self.path, name, pin)

    def test_immutable_copy_selection_fails_closed(self):
        from bmkit.supply import select, check_blob
        a, b = self.path / "primary", self.path / "backup"
        a.mkdir()
        b.mkdir()
        pin = [3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"]

        def verify(path):
            check_blob(path, "content", pin)
            check_blob(path, "support", pin)

        (a / "content").write_bytes(b"abc")
        (b / "support").write_bytes(b"abc")
        with self.assertRaises(Invalid):
            select(a, b, verify)
        (a / "support").write_bytes(b"xyz")
        (b / "content").write_bytes(b"abc")
        self.assertEqual(select(a, b, verify), b)
        (a / "support").write_bytes(b"abc")
        self.assertEqual(select(a, b, verify), a)
        (a / "content").write_bytes(b"xyz")
        (b / "support").write_bytes(b"xyz")
        with self.assertRaises(Invalid):
            select(a, b, verify)

    def test_gpgv_non_utf8_diagnostics_never_relax_exact_fingerprint(self):
        from unittest.mock import patch
        from bmkit.supply import signed
        expected = "A"*40
        diagnostic = b"[GNUPG:] GOODSIG unrelated \xcc\xff\n"
        valid = b"[GNUPG:] VALIDSIG " + expected.encode("ascii") + b" 2026-01-01\n"
        with patch("bmkit.supply.subprocess.run") as run:
            run.return_value.stdout = diagnostic + valid
            signed(self.path / "fixture", expected, self.path / "data")
            self.assertTrue(run.call_args.kwargs["check"])
            for bad in (b"", valid * 2, b"[GNUPG:] VALIDSIG \n", valid.replace(b"A"*40, b"B"*40),
                        valid.replace(b"A"*40, b"A"*40 + b"\xff")):
                run.return_value.stdout = diagnostic + bad
                with self.assertRaises(Invalid):
                    signed(self.path / "fixture", expected, self.path / "data")

    def test_exact_checksum_entry_no_glob_or_duplicate(self):
        from bmkit.supply import checksum
        digest = "d"*64
        for prefix in (" *", "  "):
            checksum(f"{digest}{prefix}file.iso\n", "file.iso", digest)
        good = f"{digest} *file.iso\n"
        for bad in ["", good*2, good.replace(".iso", ".iso.zsync"),
                    good.replace("file", "File"), good.replace("dd", "FF"),
                    good.replace("file", "../file")]:
            with self.assertRaises(Invalid):
                checksum(bad, "file.iso", digest)

    def test_index_membership_requires_right_architecture_version_and_bytes(self):
        from bmkit.supply import apt_members
        digest = hashlib.sha256(b"abc").hexdigest()
        row = f"Package: demo\nArchitecture: amd64\nVersion: 1:2.3\nSize: 3\nSHA256: {digest}\n\n"
        index = self.path / "Packages"
        pins = {"demo_1%3a2.3_amd64.deb": [3, digest]}
        index.write_text(row)
        apt_members([index], pins)
        for old, new in [("amd64", "arm64"), ("1:2.3", "2.3"), ("Size: 3", "Size: 4"),
                         (digest, "e"*64), ("demo", "other")]:
            index.write_text(row.replace(old, new))
            with self.assertRaises(Invalid):
                apt_members([index], pins)

    def test_release_metadata_binds_full_index_name(self):
        from bmkit.supply import index_entry
        digest = "f"*64
        name = "main/binary-amd64/Packages"
        accepted = f"SHA256:\n {digest}   123 {name}\n"
        index_entry(accepted, name, [123, digest])
        for mutated in [accepted.replace("amd64", "arm64"), accepted.replace("123", "122"),
                        accepted.replace("SHA256:", "SHA1:"), accepted+accepted]:
            with self.assertRaises(Invalid):
                index_entry(mutated, name, [123, digest])

    def test_real_lock_requires_all_runtime_families(self):
        from bmkit.supply import release_files
        files = release_files(VERSION)
        for prefix in ["iso/ubuntu-24.04.5.1-desktop-amd64.iso", "iso/SHA256SUMS.gpg",
                       "node/v24.22.3/node-v24.22.3-linux-x64.tar.gz",
                       "codex/codex-package-x86_64-unknown-linux-musl.tar.gz",
                       "codex/trusted_root.json", "apt/debs/openssh-client_",
                       "apt/debs/openssh-server_", "apt/debs/openssh-sftp-server_",
                       "apt/debs/tailscale_1.106.6_amd64.deb", "apt/tools/ovmf_"]:
            self.assertTrue(any(name.startswith(prefix) for name in files), prefix)

    def test_missing_and_unsafe_cache_members_block_even_before_use(self):
        from bmkit.supply import validate_lock
        from bmkit.validation import ROOT, load
        data = load(ROOT / "locks/noble-r9700-v1.json")
        pins = data["files"]
        for bad in [data | {"base": "ubuntu:latest"}, data | {"arch": "arm64"},
                    data | {"release": "new"}, data | {"unknown": "test"},
                    data | {"files": {name: pin for name, pin in pins.items()
                                      if not name.startswith("apt/debs/openssh-client_")}},
                    data | {"files": pins | {"../escape": [3, "a"*64]}},
                    data | {"files": pins | {"iso/extra": [True, "b"*64]}}]:
            with self.assertRaises(Invalid):
                validate_lock(bad)

    def test_release_binds_base_and_entire_package_set(self):
        from bmkit.supply import validate_lock
        from bmkit.validation import ROOT, load
        data = load(ROOT / "locks/noble-r9700-v1.json")
        files = data["files"]
        name = next(k for k in files if k.startswith("apt/debs/openssh-server_"))
        for modified in (data | {"base": "ubuntu@sha256:" + "1"*64},
                         data | {"files": files | {name: [files[name][0], "0"*64]}},
                         data | {"files": {k: v for k, v in files.items()
                                           if not k.startswith("apt/tools/ovmf_")}}):
            with self.subTest(), self.assertRaises(Invalid):
                validate_lock(modified)

    def test_cache_files_cannot_have_a_second_link(self):
        from bmkit.supply import check_blob
        one = self.path / "one"
        one.write_bytes(b"abc")
        (self.path / "linked").hardlink_to(one)
        with self.assertRaises(Invalid):
            check_blob(self.path, "one", [3, hashlib.sha256(b"abc").hexdigest()])

    def test_prevent_silent_missing_support_and_unlisted_packages(self):
        from bmkit.supply import verify_set
        pin = [3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"]
        package_dir = self.path / "apt/debs"
        package_dir.mkdir(parents=True)
        package = package_dir / "example.deb"
        package.write_bytes(b"abc")
        pins = {"apt/debs/example.deb": pin, "support": pin}
        with self.assertRaises(Invalid):
            verify_set(self.path, pins)
        (self.path / "support").write_bytes(b"abc")
        verify_set(self.path, pins)
        (package_dir / "extra.deb").write_bytes(b"abc")
        with self.assertRaises(Invalid):
            verify_set(self.path, pins)
