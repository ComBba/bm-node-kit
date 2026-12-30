import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from bmkit.validation import Invalid


class Cache(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.pin = [3, hashlib.sha256(b"abc").hexdigest()]

    def test_publish_only_complete_files_and_reuse(self):
        from bmkit.acquire import materialize
        def corrupt(f):
            f.write_bytes(b"abz")

        with self.assertRaises(Invalid):
            materialize(self.root, "apt/test", self.pin, corrupt)
        self.assertFalse((self.root / "apt/test").exists())
        self.assertEqual(list((self.root / "apt").iterdir()), [])
        materialize(self.root, "apt/test", self.pin, lambda f: f.write_bytes(b"abc"))
        materialize(self.root, "apt/test", self.pin, corrupt)
        data = self.root / "apt/test"
        self.assertEqual(data.read_bytes(), b"abc")
        data.write_bytes(b"bad")
        with self.assertRaises(Invalid):
            materialize(self.root, "apt/test", self.pin, lambda f: f.write_bytes(b"abc"))
        self.assertEqual(data.read_bytes(), b"bad")

    def test_no_traversal_links_or_overwriting_races(self):
        from bmkit.acquire import materialize
        (self.root / "dir").mkdir()
        (self.root / "shortcut").symlink_to(self.root / "dir")
        for name in ("shortcut/child", "../escape", "/outside", "dir/../file"):
            with self.assertRaises(Invalid):
                materialize(self.root, name, self.pin, lambda f: f.write_bytes(b"abc"))
        def concurrent(f):
            (self.root / "file").write_bytes(b"prior")
            f.write_bytes(b"abc")
        with self.assertRaises((FileExistsError, Invalid)):
            materialize(self.root, "file", self.pin, concurrent)
        self.assertEqual((self.root / "file").read_bytes(), b"prior")

    def test_signed_package_path_and_exact_mirror(self):
        from bmkit.acquire import package_url
        full = package_url("archive.ubuntu.com_ubuntu_dists_noble-updates",
                           "pool/main/d/demo/demo_1_amd64.deb")
        self.assertEqual(full, "https://snapshot.ubuntu.com/ubuntu/20261230T140000Z/"
                         "pool/main/d/demo/demo_1_amd64.deb")
        for bad in ("pool/../escape.deb", "https://other.invalid/p.deb",
                    "pool/%2e%2e/f.deb", "pool/path/file.deb?flag", "//other.invalid/p.deb"):
            with self.assertRaises(Invalid):
                package_url("archive.ubuntu.com_ubuntu_dists_noble", bad)
        with self.assertRaises(Invalid):
            package_url("unknown", "pool/a.deb")

    def test_proof_is_verified_before_publication_and_on_reuse(self):
        from bmkit.acquire import commit_verified
        def check(path):
            if path.read_bytes() != b"valid":
                raise Invalid("UNVERIFIED")
        with self.assertRaises(Invalid):
            commit_verified(self.root, "proof", check, lambda f: f.write_bytes(b"invalid"))
        self.assertFalse((self.root / "proof").exists())
        commit_verified(self.root, "proof", check, lambda f: f.write_bytes(b"valid"))
        (self.root / "proof").write_bytes(b"edited")
        with self.assertRaises(Invalid):
            commit_verified(self.root, "proof", check, lambda f: f.write_bytes(b"valid"))

    def test_public_cli_fails_cleanly_before_network(self):
        for command in ["acquire", "offline", "supply"]:
            with self.subTest(command=command):
                run = subprocess.run([sys.executable, "-B", "-m", "bmkit." + command,
                                      "--release", "latest", "--cache", str(self.root)],
                                     text=True, capture_output=True, timeout=10)
                self.assertEqual(run.returncode, 2, run.stderr)
                self.assertNotIn("Traceback", run.stderr)
                self.assertNotIn(str(self.root), run.stderr)
                self.assertEqual(list(self.root.iterdir()), [])

    def test_wrong_version_fails_before_fetch(self):
        from bmkit.acquire import acquire
        with self.assertRaises(Invalid):
            acquire(self.root, "latest", "cosign")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_smoke_only_gets_locked_inputs(self):
        from bmkit.offline import inputs
        keep = ("apt/debs/client_1_amd64.deb", "codex/codex-package-x86_64-unknown-linux-musl.tar.gz",
                "node/v24.22.3/node-v24.22.3-linux-x64.tar.gz")
        skip = ("iso/media.iso", "apt/tools/fw.deb", "codex/trusted_root.json")
        pins = {n:self.pin for n in keep + skip}
        actual = inputs(pins)
        self.assertEqual(set(actual), set(keep))
        with self.assertRaises(Invalid):
            inputs({"apt/debs/client_1_amd64.deb": self.pin})

    def test_desktop_mode_validates_before_extraction(self):
        result = subprocess.run([sys.executable, "-B", "-m", "bmkit.offline", "--help"],
                                capture_output=True, text=True, timeout=10)
        self.assertIn("--desktop", result.stdout)
        result = subprocess.run([sys.executable, "-B", "-m", "bmkit.offline", "--desktop",
                                 "--release", "noble-r9700-v1", "--cache", str(self.root)],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(str(self.root), result.stderr)
        self.assertFalse(list(self.root.iterdir()))

    def test_offline_containers_are_bounded_and_cannot_pull(self):
        from bmkit.offline import container
        command = container(self.root, "pinned")
        for flag in ("--pull=never", "--rm", "--network=none", "--cpus=2", "--memory=2g",
                     "--pids-limit=384", "--platform=linux/amd64"):
            self.assertIn(flag, command)
        self.assertNotIn("--privileged", command)
        self.assertTrue(any(arg.endswith("target=/cache,readonly") for arg in command))

    def test_desktop_depends_on_the_iso_instead_of_upgrading_everything(self):
        from bmkit.offline import inputs
        from bmkit.supply import release_files
        pins = release_files("noble-r9700-v1")
        isolated, desktop = inputs(pins), inputs(pins, desktop=True)
        self.assertEqual(len(isolated), 130)
        self.assertEqual(len(desktop), 59)
        for name in ("gcc-14-base", "libc6-dbg", "libstdc++6", "libgcc-s1"):
            subset = {n for n in desktop if n.startswith("apt/desktop/" + name + "_")}
            self.assertEqual(len(subset), 1)
            self.assertTrue(set(isolated).isdisjoint(subset))
            with self.assertRaises(Invalid):
                inputs({n: pin for n, pin in pins.items() if n not in subset}, desktop=True)
        for name in ("openssh-server", "openssh-client", "openssh-sftp-server",
                     "build-essential", "git", "tailscale", "curl"):
            self.assertTrue(any(n.startswith("apt/debs/" + name + "_") for n in desktop))
        self.assertFalse(any("python3.12_" in n for n in desktop))

    def test_desktop_rejects_duplicate_versions(self):
        from bmkit.offline import inputs
        from bmkit.supply import release_files
        pins = release_files("noble-r9700-v1")
        with self.assertRaises(Invalid):
            inputs(pins | {"apt/debs/openssh-server_other_amd64.deb": self.pin}, desktop=True)

    def test_bad_decompression_size_stops_before_staging(self):
        from bmkit.acquire import decompress
        import lzma
        packed = self.root / "input.xz"
        packed.write_bytes(lzma.compress(b"abcd"))
        with self.assertRaises(Invalid):
            decompress(packed, self.root / "out", 3)
