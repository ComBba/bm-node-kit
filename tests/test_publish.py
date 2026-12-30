"""임시 Git 저장소에서 공개 검사 도구의 실제 거부 동작을 확인한다."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "public.py"


class Publish(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.env = dict(PATH=os.environ["PATH"], HOME=tmp.name, GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "-q")
        self.git("config", "user.name", "fixture")
        self.git("config", "user.email", "fixture@users.noreply.github.com")
        self.doc = self.path / "README.md"
        self.doc.write_text("public\n")
        (self.path / "PUBLIC.txt").write_text("PUBLIC.txt\nREADME.md\n")
        self.commit()

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.path, env=self.env, check=True, capture_output=True)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "fixture")

    def audit(self, code, *args):
        result = subprocess.run([sys.executable, "-B", str(TOOL), *args], cwd=self.path,
                                env=self.env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0 if code == "PASS" else 1, result.stderr)
        self.assertIn(code, result.stdout + result.stderr)
        self.assertNotIn("SENTINEL", result.stderr + result.stdout)

    def test_safe_history(self):
        self.audit("PASS", "--history")
        self.audit("PASS")

    def test_unlisted_file_and_symlink(self):
        extra = self.path / "SENTINEL.pdf"
        extra.write_bytes(b"data")
        self.commit()
        self.audit("ALLOWLIST")
        extra.unlink()
        self.doc.unlink()
        self.doc.symlink_to("SENTINEL")
        self.commit()
        self.audit("FILE_MODE")

    def test_deleted_secret_still_fails(self):
        self.doc.write_text("ghp_" + "SENTINEL" * 6)
        self.commit()
        self.doc.write_text("ok")
        self.commit()
        self.audit("PASS")
        self.audit("SECRET", "--history")

    def test_private_author_rejected(self):
        self.git("config", "user.email", "SENTINEL" + "@" + "invalid.example")
        self.doc.write_text("ok")
        self.commit()
        self.audit("IDENTITY", "--history")

    def test_local_path_and_binary_refused(self):
        for data, code in [(b"/Users/" + b"SENTINEL/file", "PRIVATE"),
                           (b"unexpected\x00bytes", "BINARY")]:
            self.doc.write_bytes(data)
            self.commit()
            self.audit(code)
