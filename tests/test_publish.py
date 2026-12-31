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

    def test_quoted_secrets_and_carrier_addresses(self):
        value = "SENTINEL" + "9" * 12
        for key in ["password", "api_key", "access_token", "accessToken", "refreshToken",
                    "apiToken", "clientSecret", "AuthKey", "private-key", "secret"]:
            for pattern in ['"{}": "{}"', "'{}': '{}'", '{} = "{}"']:
                self.doc.write_text(pattern.format(key, value))
                self.commit()
                with self.subTest(key=key, syntax=pattern[:1]):
                    self.audit("SECRET")
        for address in ["64.0.0", "75.60.32", "127.255.255"]:
            self.doc.write_text("ip=100." + address)
            self.commit()
            with self.subTest(address=address):
                self.audit("PRIVATE")

    def test_benign_boundaries(self):
        value = " ".join("100." + rest for rest in
                         ["63.255.255", "128.0.0", "64.256.3", "64.0.256"])
        self.doc.write_text(value + ' "token_count": "20" "password": "" ' +
                            ' "authkey": null ' + 'token = calculate()')
        self.commit()
        self.audit("PASS", "--history")

    def test_normal_field_names_empty_values_and_calls(self):
        pairs = [("password_hint", "harmless"), ("nonsecret", "documentation"),
                 ("DB_PASSWORD_RESET", "manual-only"), ("OPENAI_API_KEY_NAME", "example"),
                 ("user_password", ""), ("token_count", "1234567890")]
        self.doc.write_text("\n".join(f"{name} = '{value}'" for name, value in pairs)
                            + "\nDB_PASSWORD = os.getenv('fixture')\n"
                            + "user_password = make_password()\n"
                            + "token: null\n")
        self.commit()
        self.audit("PASS", "--history")

    def test_only_complete_calls_are_safe(self):
        for field, call in [("token", "new_token()"), ("secret", "os.getenv('input')"),
                            ("DB_PASSWORD", "values.lookup(item)  # local"),
                            ("secret", 're.compile(\n    r"sample(a)"\n)'),
                            ("user_password", r"make_password()\n")]:
            self.doc.write_text(field + " = " + call)
            self.commit()
            self.audit("PASS", "--history")

    def test_long_single_line_scans_without_unbounded_restart(self):
        for suffix, code in [("", "PASS"), ("@invalid.example", "PRIVATE"),
                             ("@users.noreply.github.com", "PASS")]:
            with self.subTest(code=code):
                self.doc.write_text("a" * (250 * 1024) + suffix)
                self.commit()
                result = subprocess.run([sys.executable, "-B", str(TOOL)], cwd=self.path,
                                        env=self.env, text=True, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, int(code != "PASS"))
                self.assertIn(code, result.stdout + result.stderr)
                self.assertLess(len(result.stdout + result.stderr), 200)

    def test_allowlist_is_bound_to_each_commit_including_renames(self):
        listing = self.path / "PUBLIC.txt"
        moved = self.doc.rename(self.path / "old.md")
        listing.write_text("PUBLIC.txt\nold.md\n")
        self.commit()
        moved.unlink()
        listing.write_text("PUBLIC.txt\n")
        self.commit()
        self.audit("PASS", "--history")

    def test_later_allowlisting_cannot_clean_unlisted_history(self):
        extra = self.path / "SENTINEL.md"
        extra.write_text("public")
        self.commit()
        (self.path / "PUBLIC.txt").write_text("PUBLIC.txt\nREADME.md\nSENTINEL.md\n")
        self.commit()
        self.audit("PASS")
        self.audit("ALLOWLIST", "--history")

    def test_secret_in_commit_message_stays_redacted(self):
        message = '{} = "{}"'.format("api_key", "SENTINEL" + "9" * 12)
        self.git("commit", "--allow-empty", "-qm", message)
        self.audit("PASS")
        self.audit("SECRET", "--history")

    def test_local_path_and_binary_refused(self):
        for data, code in [(b"/Users/" + b"SENTINEL/file", "PRIVATE"),
                           (b"unexpected\x00bytes", "BINARY")]:
            self.doc.write_bytes(data)
            self.commit()
            self.audit(code)


def sensitive_example(field, separator, value):
    def check(self):
        self.doc.write_text(field + separator + value + "\n")
        self.commit()
        with self.subTest(revision="current"):
            self.audit("SECRET")
        self.doc.write_text("restored\n")
        self.commit()
        self.audit("PASS")
        with self.subTest(revision="history"):
            self.audit("SECRET", "--history")
    return check


for label, field, separator, value in [
    ("unclosed", "password", "=", "SENTINEL(x"),
    ("trailing", "api_key", "=", "SENTINEL()suffix"),
    ("hash", "password", ": ", "$6$SENTINEL$" + "a"*20),
    ("punctuation", "passwd", "=", "SENTINEL@!9"),
    ("token", "token", ": ", "SENTINEL:token:1"),
    ("database", "DB_PASSWORD", "=", "SENTINEL_12345"),
    ("provider", '"OPENAI_API_KEY"', ": ", '"SENTINEL_12345"'),
    ("user", "'user_password'", ": ", "'SENTINEL_12345'"),
]:
    setattr(Publish, "test_sensitive_" + label, sensitive_example(field, separator, value))


class QueueFiles(unittest.TestCase):
    def test_allow_only_reviewed_queue_scripts(self):
        from tools import public
        reviewed = {"tests/queue_spec.cjs", "queue/lab.cjs", "queue/rehearse.cjs"}
        self.assertEqual({s for s in public.SPECIAL if s.endswith(".cjs")}, reviewed)
        self.assertNotIn(".cjs", public.SUFFIXES)
