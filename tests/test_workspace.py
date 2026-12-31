"""폐기용 합성 프로젝트의 최초 배치와 중단 시험."""

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bmkit import workspace as w


class Workspace(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.parent = Path(tmp.name).resolve()
        self.project = self.parent / "bm-setup"
        self.files = {"bmkit/app.py": "print('ok')\n", "profiles/example.json": "{}"}
        self.raw = w.encode(self.files)
        self.enterContext(patch.object(w, "DIGEST", hashlib.sha256(self.raw).hexdigest()))
        self.enterContext(patch.object(w, "FILES", tuple(self.files)))

    def install(self, raw=None):
        return w.install(self.parent, self.raw if raw is None else raw)

    def test_repeat_verifies_the_release_and_preserves_every_file(self):
        self.assertEqual(w.status(self.parent), "MISSING")
        self.assertEqual(self.install(), "CREATED")
        self.assertEqual(w.status(self.parent), "OK")
        before = {p: p.stat() for p in self.project.rglob("*")}
        self.assertEqual(self.install(), "UNCHANGED")
        for path, old in before.items():
            now = path.stat()
            self.assertEqual((now.st_ino, now.st_mtime_ns), (old.st_ino, old.st_mtime_ns))
            self.assertEqual(now.st_uid, os.geteuid())
            self.assertFalse(now.st_mode & 0o022)
        self.assertEqual((self.project / "bmkit/app.py").read_text(), self.files["bmkit/app.py"])

    def test_partial_or_unlisted_payload_never_reaches_disk(self):
        for bad in (self.raw[:-1], b"", w.encode(self.files | {"../outside": "wrong"}),
                    self.raw + b" ", w.encode(dict.fromkeys(self.files, "changed"))):
            with self.assertRaises(ValueError):
                self.install(bad)
            self.assertEqual(list(self.parent.iterdir()), [])

    def test_existing_empty_directory_is_neither_success_nor_replaced(self):
        self.project.mkdir()
        before = self.project.stat()
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(w.status(self.parent), "UNSAFE")
        self.assertTrue(os.path.samestat(self.project.stat(), before))
        self.assertFalse(list(self.project.iterdir()))

    def test_changed_file_extra_entry_and_link_are_preserved(self):
        self.install()
        file = self.project / "bmkit/app.py"
        file.write_bytes(b"personal")
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(file.read_bytes(), b"personal")
        file.write_text(self.files["bmkit/app.py"])
        alias = self.parent / "alias"
        alias.hardlink_to(file)
        self.assertEqual(w.status(self.parent), "UNSAFE")
        alias.unlink()
        extra = self.project / "notes"
        extra.write_bytes(b"keep")
        self.assertEqual(w.status(self.parent), "UNSAFE")
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(extra.read_bytes(), b"keep")
        old = self.parent / "old"
        self.project.rename(old)
        self.project.symlink_to(old)
        self.assertEqual(w.status(self.parent), "UNSAFE")

    def test_collision_at_publication_keeps_even_an_empty_user_folder(self):
        publish = w.publish

        def concurrent(src, dest):
            dest.mkdir()
            publish(src, dest)

        with patch.object(w, "publish", side_effect=concurrent), self.assertRaises(FileExistsError):
            self.install()
        self.assertFalse(list(self.project.iterdir()))

    def test_interrupt_keeps_partial_stage_and_fresh_retry_is_independent(self):
        with patch.object(w, "publish", side_effect=InterruptedError), self.assertRaises(InterruptedError):
            self.install()
        self.assertFalse(self.project.exists())
        stage, = self.parent.iterdir()
        note = stage / "note"
        note.write_bytes(b"keep")
        self.assertEqual(self.install(), "CREATED")
        self.assertEqual(note.read_bytes(), b"keep")

    def test_missing_parent_is_not_created(self):
        missing = self.parent / "absent"
        self.assertEqual(w.status(missing), "MISSING")
        with self.assertRaises((ValueError, OSError)):
            w.install(missing, self.raw)
        self.assertFalse(missing.exists())


class Controller(unittest.TestCase):
    def test_only_pinned_list_is_read_and_identity_is_checked(self):
        from bmkit import bootstrap as b
        data = {name: "public" for name in w.FILES}
        digest = hashlib.sha256(w.encode(data)).hexdigest()

        def read(name):
            return ("\n".join(w.FILES) + "\n") if name == "PUBLIC.txt" else data[name]

        with patch.object(b, "blob", side_effect=read) as get, patch.object(w, "DIGEST", digest):
            self.assertEqual(b.payload(), w.encode(data))
            self.assertEqual([arg.args[0] for arg in get.call_args_list], ["PUBLIC.txt", *w.FILES])
            data[w.FILES[0]] = "changed"
            with self.assertRaises(ValueError):
                b.payload()
        with patch.object(b, "blob", return_value=""), self.assertRaises(ValueError):
            b.payload()

    def test_verify_stops_before_write_if_identity_is_wrong(self):
        from bmkit import bootstrap as b
        with patch.object(b, "session", return_value="wrong"), patch.object(b.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                b.transfer([], "node02", "a"*64, b"data", lambda: None)
            run.assert_not_called()

    def test_cli_refuses_without_lab(self):
        from bmkit import bootstrap as b
        with patch.object(b, "run") as run, self.assertRaises(SystemExit):
            b.main(["--prepared", ".", "--sha256", "a"*64])
        run.assert_not_called()
