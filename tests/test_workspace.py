"""폐기용 합성 프로젝트의 최초 배치와 중단 시험."""

import hashlib
import os
from pathlib import Path
import subprocess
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
        self.assertEqual(w.diagnose(self.parent), "DIFFERENT")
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

    def test_diagnose_checks_parent_even_when_project_is_absent(self):
        original = Path.lstat

        def shared(path):
            info = original(path)
            if path == self.parent:
                return os.stat_result((info.st_mode | 0o020, *info[1:]))
            return info

        with patch.object(Path, "lstat", shared):
            self.assertEqual(w.diagnose(self.parent), "UNSAFE")
        self.assertFalse(list(self.parent.iterdir()))

    def test_nested_link_is_different_without_following_or_replacing_it(self):
        self.install()
        nested = self.project / "bmkit"
        saved = self.parent / "saved"
        nested.rename(saved)
        nested.symlink_to(saved, target_is_directory=True)
        self.assertEqual(w.diagnose(self.parent), "DIFFERENT")
        with self.assertRaises(ValueError):
            self.install()
        self.assertTrue(nested.is_symlink())
        self.assertEqual((saved / "app.py").read_text(), self.files["bmkit/app.py"])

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

    def test_new_payload_cannot_upgrade_an_existing_release(self):
        self.install()
        old = self.project / "bmkit/app.py"
        before = old.stat()
        other = w.encode(self.files | {"bmkit/app.py": "print('next')"})
        with patch.object(w, "DIGEST", hashlib.sha256(other).hexdigest()):
            with self.assertRaises(ValueError):
                self.install(other)
            self.assertEqual(w.status(self.parent), "UNSAFE")
        self.assertTrue(os.path.samestat(before, old.stat()))
        self.assertEqual(old.read_text(), self.files["bmkit/app.py"])
        self.assertEqual(self.install(), "UNCHANGED")

    def test_failure_syncing_published_parent_rechecks_without_replacement(self):
        sync = w.sync

        def stop(path):
            if path == self.parent:
                w.verify(self.project)
                raise InterruptedError
            sync(path)

        with patch.object(w, "sync", side_effect=stop), self.assertRaises(InterruptedError):
            self.install()
        before = self.project.stat()
        with patch.object(w, "publish") as publish, patch.object(w, "sync", wraps=sync) as retry:
            self.assertEqual(self.install(), "UNCHANGED")
        retry.assert_called_once_with(self.parent)
        publish.assert_not_called()
        self.assertTrue(os.path.samestat(before, self.project.stat()))

    def test_existing_file_and_parent_alias_do_not_receive_a_stage(self):
        alias = self.parent / "alias"
        alias.symlink_to(self.parent)
        with self.assertRaises(ValueError):
            w.install(alias, self.raw)
        self.project.write_bytes(b"keep")
        with self.assertRaises((ValueError, OSError)):
            self.install()
        self.assertEqual(self.project.read_bytes(), b"keep")
        self.assertEqual(set(self.parent.iterdir()), {alias, self.project})

    def test_missing_parent_is_not_created(self):
        missing = self.parent / "absent"
        self.assertEqual(w.status(missing), "MISSING")
        with self.assertRaises((ValueError, OSError)):
            w.install(missing, self.raw)
        self.assertFalse(missing.exists())

    def test_access_and_staging_are_reported_without_publishing(self):
        self.assertEqual(w.diagnose(self.parent / "missing"), "PARENT_MISSING")
        stage = self.parent / ".bm-stage-private"
        stage.mkdir()
        self.assertEqual(w.diagnose(self.parent), "MISSING+STAGED")
        self.install()
        self.assertEqual(w.diagnose(self.parent), "OK+STAGED")
        (self.project / "note").write_bytes(b"retain")
        self.assertEqual(w.diagnose(self.parent), "DIFFERENT+STAGED")
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual((self.project / "note").read_bytes(), b"retain")
        self.assertTrue(stage.is_dir())

    def test_validate_list_even_with_a_matching_digest(self):
        altered = w.encode({"other": "synthetic"})
        with patch.object(w, "DIGEST", hashlib.sha256(altered).hexdigest()), self.assertRaises(ValueError):
            w.decode(altered)

    def test_verification_checks_file_owner_mode_and_descriptor(self):
        from types import SimpleNamespace
        self.install()
        target = self.project / "bmkit/app.py"
        original = Path.lstat
        for change in ({"st_uid": os.geteuid()+1}, {"st_mode": target.stat().st_mode | 0o020},
                       {"st_ino": target.stat().st_ino+1}):
            def info(path):
                data = original(path)
                if path != target:
                    return data
                values = {k: getattr(data, k) for k in
                          ("st_mode", "st_nlink", "st_uid", "st_size", "st_ino", "st_dev")}
                return SimpleNamespace(**(values | change))

            with self.subTest(change=change), patch.object(Path, "lstat", info), self.assertRaises(ValueError):
                self.assertEqual(w.diagnose(self.parent), "DIFFERENT")
                self.install()

    def test_files_and_directories_synced_in_publication_order(self):
        import stat
        events = []
        sync, verify, publish = os.fsync, w.verify, w.publish

        def flush(fd):
            events.append("file" if stat.S_ISREG(os.fstat(fd).st_mode) else "dir")
            sync(fd)

        def inspect(root):
            events.append("final" if root == self.project else "stage")
            verify(root)

        def expose(src, dst):
            events.append("publish")
            publish(src, dst)

        with (patch.object(os, "fsync", side_effect=flush), patch.object(w, "verify", side_effect=inspect),
              patch.object(w, "publish", side_effect=expose)):
            self.install()
        self.assertEqual(events, ["file", "file", "stage", "dir", "dir", "dir",
                                  "publish", "dir", "final"])

    def test_replaced_parent_blocks_publish(self):
        sync = w.sync
        old = self.parent / "owned"
        old.mkdir()

        def change(path):
            sync(path)
            if path.name.startswith(".bm-stage-"):
                old.rename(self.parent / "moved")
                old.mkdir()

        with (patch.object(w, "sync", side_effect=change), patch.object(w, "publish", side_effect=AssertionError("published")) as publish,
              self.assertRaises(ValueError)):
            w.install(old, self.raw)
        publish.assert_not_called()
        self.assertEqual(list(old.iterdir()), [])

    def test_linux_exclusive_publish_flag_and_refusal(self):
        import ctypes
        import errno
        import sys
        with (patch.object(sys, "platform", "linux"), patch.object(ctypes, "CDLL") as libc,
              patch.object(ctypes, "get_errno", return_value=errno.EEXIST)):
            libc.return_value.renameat2.return_value = -1
            with self.assertRaises(FileExistsError):
                w.publish(self.parent, self.project)
            libc.return_value.renameat2.assert_called_once_with(
                -100, os.fsencode(self.parent), -100, os.fsencode(self.project), 1)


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

    def transfer(self, response, sessions, failure=None):
        from bmkit import bootstrap as b
        body = w.encode(dict.fromkeys(w.FILES, "example"))
        with patch.object(w, "DIGEST", hashlib.sha256(body).hexdigest()), \
             patch.object(b, "session", side_effect=sessions) as session, \
             patch.object(b, "roundtrip", side_effect=failure) as sftp, \
             patch.object(b.subprocess, "run") as run:
            run.return_value.stdout = response.format(w.REVISION, w.DIGEST).encode()
            result = b.transfer([], "node02", "a"*64, body, lambda: None)
            self.assertEqual(run.call_args.kwargs["input"], body)
            self.assertTrue(run.call_args.kwargs["check"])
            self.assertEqual([c.args[1] for c in session.call_args_list],
                             [b.guest_identity("node02")]*2 + [b.WORKDIR])
            sftp.assert_called_once_with([])
            return result

    def test_confirmation_needs_new_identity_project_check_and_sftp(self):
        ok = ["OK"]*3
        for action in ("CREATED", "UNCHANGED"):
            response = action + " {} {}"
            result = self.transfer(response, ok)
            self.assertEqual(result["action"], action)
            self.assertTrue(result["fresh_ssh"] and result["sftp"])
            for replies in (["OK", "wrong", "OK"], ["OK", "OK", "UNSAFE"]):
                with self.assertRaises(ValueError):
                    self.transfer(response, replies)
            with self.assertRaisesRegex(ValueError, 'CONFIRM_FAILED'):
                self.transfer(response, ok, subprocess.TimeoutExpired("sftp", 1))

    def test_different_or_partial_receipt_is_not_a_confirmation(self):
        for response in ("CREATED {}", "CREATED other {}", "UNCHANGED {} stale",
                         "CREATED {} {} extra", "SKIPPED {} {}"):
            with self.assertRaises(ValueError):
                self.transfer(response, ["OK"]*3)

    def test_cli_refuses_without_lab(self):
        from bmkit import bootstrap as b
        with patch.object(b, "run") as run, self.assertRaises(SystemExit):
            b.main(["--prepared", ".", "--sha256", "a"*64])
        run.assert_not_called()

    def test_guest_checks_lab_and_grant_before_writing(self):
        import io
        import pwd
        import sys
        from types import SimpleNamespace
        data = w.encode(dict.fromkeys(w.FILES, "example"))
        with (tempfile.TemporaryDirectory() as tmp, patch.object(w, "PARENT", Path(tmp).resolve()),
              patch.object(w, "DIGEST", hashlib.sha256(data).hexdigest()),
              patch.object(pwd, "getpwuid", return_value=SimpleNamespace(pw_name="bluemango")),
              patch.object(Path, "is_char_device", return_value=True),
              patch.object(w, "install", return_value="CREATED") as write,
              patch.object(os, "umask") as mask, patch.object(w, "diagnose") as diagnose,
              patch("builtins.print") as output):
            for node, platform, uid, grant, body, state, good in (
                ("node01", "linux", 1000, "a", data, "MISSING", False),
                ("node02", "other", 1000, "a", data, "MISSING", False),
                ("node02", "linux", 0, "a", data, "MISSING", False),
                ("node02", "linux", 1000, "b", data, "MISSING", False),
                ("node02", "linux", 1000, "a", data[:-1], "MISSING", False),
                ("node02", "linux", 1000, "a", data, "DIFFERENT+STAGED", False),
                ("node02", "linux", 1000, "a", data, "MISSING+STAGED", True),
            ):
                mask.reset_mock()
                diagnose.return_value = state
                with (self.subTest(node=node, platform=platform, uid=uid, grant=grant, state=state),
                      patch.object(w.socket, "gethostname", return_value=node),
                      patch.object(sys, "platform", platform), patch.object(os, "geteuid", return_value=uid),
                      patch.object(Path, "read_text", side_effect=["QEMU", "LAB-BOARD-02", grant*64]),
                      patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(body)))):
                    if not good:
                        self.assertEqual(w.guest(node, "a"*64), 2)
                        output.assert_called_once_with("REFUSED")
                        output.reset_mock()
                        write.assert_not_called()
                    else:
                        w.guest(node, "a"*64)
                        mask.assert_called_once_with(0o077)
                        write.assert_called_once_with(w.PARENT, data)

    def test_live_lock_and_changed_input_prevent_new_transfer(self):
        from bmkit import bootstrap as b
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp).resolve()
            folder = parent / "run-install"
            folder.mkdir()
            (folder / "known_hosts").write_text("fixture")
            with (patch.object(b, "connect", return_value=[]) as connect,
                  patch.object(b, "observed_inputs", side_effect=[({"manifest": "a"*64},), ()]),
                  patch.object(b, "payload", return_value=b"example"),
                  patch.object(b, "session") as session, patch.object(b.subprocess, "run") as send):
                with (b.exclusive(folder), patch.object(b, "transfer") as transfer,
                      self.assertRaises(BlockingIOError)):
                    b.run(parent, "a"*64)
                connect.assert_not_called()
                transfer.assert_not_called()
                with self.assertRaisesRegex(ValueError, "INPUT_CHANGED"):
                    b.run(parent, "a"*64)
                session.assert_not_called()
                send.assert_not_called()

    def test_allowlist_and_bad_bytes_stop_before_read_or_send(self):
        from bmkit import bootstrap as b
        with patch.object(b, "blob", return_value="") as read, self.assertRaisesRegex(ValueError, "ALLOWLIST"):
            b.payload()
        read.assert_called_once_with("PUBLIC.txt")
        with (patch.object(b, "session", return_value="OK"), patch.object(b.subprocess, "run") as send,
              self.assertRaises(ValueError)):
            b.transfer([], "node02", "a"*64, b"short", lambda: None)
        send.assert_not_called()
        with patch.object(b.subprocess, "check_output", return_value=b"public") as git:
            b.blob(w.FILES[0])
        self.assertIn("--no-replace-objects", git.call_args.args[0])

    def test_after_receipt_changed_inputs_stop_before_any_new_session(self):
        from bmkit import bootstrap as b
        data = w.encode(dict.fromkeys(w.FILES, "example"))
        digest = hashlib.sha256(data).hexdigest()
        with (patch.object(w, "DIGEST", digest), patch.object(b.subprocess, "run") as send,
              patch.object(b, "session", return_value="OK") as session,
              patch.object(b, "roundtrip") as sftp):
            send.return_value.stdout = f"CREATED {w.REVISION} {digest}".encode()
            checks = iter([None, None])

            def guard():
                if next(checks, False) is False:
                    raise ValueError("changed")

            with self.assertRaisesRegex(b.DeploymentError, "^CONFIRM_FAILED$"):
                b.transfer([], "node02", "a"*64, data, guard)
            send.assert_called_once()
            session.assert_called_once_with([], b.guest_identity("node02"))
            sftp.assert_not_called()

    def test_cli_reports_only_observed_phase(self):
        import io
        import sys
        from bmkit import bootstrap as b
        for label, reply, post in (
            ("BEFORE_SEND", None, False), ("GUEST_REFUSED", subprocess.CalledProcessError(
                2, "private-synthetic", output=b"REFUSED\n"), False),
            ("UNCONFIRMED", subprocess.CalledProcessError(
                255, "private-synthetic", output=b"REFUSED\n"), False),
            ("UNCONFIRMED", subprocess.CalledProcessError(
                2, "private-synthetic", output=b"REFUSED\nprivate-synthetic"), False),
            ("UNCONFIRMED", b"short private-synthetic", False),
            ("UNCONFIRMED", subprocess.TimeoutExpired("private-synthetic", 1), False),
            ("CONFIRM_FAILED", b"valid", True),
        ):
            data = w.encode(dict.fromkeys(w.FILES, "example"))
            digest = hashlib.sha256(data).hexdigest()

            def run(*args):
                if reply is None:
                    raise ValueError("private-synthetic")
                return b.transfer([], "node02", "a"*64, data, lambda: None)

            with (self.subTest(label=label), patch.object(b, "run", side_effect=run),
                  patch.object(w, "DIGEST", digest), patch.object(b.subprocess, "run") as send,
                  patch.object(b, "session", return_value="OK"),
                  patch.object(b, "roundtrip", side_effect=OSError("private-synthetic")),
                  patch.object(sys, "stdout", io.StringIO()) as out,
                  patch.object(sys, "stderr", io.StringIO()) as err):
                if isinstance(reply, Exception):
                    send.side_effect = reply
                else:
                    send.return_value.stdout = f"CREATED {w.REVISION} {digest}".encode() if post else reply
                self.assertEqual(b.main(["--lab", "--prepared", ".", "--sha256", "a"*64]), 2)
                self.assertIn("[" + label + "]", err.getvalue())
                self.assertFalse(out.getvalue())
                for secret in ("private-synthetic", w.REVISION, digest, "a"*64):
                    self.assertNotIn(secret, err.getvalue())

    def test_guest_refusal_is_not_a_successful_exit(self):
        import sys
        result = subprocess.run([sys.executable, "-IB", "-c", Path(w.__file__).read_text(),
                                 "node01", "private-synthetic"], input=b"", capture_output=True)
        self.assertEqual(result.stdout, b"REFUSED\n")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr, b"")

    def test_output_loss_does_not_claim_a_pre_request_failure(self):
        import io
        import sys
        from bmkit import bootstrap as b
        with (patch.object(b, "run", return_value={"action": "CREATED"}),
              patch.object(sys, "stdout") as out, patch.object(sys, "stderr", io.StringIO()) as err):
            out.write.side_effect = BrokenPipeError
            self.assertEqual(b.main(["--lab", "--prepared", ".", "--sha256", "a"*64]), 2)
            self.assertIn("[OUTPUT_FAILED]", err.getvalue())

    def test_closed_pipe_preserves_exit_and_only_reports_the_phase(self):
        import sys
        script = """
from bmkit import bootstrap
bootstrap.run = lambda *args: {"action": "CREATED"}
raise SystemExit(bootstrap.main(["--lab", "--prepared", ".", "--sha256", "example"]))
"""
        reader, writer = os.pipe()
        os.close(reader)
        with os.fdopen(writer, "wb") as sink:
            result = subprocess.run([sys.executable, "-B", "-c", script],
                                    stdout=sink, stderr=subprocess.PIPE, timeout=15)
        self.assertEqual(result.returncode, 2)
        self.assertTrue(result.stderr.startswith(b"[OUTPUT_FAILED]"))
        self.assertEqual(len(result.stderr.splitlines()), 1)

    def test_argument_error_omits_the_value(self):
        import io
        import sys
        from bmkit import bootstrap as b
        with patch.object(sys, "stderr", io.StringIO()) as err, self.assertRaises(SystemExit):
            b.main(["--lab", "--prepared", ".", "--sha256", "a"*64, "private-synthetic"])
        self.assertNotIn("private-synthetic", err.getvalue())
