"""CI에서는 합성 Docker 응답만 사용한다."""

from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from bmkit.validation import Invalid


class Isolation(unittest.TestCase):
    def test_unrelated_label_wrong_id_and_ambiguous_lookup_cannot_remove(self):
        from bmkit.disposable import cleanup
        owned = "a" * 32
        image = "sha256:" + "b"*64
        other = "sha256:" + "c"*64
        for answer in (other, image + "\n" + other, "short", "--all"):
            with self.subTest(answer=answer[:8]), \
                 patch("bmkit.disposable.matches", return_value=answer.splitlines()), \
                 patch("bmkit.disposable.subprocess.run") as invoke:
                with self.assertRaises(Invalid):
                    cleanup("image", owned, image)
                invoke.assert_not_called()

    def test_label_filter_is_scoped_and_no_fuzzy_identifier(self):
        from bmkit.disposable import matches
        with patch("bmkit.disposable.subprocess.check_output", return_value=b"") as out:
            self.assertEqual(matches("container", "a"*32), [])
            argv = out.call_args.args[0]
            self.assertIn("--no-trunc", argv)
            self.assertIn("label=bmkit.disposable=" + "a"*32, argv)
            self.assertIn("--all", argv)
            for invalid in ("", "partial", "b"*31, "b"*33, "x"*32):
                with self.assertRaises(Invalid):
                    matches("container", invalid)
            with self.assertRaises(Invalid):
                matches("volume", "a"*32)
            self.assertEqual(out.call_count, 1)

    def test_timeout_and_keyboard_interrupt_preserve_error_and_clean_owned_container(self):
        from bmkit.offline import run_isolated
        for error in (subprocess.TimeoutExpired("docker", 1), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__), \
                 patch("bmkit.offline.subprocess.run", side_effect=error) as start, \
                 patch("bmkit.disposable.cleanup") as clean, self.assertRaises(type(error)):
                try:
                    run_isolated(Path("/fixture"), "base", ["true"])
                finally:
                    clean.assert_called_once()
                    kind, identity, _ = clean.call_args.args
                    self.assertEqual(kind, "container")
                    self.assertRegex(identity, r"^[a-f0-9]{32}$")
                    self.assertIn("bmkit.disposable=" + identity, start.call_args.args[0])

    def test_temporary_image_cleaned_if_import_dies_or_output_is_invalid(self):
        from bmkit.disposable import imported
        for emitted in (b"broken", subprocess.TimeoutExpired("docker", 1)):
            with self.subTest(timeout=isinstance(emitted, Exception)), \
                 patch("bmkit.disposable.subprocess.check_output", side_effect=[emitted]) as make, \
                 patch("bmkit.disposable.cleanup") as clean:
                with self.assertRaises((Invalid, subprocess.TimeoutExpired)):
                    with imported(None):
                        self.fail("invalid image")
                kind, identity, known = clean.call_args.args
                self.assertEqual(kind, "image")
                self.assertIsNone(known)
                self.assertIn("LABEL bmkit.disposable=" + identity, make.call_args.args[0])

    def test_no_removal_of_unlabelled_or_unexpected_images(self):
        from bmkit.disposable import cleanup
        with patch("bmkit.disposable.matches", return_value=[]), \
             patch("bmkit.disposable.subprocess.run") as remove:
            cleanup("image", "e"*32, "sha256:" + "a"*64)
            remove.assert_not_called()

    def test_only_owned_full_id_and_no_parent_prune(self):
        from bmkit.disposable import cleanup
        for kind, identifier in [("container", "b"*64), ("image", "sha256:" + "b"*64)]:
            with patch("bmkit.disposable.matches", side_effect=[[identifier], []]), \
                 patch("bmkit.disposable.subprocess.run") as remove:
                remove.return_value.returncode = 0
                cleanup(kind, "a"*32, identifier)
                argv = remove.call_args.args[0]
                self.assertEqual(argv[:3], ["docker", kind, "rm"])
                self.assertEqual(argv[-1], identifier)
                if kind == "image":
                    self.assertIn("--no-prune", argv)
                    self.assertNotIn("--force", argv)

    def test_timeout_before_docker_writes_cidfile_keeps_error_and_removes_own_only(self):
        from bmkit.offline import run_isolated
        owned = "b"*64
        timeout = subprocess.TimeoutExpired("docker", 1)
        for contents in ("", "\n", " \t ", owned, "d"*64):
            removed = []

            def daemon(command, **kwargs):
                if command[1] == "run":
                    Path(command[command.index("--cidfile")+1]).write_text(contents)
                    raise timeout
                self.assertEqual(command[1:4], ["container", "rm", "--force"])
                removed.append(command[-1])

            with self.subTest(contents=len(contents)), \
                 patch("bmkit.disposable.subprocess.run", side_effect=daemon), \
                 patch("bmkit.disposable.matches", side_effect=[[owned], []]):
                if contents == "d"*64:
                    with self.assertRaisesRegex(Invalid, "RESOURCE_MISMATCH"):
                        run_isolated(Path("/fixture"), "base", ["true"])
                    self.assertEqual(removed, [])
                else:
                    with self.assertRaises(subprocess.TimeoutExpired) as raised:
                        run_isolated(Path("/fixture"), "base", ["true"])
                    self.assertIs(raised.exception, timeout)
                    self.assertEqual(removed, [owned])

    def test_daemon_visibility_delayed_by_two_and_a_half_seconds_only_after_failure(self):
        from bmkit.disposable import reservation
        for kind in ("container", "image"):
            owned = ("sha256:" if kind == "image" else "") + "b"*64
            other = "unrelated"
            observed, elapsed, removed = [], [], []

            def daemon(query, label):
                self.assertEqual(query, kind)
                observed.append(label)
                return [] if sum(elapsed) < 2.5 or removed else [owned]

            def remove(command, **kwargs):
                self.assertEqual(command[1:3], [kind, "rm"])
                removed.append(command[-1])

            with self.subTest(kind=kind), patch("time.sleep", side_effect=elapsed.append), \
                 patch("bmkit.disposable.matches", side_effect=daemon), \
                 patch("bmkit.disposable.subprocess.run", side_effect=remove):
                with self.assertRaises(subprocess.TimeoutExpired):
                    with reservation(kind) as resource:
                        raise subprocess.TimeoutExpired("docker", 1)
                self.assertEqual(set(observed), {resource.identity})
                self.assertGreaterEqual(sum(elapsed), 2.5)
                self.assertLessEqual(sum(elapsed), 5)
                self.assertEqual(removed, [owned])
                self.assertNotIn(other, removed)
                observed.clear()
                elapsed.clear()
                with reservation(kind) as resource:
                    pass
                self.assertEqual(observed, [resource.identity])
                self.assertFalse(elapsed)

    def test_late_ambiguous_wrong_or_partial_id_stops_without_removal(self):
        from bmkit.disposable import reservation
        for late in (["b"*64, "c"*64], ["c"*64], ["b"*12]):
            with self.subTest(count=len(late)), patch("time.sleep"), \
                 patch("bmkit.disposable.matches", side_effect=[[], [], late]), \
                 patch("bmkit.disposable.subprocess.run") as remove:
                with self.assertRaisesRegex(Invalid, "RESOURCE_MISMATCH"):
                    with reservation("container") as resource:
                        resource.identifier = "b"*64
                        raise OSError()
                remove.assert_not_called()

    def test_finite_error_window_then_show_exact_label_for_read_only_recheck(self):
        from bmkit.disposable import reservation
        import io
        elapsed = []
        with patch("time.sleep", side_effect=elapsed.append), \
             patch("bmkit.disposable.matches", return_value=[]) as query, \
             patch("bmkit.disposable.subprocess.run") as remove, \
             patch("sys.stderr", new_callable=io.StringIO) as log:
            with self.assertRaises(subprocess.TimeoutExpired):
                with reservation("image") as resource:
                    raise subprocess.TimeoutExpired("docker", 1)
            self.assertLessEqual(query.call_count, 11)
            self.assertEqual(sum(elapsed), 5)
            self.assertIn("docker image ls --all --no-trunc", log.getvalue())
            self.assertIn("label=bmkit.disposable=" + resource.identity, log.getvalue())
            self.assertNotIn(" rm ", log.getvalue())
            remove.assert_not_called()

    def test_recheck_command_survives_failed_first_or_late_lookup(self):
        import io
        from bmkit.disposable import cleanup
        for kind in ("container", "image"):
            for delay in (0, 1, 10):
                for failure in (OSError(), subprocess.CalledProcessError(1, "docker"),
                                subprocess.TimeoutExpired("docker", 1)):
                    with self.subTest(kind=kind, delay=delay, error=type(failure).__name__), \
                         patch("time.sleep") as sleep, patch("sys.stderr", new_callable=io.StringIO) as output, \
                         patch("bmkit.disposable.matches", side_effect=[[]]*delay + [failure]), \
                         patch("bmkit.disposable.subprocess.run") as remove:
                        with self.assertRaises(type(failure)) as raised:
                            cleanup(kind, "a"*32, None, delayed=True)
                        self.assertIs(raised.exception, failure)
                        self.assertEqual(sleep.call_count, delay)
                        self.assertEqual(output.getvalue().count("docker " + kind + " ls"), 1)
                        self.assertIn("--filter label=bmkit.disposable=" + "a"*32, output.getvalue())
                        self.assertNotIn(" rm ", output.getvalue())
                        remove.assert_not_called()
