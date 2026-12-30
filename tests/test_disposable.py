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
