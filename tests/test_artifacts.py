"""합성 파일로 전송 중단과 중복 완료를 재현한다."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from bmkit.validation import Invalid


def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()


def job(label="trial-001"):
    return {"request": label, "input": hash_bytes(b"synthetic"),
            "model": hash_bytes(b"model"), "workflow": hash_bytes(b"workflow"),
            "post": hash_bytes(b"post"), "width": 160, "height": 96, "fps": 12, "frames": 24}


def probe():
    return {"streams": [{"codec_type": "video", "width": 160, "height": 96,
                         "avg_frame_rate": "12/1", "nb_read_frames": "24",
                         "duration": "2.000000"}], "format": {"duration": "2.000000"}}


class Artifacts(unittest.TestCase):
    def setUp(self):
        from bmkit import artifacts
        self.a = artifacts
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.a.create(self.base)
        self.row = job()
        self.ident = self.a.job_id(self.row)
        self.archive = self.root / "archive"
        self.video = self.archive / (self.ident + ".mp4")
        self.receipt = self.root / "receipts" / (self.ident + ".json")
        self.file = self.root / "w01" / (self.ident + ".mp4")
        self.data = b"synthetic-video" * 384
        self.file.write_bytes(self.data)
        self.verify = patch.object(self.a, "media", return_value=None)
        self.addCleanup(self.verify.stop)
        self.inspect = self.verify.start()

    def complete(self, worker="w01"):
        return self.a.complete(self.root, self.row, worker)

    def test_id_stable_but_binds_request_input_and_every_output_requirement(self):
        self.assertEqual(self.a.job_id(dict(reversed(list(self.row.items())))), self.ident)
        for key in self.row:
            other = dict(self.row)
            old = other[key]
            other[key] = ("trial-002" if key == "request" else
                          old + 2 if type(old) is int else hash_bytes(b"another"))
            self.assertNotEqual(self.a.job_id(other), self.ident)
        for change in ({"input": "../input"}, {"model": None}, {"fps": True}, {"width": 0},
                       {"height": -1}, {"request": "a:b"}, {"frames": 0}, {"extra": 1}):
            with self.assertRaises(Invalid):
                self.a.job_id(self.row | change)
        with self.assertRaises(Invalid):
            self.complete("../other")

    def test_unverified_decode_does_not_enter_archive(self):
        self.inspect.side_effect = Invalid("DECODE")
        with self.assertRaises(Invalid):
            self.complete()
        self.assertFalse(self.video.exists() or self.receipt.exists())
        self.assertEqual(self.file.read_bytes(), self.data)

    def test_first_publish_then_retries_preserve_file_and_single_receipt(self):
        result = self.complete()
        self.assertEqual(result["sha256"], hash_bytes(self.data))
        self.assertEqual(result["job_id"], self.ident)
        self.assertEqual(self.video.read_bytes(), self.data)
        self.assertEqual(self.file.read_bytes(), self.data)
        self.assertEqual(json.loads(self.receipt.read_bytes()), result)
        inode = self.video.stat().st_ino
        self.assertEqual(self.complete(), result)
        self.assertEqual(self.video.stat().st_ino, inode)
        self.assertEqual(len(list(self.archive.iterdir())), 1)

    def test_existing_foreign_or_modified_archive_is_not_replaced(self):
        self.video.write_bytes(b"unrelated")
        with self.assertRaises(Invalid):
            self.complete()
        self.assertEqual(self.video.read_bytes(), b"unrelated")
        self.assertFalse(self.receipt.exists())
        self.video.unlink()
        self.complete()
        self.video.write_bytes(b"tampered")
        with self.assertRaises(Invalid):
            self.complete()
        self.assertEqual(self.video.read_bytes(), b"tampered")

    def test_lost_archive_is_repaired_only_from_same_digest(self):
        done = self.complete()
        self.video.unlink()
        self.file.write_bytes(b"different")
        with self.assertRaises(Invalid):
            self.complete()
        self.assertFalse(self.video.exists())
        self.file.write_bytes(self.data)
        self.assertEqual(self.complete(), done)
        self.assertEqual(self.video.read_bytes(), self.data)

    def test_state_loss_after_publish_is_repaired_on_retry(self):
        with patch.object(self.a, "write_receipt", side_effect=OSError()):
            with self.assertRaises(OSError):
                self.complete()
        self.assertFalse(self.receipt.exists())
        original = self.video.stat().st_ino
        self.complete()
        self.assertEqual(original, self.video.stat().st_ino)
        self.assertTrue(self.receipt.exists())

    def test_interrupted_copy_and_corrupt_temporary_do_not_publish(self):
        for operation in (OSError, lambda src, dst: dst.write(b"bad")):
            with patch.object(self.a.shutil, "copyfileobj", side_effect=operation):
                with self.assertRaises((Invalid, OSError)):
                    self.complete()
            self.assertFalse(self.video.exists() or self.receipt.exists())
            self.assertEqual(self.file.read_bytes(), self.data)
        self.complete()
        self.assertEqual(self.video.read_bytes(), self.data)

    def test_parallel_results_have_one_final_and_keep_all_sources(self):
        second = self.root / "w02" / self.file.name
        second.write_bytes(self.data)
        with ThreadPoolExecutor(max_workers=3) as executor:
            results = list(executor.map(self.complete, ["w01", "w02", "w01"]))
        self.assertEqual(results, [results[0]] * 3)
        self.assertEqual(self.file.read_bytes(), second.read_bytes())
        self.assertEqual(self.video.read_bytes(), self.data)
        self.assertEqual(len(list(self.archive.iterdir())), 1)
        self.assertEqual(len(list((self.root / "receipts").iterdir())), 1)

    def test_missing_archive_mount_must_not_fall_back_to_other_directory(self):
        original = self.base / "different"
        self.archive.rename(original)
        with self.assertRaises((Invalid, OSError)):
            self.complete()
        self.assertFalse(self.archive.exists())
        self.archive.mkdir()
        with self.assertRaises((Invalid, OSError)):
            self.complete()
        self.assertFalse(any(self.archive.iterdir()))
        self.archive.rmdir()
        self.archive.symlink_to(original)
        with self.assertRaises((Invalid, OSError)):
            self.complete()
        self.assertFalse(any(original.iterdir()))

    def test_replaced_or_linked_source_and_receipt_are_rejected_before_publication(self):
        other = self.base / "other"
        self.file.rename(other)
        for link in (lambda: self.file.symlink_to(other), lambda: os.link(other, self.file)):
            link()
            with self.assertRaises((Invalid, OSError)):
                self.complete()
            self.file.unlink()
        other.rename(self.file)
        self.receipt.write_bytes(b"{}")
        with self.assertRaises(Invalid):
            self.complete()
        self.assertEqual(self.receipt.read_bytes(), b"{}")
        self.assertFalse(self.video.exists())

    def test_signal_is_full_video_stream_and_decoded_frame_count(self):
        self.a.validate_probe(self.row, probe())
        for key, value in (("width", 164), ("height", 95), ("duration", "1.95"),
                           ("duration", "NaN"), ("duration", "2e999999"),
                           ("avg_frame_rate", "25/2"), ("avg_frame_rate", "12/0"),
                           ("codec_type", "audio"), ("nb_read_frames", "23")):
            data = probe()
            data["streams"][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(Invalid):
                self.a.validate_probe(self.row, data)
        for data in ({}, {"streams": []}, probe() | {"format": {"duration": "2.3"}},
                     probe() | {"streams": 2 * probe()["streams"]}):
            with self.assertRaises(Invalid):
                self.a.validate_probe(self.row, data)

    def test_counting_metadata_alone_is_not_full_decode(self):
        self.verify.stop()
        def run(cmd, **kwargs):
            self.assertIn("-protocol_whitelist", cmd)
            self.assertIn("file", cmd)
            if cmd[0] == "ffprobe":
                self.assertIn("-count_frames", cmd)
                return subprocess.CompletedProcess(cmd, 0, json.dumps(probe()).encode(), b"")
            self.assertEqual(cmd[0], "ffmpeg")
            self.assertIn("-xerror", cmd)
            return subprocess.CompletedProcess(cmd, 1, b"", b"private-decode-error")
        with patch.object(self.a.subprocess, "run", side_effect=run):
            with self.assertRaises(Invalid) as error:
                self.complete()
        self.assertNotIn("private", str(error.exception))
        self.assertFalse(self.video.exists())

    def test_interrupted_final_link_is_reclaimed_only_after_digest_match(self):
        twin = self.archive / (".part-" + "a"*32 + "-" + self.video.name)
        self.video.write_bytes(b"not the same data")
        os.link(self.video, twin)
        with self.assertRaises(Invalid):
            self.complete()
        self.assertTrue(twin.exists())
        self.video.write_bytes(self.data)
        self.complete()
        self.assertFalse(twin.exists())
        self.assertEqual(self.video.read_bytes(), self.data)
        self.assertEqual(self.video.stat().st_nlink, 1)

    def test_boolean_or_fractional_size_cannot_match_integer_frame_spec(self):
        for width in (True, 1.0):
            info = probe()
            info["streams"][0]["width"] = width
            with self.assertRaises(Invalid):
                self.a.validate_probe(self.row | {"width": 1}, info)
