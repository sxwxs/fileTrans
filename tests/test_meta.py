from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from filetrans.meta import MetaInfo, STATUS_DONE, STATUS_IN_PROGRESS


class MetaInfoTests(unittest.TestCase):
    def test_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.ft.meta"
            meta = MetaInfo.create(path, worker_count=4, block_size=1024, file_size=10_000)
            meta.worker_offsets[0] = 4096
            meta.worker_lengths[0] = 512
            meta.statuses[0] = STATUS_DONE
            meta.statuses[4] = STATUS_IN_PROGRESS
            meta.write()

            loaded = MetaInfo.load(path)
            self.assertEqual(loaded.file_size, 10_000)
            self.assertEqual(loaded.worker_offsets[0], 4096)
            self.assertEqual(loaded.worker_lengths[0], 512)
            self.assertEqual(loaded.statuses[0], STATUS_DONE)
            self.assertEqual(loaded.statuses[4], STATUS_IN_PROGRESS)

    def test_block_count_covers_a_trailing_partial_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            meta = MetaInfo.create(Path(tmp) / "m.ft.meta", worker_count=1, block_size=1024, file_size=2049)
            self.assertEqual(meta.block_count, 3)
            self.assertEqual(len(meta.statuses), 3)

    def test_empty_file_has_no_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            meta = MetaInfo.create(Path(tmp) / "m.ft.meta", worker_count=1, block_size=1024, file_size=0)
            self.assertEqual(meta.block_count, 0)

    def test_invalid_parameters_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.ft.meta"
            with self.assertRaises(ValueError):
                MetaInfo.create(path, worker_count=0, block_size=1024, file_size=10)
            with self.assertRaises(ValueError):
                MetaInfo.create(path, worker_count=1, block_size=0, file_size=10)

    def test_truncated_file_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.ft.meta"
            MetaInfo.create(path, worker_count=2, block_size=1024, file_size=10_000).write()
            full = path.read_bytes()
            for cut in (4, len(full) // 2, len(full) - 1):
                path.write_bytes(full[:cut])
                with self.assertRaises(ValueError):
                    MetaInfo.load(path)

    def test_bad_magic_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.ft.meta"
            MetaInfo.create(path, worker_count=1, block_size=1024, file_size=2048).write()
            data = bytearray(path.read_bytes())
            data[0:8] = b"NOTFTMET"
            path.write_bytes(bytes(data))
            with self.assertRaises(ValueError):
                MetaInfo.load(path)


class CorruptMetaTests(unittest.TestCase):
    """A structurally valid header can still be semantically impossible.

    Loading such a file silently disables part of the transfer: unschedulable blocks make
    every worker exit with nothing to do and the caller reports success for a file that
    was never fully written. Reject the file instead.
    """

    def _write(self, path: Path, **overrides) -> None:
        meta = MetaInfo.create(path, worker_count=2, block_size=1024, file_size=4096)
        for key, value in overrides.items():
            setattr(meta, key, value)
        meta.write()

    def test_zero_block_size_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.ft.meta"
            self._write(path, block_size=0, block_count=0)
            with self.assertRaises(ValueError):
                MetaInfo.load(path)

    def test_zero_worker_count_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.ft.meta"
            self._write(path, worker_count=0, worker_offsets=[], worker_lengths=[])
            with self.assertRaises(ValueError):
                MetaInfo.load(path)

    def test_block_count_must_match_file_and_block_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.ft.meta"
            # Two blocks short: the missing blocks would never be scheduled or written.
            self._write(path, block_count=2, statuses=bytearray([STATUS_DONE] * 2))
            with self.assertRaises(ValueError):
                MetaInfo.load(path)

    def test_unknown_status_byte_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.ft.meta"
            self._write(path, statuses=bytearray([STATUS_DONE, 9, STATUS_DONE, STATUS_DONE]))
            with self.assertRaises(ValueError):
                MetaInfo.load(path)

    def test_worker_offset_outside_the_file_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.ft.meta"
            self._write(path, worker_offsets=[99999, 0])
            with self.assertRaises(ValueError):
                MetaInfo.load(path)


class WorkerOwnershipTests(unittest.TestCase):
    """An occupied worker slot is trusted on load, so it must be a claim a real transfer
    could have made: _bootstrap_progress() keeps its partial bytes as already
    transferred, which is how corrupt metadata turns unverified bytes into a success."""

    def _meta(self, path: Path) -> MetaInfo:
        meta = MetaInfo.create(path, worker_count=2, block_size=1024, file_size=4096)
        meta.statuses[1] = STATUS_IN_PROGRESS
        meta.statuses[2] = STATUS_IN_PROGRESS
        meta.worker_offsets[0] = 1024
        meta.worker_lengths[0] = 100
        return meta

    def test_a_consistent_claim_loads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.ft.meta"
            self._meta(path).write()
            self.assertEqual(MetaInfo.load(path).worker_offsets[0], 1024)

    def test_unaligned_offset_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.ft.meta"
            meta = self._meta(path)
            meta.worker_offsets[0] = 1500
            meta.write()
            with self.assertRaises(ValueError):
                MetaInfo.load(path)

    def test_a_claim_on_a_block_that_is_not_in_progress_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.ft.meta"
            meta = self._meta(path)
            meta.statuses[1] = STATUS_DONE
            meta.write()
            with self.assertRaises(ValueError):
                MetaInfo.load(path)

    def test_two_workers_cannot_claim_the_same_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.ft.meta"
            meta = self._meta(path)
            meta.worker_offsets[1] = 1024
            meta.worker_lengths[1] = 50
            meta.write()
            with self.assertRaises(ValueError):
                MetaInfo.load(path)


if __name__ == "__main__":
    unittest.main()
