from __future__ import annotations

import tempfile
import unittest
from unittest import mock
from pathlib import Path

from filetrans.meta import (
    MetaInfo,
    STATUS_DONE,
    STATUS_IN_PROGRESS,
    STATUS_WAIT_HASH,
    meta_path_for,
)
from filetrans.transfer import TransferState


class TransferStateTests(unittest.TestCase):
    def test_snapshot_includes_worker_done_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "download.bin"
            state = TransferState.prepare(target, file_size=8192, worker_count=2, block_size=4096)
            try:
                task = state.assign(0)
                self.assertIsNotNone(task)
                state.advance(0, 512)
                snapshot = state.snapshot()
                self.assertEqual(snapshot["worker_done"], [512, 0])
                self.assertEqual(snapshot["worker_block_indexes"], [0, None])
                self.assertEqual(snapshot["worker_block_totals"], [4096, 0])
                self.assertEqual(snapshot["done_bytes"], 512)
            finally:
                state.close(remove_meta=True)

    def test_snapshot_includes_average_speeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "download.bin"
            state = TransferState.prepare(target, file_size=8192, worker_count=2, block_size=4096)
            try:
                state.meta.start_time = 100.0
                task = state.assign(0)
                self.assertIsNotNone(task)
                state.advance(0, 512)
                with mock.patch("filetrans.transfer.time.time", return_value=104.0):
                    snapshot = state.snapshot()
                self.assertEqual(snapshot["avg_speed"], 128.0)
                self.assertEqual(snapshot["worker_avg_speeds"], [128.0, 0.0])
            finally:
                state.close(remove_meta=True)


class InterruptedStateTests(unittest.TestCase):
    """States that only exist while a transfer runs must not survive a restart.

    The 60s meta flusher runs while _verify_existing_prefix() is hashing, so a crash in
    that window persists STATUS_WAIT_HASH. assign() only ever schedules STATUS_PENDING,
    so on the next run every worker would exit immediately and the caller would report a
    success for a file with unwritten blocks.
    """

    def _reload(self, tmp: Path, statuses: list[int], **meta_overrides) -> TransferState:
        target = tmp / "file.bin"
        target.write_bytes(b"\0" * 4096)
        meta_path = meta_path_for(target)
        meta = MetaInfo.create(meta_path, worker_count=2, block_size=1024, file_size=4096)
        meta.statuses = bytearray(statuses)
        for key, value in meta_overrides.items():
            setattr(meta, key, value)
        meta.write()
        return TransferState.prepare(target, 4096, 2, 1024)

    def test_persisted_wait_hash_becomes_pending(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = self._reload(Path(tmp), [STATUS_DONE, STATUS_WAIT_HASH, STATUS_WAIT_HASH, STATUS_DONE])
            try:
                self.assertFalse(state.is_complete())
                assigned = [state.assign(0), state.assign(1)]
                self.assertEqual(sorted(task.block_index for task in assigned), [1, 2])
            finally:
                state.close(remove_meta=True)

    def test_orphaned_in_progress_block_is_rescheduled(self) -> None:
        # STATUS_IN_PROGRESS without a worker slot pointing at it has no owner either.
        with tempfile.TemporaryDirectory() as tmp:
            state = self._reload(Path(tmp), [STATUS_DONE, STATUS_DONE, STATUS_IN_PROGRESS, STATUS_DONE])
            try:
                task = state.assign(0)
                self.assertIsNotNone(task)
                self.assertEqual(task.block_index, 2)
            finally:
                state.close(remove_meta=True)

    def test_a_block_owned_by_a_worker_keeps_its_partial_progress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = self._reload(
                Path(tmp),
                [STATUS_DONE, STATUS_DONE, STATUS_IN_PROGRESS, STATUS_DONE],
                worker_offsets=[2048, 0],
                worker_lengths=[512, 0],
            )
            try:
                task = state.assign(0)
                self.assertEqual((task.block_index, task.resume_from), (2, 512))
            finally:
                state.close(remove_meta=True)


if __name__ == "__main__":
    unittest.main()
