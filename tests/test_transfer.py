from __future__ import annotations

import tempfile
import unittest
from unittest import mock
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
