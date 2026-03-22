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


if __name__ == "__main__":
    unittest.main()
