from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from filetrans.cli import show_meta
from filetrans.meta import MetaInfo


class CliTests(unittest.TestCase):
    def test_show_meta_prints_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "item.ft.meta"
            meta = MetaInfo.create(path, worker_count=2, block_size=4096, file_size=9000)
            meta.write()
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = show_meta(str(path))
            payload = json.loads(buf.getvalue())
            self.assertEqual(rc, 0)
            self.assertEqual(payload["worker_count"], 2)
            self.assertEqual(payload["file_size"], 9000)


if __name__ == "__main__":
    unittest.main()
