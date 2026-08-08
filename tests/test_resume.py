from __future__ import annotations

import hashlib
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from filetrans.client import ClientConfig, client_get, client_put
from filetrans.meta import STATUS_DONE, STATUS_IN_PROGRESS, STATUS_PENDING
from filetrans.server import Server
from filetrans.transfer import TransferState


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class PrefixVerificationTests(unittest.TestCase):
    """TransferState.prepare() must trust only the prefix blocks that really match."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.block = 1024
        self.payload = os.urandom(4 * self.block)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _digest(self, offset: int, length: int) -> str:
        return hashlib.sha256(self.payload[offset : offset + length]).hexdigest()

    def test_matching_prefix_blocks_are_marked_done(self) -> None:
        target = self.tmp / "partial.bin"
        target.write_bytes(self.payload[: 2 * self.block])
        state = TransferState.prepare(
            target,
            len(self.payload),
            worker_count=2,
            block_size=self.block,
            remote_hash=self._digest,
        )
        try:
            self.assertEqual(list(state.meta.statuses), [STATUS_DONE, STATUS_DONE, STATUS_PENDING, STATUS_PENDING])
            self.assertEqual(state.done_bytes, 2 * self.block)
        finally:
            state.close(remove_meta=True)

    def test_corrupted_prefix_block_is_scheduled_again(self) -> None:
        target = self.tmp / "corrupt.bin"
        damaged = bytearray(self.payload[: 2 * self.block])
        damaged[5] ^= 0xFF
        target.write_bytes(bytes(damaged))
        state = TransferState.prepare(
            target,
            len(self.payload),
            worker_count=2,
            block_size=self.block,
            remote_hash=self._digest,
        )
        try:
            self.assertEqual(state.meta.statuses[0], STATUS_PENDING)
            self.assertEqual(state.meta.statuses[1], STATUS_DONE)
            self.assertEqual(state.done_bytes, self.block)
        finally:
            state.close(remove_meta=True)

    def test_matching_partial_block_resumes_mid_block(self) -> None:
        target = self.tmp / "half.bin"
        target.write_bytes(self.payload[: self.block + 100])
        state = TransferState.prepare(
            target,
            len(self.payload),
            worker_count=2,
            block_size=self.block,
            remote_hash=self._digest,
        )
        try:
            self.assertEqual(state.meta.statuses[0], STATUS_DONE)
            self.assertEqual(state.meta.statuses[1], STATUS_IN_PROGRESS)
            task = state.assign(0)
            self.assertIsNotNone(task)
            self.assertEqual(task.resume_from, 100)
            self.assertEqual(task.remaining, self.block - 100)
        finally:
            state.close(remove_meta=True)

    def test_corrupted_partial_block_restarts_from_the_block_start(self) -> None:
        target = self.tmp / "half-bad.bin"
        damaged = bytearray(self.payload[: self.block + 100])
        damaged[-1] ^= 0xFF
        target.write_bytes(bytes(damaged))
        state = TransferState.prepare(
            target,
            len(self.payload),
            worker_count=2,
            block_size=self.block,
            remote_hash=self._digest,
        )
        try:
            self.assertEqual(state.meta.statuses[1], STATUS_PENDING)
            self.assertEqual(state.done_bytes, self.block)
        finally:
            state.close(remove_meta=True)


class ResumeOverTheWireTests(unittest.TestCase):
    """Both directions must repair a damaged partial file rather than keep the bad bytes."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls._tmp.name)
        cls.root = cls.tmp / "root"
        cls.root.mkdir()
        cls.block = 64 * 1024
        cls.payload = os.urandom(5 * cls.block + 123)
        (cls.root / "source.bin").write_bytes(cls.payload)
        cls.port = _free_port()
        server = Server("127.0.0.1", cls.port, "tok", use_tls=False, root=cls.root)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cls.config = ClientConfig("127.0.0.1", cls.port, "tok", use_tls=False)
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", cls.port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_get_repairs_a_corrupted_local_prefix(self) -> None:
        target = self.tmp / "download-corrupt.bin"
        damaged = bytearray(self.payload[: 2 * self.block])
        damaged[0] ^= 0xFF
        damaged[self.block + 7] ^= 0xFF
        target.write_bytes(bytes(damaged))
        client_get(self.config, "source.bin", target, workers=2, block_size=self.block, reporter=False)
        self.assertEqual(target.read_bytes(), self.payload)

    def test_get_keeps_a_valid_partial_file(self) -> None:
        target = self.tmp / "download-valid.bin"
        target.write_bytes(self.payload[: 2 * self.block + 10])
        client_get(self.config, "source.bin", target, workers=2, block_size=self.block, reporter=False)
        self.assertEqual(target.read_bytes(), self.payload)

    def test_put_resumes_against_a_partial_remote_file(self) -> None:
        source = self.tmp / "upload-partial.bin"
        source.write_bytes(self.payload)
        (self.root / "upload-partial.bin").write_bytes(self.payload[: 2 * self.block])
        client_put(self.config, source, "upload-partial.bin", workers=2, block_size=self.block, reporter=False)
        self.assertEqual((self.root / "upload-partial.bin").read_bytes(), self.payload)

    def test_put_repairs_a_corrupted_remote_prefix(self) -> None:
        source = self.tmp / "upload-corrupt.bin"
        source.write_bytes(self.payload)
        damaged = bytearray(self.payload[: 2 * self.block + 50])
        damaged[3] ^= 0xFF
        damaged[-1] ^= 0xFF
        (self.root / "upload-corrupt.bin").write_bytes(bytes(damaged))
        client_put(self.config, source, "upload-corrupt.bin", workers=2, block_size=self.block, reporter=False)
        self.assertEqual((self.root / "upload-corrupt.bin").read_bytes(), self.payload)

    def test_put_rejects_a_remote_file_larger_than_the_source(self) -> None:
        from filetrans.client import ClientError

        source = self.tmp / "upload-small.bin"
        source.write_bytes(self.payload[: self.block])
        (self.root / "upload-small.bin").write_bytes(self.payload)
        with self.assertRaises(ClientError):
            client_put(self.config, source, "upload-small.bin", workers=1, block_size=self.block, reporter=False)

    def test_meta_file_is_removed_after_success(self) -> None:
        target = self.tmp / "meta-cleanup.bin"
        client_get(self.config, "source.bin", target, workers=2, block_size=self.block, reporter=False)
        self.assertFalse(Path(f"{target}.ft.meta").exists())
        self.assertFalse((self.root / "source.bin.ft.meta").exists())


if __name__ == "__main__":
    unittest.main()
