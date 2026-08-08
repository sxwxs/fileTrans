from __future__ import annotations

import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path

import filetrans.server as server_module
from filetrans.server import MAX_BLOCK_COUNT, MAX_WORKERS, MIN_BLOCK_SIZE, Server, ServerError


class _CollectingSocket:
    """Stands in for a client socket; server helpers only ever send on it."""

    def __init__(self) -> None:
        self.sent: list[dict] = []


class _PatchedSend:
    def __enter__(self):
        self.original = server_module.send_message
        self.messages: list[dict] = []
        server_module.send_message = lambda sock, message: self.messages.append(message)
        return self

    def __exit__(self, *exc) -> None:
        server_module.send_message = self.original


class UploadLimitTests(unittest.TestCase):
    """Upload parameters drive allocations on the server, so they must be bounded."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.server = Server("127.0.0.1", 0, "tok", use_tls=False, root=self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _prepare(self, **overrides) -> None:
        request = {
            "target": "upload.bin",
            "file_size": 10 * 1024 * 1024,
            "workers": 4,
            "block_size": MIN_BLOCK_SIZE,
            **overrides,
        }
        with _PatchedSend():
            self.server._upload_prepare(_CollectingSocket(), request)

    def test_worker_count_is_capped(self) -> None:
        with self.assertRaises(ServerError):
            self._prepare(workers=MAX_WORKERS + 1)
        with self.assertRaises(ServerError):
            self._prepare(workers=0)

    def test_block_size_has_a_minimum(self) -> None:
        # block_size=1 previously made _collect_hash_ranges() allocate one dict per byte.
        with self.assertRaises(ServerError):
            self._prepare(block_size=1)
        with self.assertRaises(ServerError):
            self._prepare(block_size=MIN_BLOCK_SIZE - 1)

    def test_block_count_is_capped(self) -> None:
        huge = (MAX_BLOCK_COUNT + 1) * MIN_BLOCK_SIZE
        with self.assertRaises(ServerError):
            self._prepare(file_size=huge, block_size=MIN_BLOCK_SIZE)

    def test_reasonable_parameters_are_accepted(self) -> None:
        self._prepare()
        self.assertEqual(len(self.server.sessions), 1)

    def test_hash_range_allocation_stays_bounded(self) -> None:
        ranges = self.server._collect_hash_ranges(10 * MIN_BLOCK_SIZE, MIN_BLOCK_SIZE, 10 * MIN_BLOCK_SIZE)
        self.assertEqual(len(ranges), 10)


@unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "O_NOFOLLOW is not available")
class SymlinkSwapTests(unittest.TestCase):
    """The final path component must not be followed after the root check."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "root"
        self.root.mkdir()
        self.outside = Path(self._tmp.name) / "secret.txt"
        self.outside.write_text("TOP SECRET\n", encoding="utf-8")
        self.server = Server("127.0.0.1", 0, "tok", use_tls=False, root=self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _swap_after_resolve(self, name: str) -> None:
        original = self.server.resolve

        def racing_resolve(raw, **kwargs):
            resolved = original(raw, **kwargs)
            path = self.root / name
            if path.exists() and not path.is_symlink():
                os.remove(path)
                os.symlink(self.outside, path)
            return resolved

        self.server.resolve = racing_resolve

    def test_read_does_not_follow_a_swapped_symlink(self) -> None:
        (self.root / "a.bin").write_bytes(b"legit")
        self._swap_after_resolve("a.bin")
        with _PatchedSend():
            with self.assertRaises(OSError) as caught:
                self.server._read(_CollectingSocket(), {"path": "a.bin", "offset": 0, "length": 5})
        self.assertIn("symbolic link", caught.exception.strerror.lower())

    def test_hash_does_not_follow_a_swapped_symlink(self) -> None:
        (self.root / "b.bin").write_bytes(b"legit")
        self._swap_after_resolve("b.bin")
        with _PatchedSend():
            with self.assertRaises(OSError):
                self.server._hash(_CollectingSocket(), {"path": "b.bin"})

    def test_upload_target_does_not_follow_a_swapped_symlink(self) -> None:
        # _upload_prepare() only stats the target; the descriptor is opened in the
        # _upload_hashes() step, which is where O_NOFOLLOW has to stop the swap.
        (self.root / "c.bin").write_bytes(b"legit")
        self._swap_after_resolve("c.bin")
        with _PatchedSend() as patched:
            self.server._upload_prepare(
                _CollectingSocket(),
                {
                    "target": "c.bin",
                    "file_size": 4 * MIN_BLOCK_SIZE,
                    "workers": 1,
                    "block_size": MIN_BLOCK_SIZE,
                },
            )
            reply = patched.messages[-1]
            self.assertIn("need_hashes", reply)
            hashes = [{**item, "sha256": "00" * 32} for item in reply["need_hashes"]]
            with self.assertRaises(OSError) as caught:
                self.server._upload_hashes(
                    _CollectingSocket(),
                    {"session": reply["session"], "hashes": hashes},
                )
        self.assertIn("symbolic link", caught.exception.strerror.lower())
        self.assertEqual(self.outside.read_text(encoding="utf-8"), "TOP SECRET\n")

    def test_preexisting_symlink_out_of_root_is_still_rejected(self) -> None:
        os.symlink(self.outside, self.root / "link.bin")
        with self.assertRaises(ServerError):
            self.server.resolve("link.bin")


class ConcurrentConfigTests(unittest.TestCase):
    """Config files are read-modify-written from several processes and threads."""

    def setUp(self) -> None:
        from filetrans import config

        self.config = config
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name) / ".ft"
        self._saved = (
            config.CONFIG_DIR,
            config.TOKEN_FILE,
            config.TOKEN_BACKUP_FILE,
            config.KNOWN_HOSTS_FILE,
            config.HOSTS_FILE,
        )
        config.CONFIG_DIR = base
        config.TOKEN_FILE = base / "token.txt"
        config.TOKEN_BACKUP_FILE = base / "token.old.txt"
        config.KNOWN_HOSTS_FILE = base / "known-hosts.tsv"
        config.HOSTS_FILE = base / "hosts.tsv"

    def tearDown(self) -> None:
        (
            self.config.CONFIG_DIR,
            self.config.TOKEN_FILE,
            self.config.TOKEN_BACKUP_FILE,
            self.config.KNOWN_HOSTS_FILE,
            self.config.HOSTS_FILE,
        ) = self._saved
        self._tmp.cleanup()

    def test_concurrent_first_start_agrees_on_one_token(self) -> None:
        tokens: list[str] = []
        barrier = threading.Barrier(12)

        def worker() -> None:
            barrier.wait(timeout=10)
            tokens.append(self.config.load_or_create_token())

        threads = [threading.Thread(target=worker) for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(len(set(tokens)), 1)
        self.assertEqual(tokens[0], self.config.read_token())

    def test_a_pinned_host_never_looks_unknown_during_a_write(self) -> None:
        # A reader that observes a truncated file would treat the host as unpinned and
        # trust a changed certificate on first use, so the rewrite must be atomic.
        for index in range(50):
            self.config.save_known_host(f"host{index}", 1, "ab" * 32)
        misses = 0
        stop = threading.Event()

        def reader() -> None:
            nonlocal misses
            while not stop.is_set():
                if self.config.known_host_fingerprint("host0", 1) is None:
                    misses += 1

        thread = threading.Thread(target=reader)
        thread.start()
        try:
            for _ in range(200):
                self.config.save_known_host("rotating", 1, "cd" * 32)
        finally:
            stop.set()
            thread.join(timeout=10)
        self.assertEqual(misses, 0)

    def test_concurrent_pin_updates_do_not_lose_entries(self) -> None:
        barrier = threading.Barrier(8)

        def worker(index: int) -> None:
            barrier.wait(timeout=10)
            self.config.save_known_host(f"peer{index}", 1, f"{index:02x}" * 32)

        threads = [threading.Thread(target=worker, args=(index,)) for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        known = self.config.load_known_hosts()
        for index in range(8):
            self.assertIn(f"peer{index}:1", known)

    def test_saved_hosts_survive_concurrent_updates(self) -> None:
        barrier = threading.Barrier(8)

        def worker(index: int) -> None:
            barrier.wait(timeout=10)
            self.config.save_host_entry(f"host{index}", 1, "tok", "note")

        threads = [threading.Thread(target=worker, args=(index,)) for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(len(self.config.load_host_entries()), 8)


if __name__ == "__main__":
    unittest.main()
