from __future__ import annotations

import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

import filetrans.server as server_module
from filetrans.server import MAX_BLOCK_COUNT, MAX_WORKERS, MIN_BLOCK_SIZE, Server, ServerError
from filetrans.transfer import TransferState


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

    def test_meta_file_does_not_follow_a_symlink(self) -> None:
        # No race is needed here: a symlink (even a broken one) planted at the meta path
        # would have every flush truncate and rewrite the file it points at.
        outside_meta = Path(self.outside.parent) / "meta-victim.txt"
        outside_meta.write_text("PRECIOUS\n", encoding="utf-8")
        os.symlink(outside_meta, self.root / "d.bin.ft.meta")
        with self.assertRaises(OSError) as caught:
            TransferState.prepare(
                self.root / "d.bin", 4 * MIN_BLOCK_SIZE, 1, MIN_BLOCK_SIZE, no_follow=True
            )
        self.assertIn("symbolic link", caught.exception.strerror.lower())
        self.assertEqual(outside_meta.read_text(encoding="utf-8"), "PRECIOUS\n")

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


class ProtocolLimitTests(unittest.TestCase):
    """Accepted upload parameters must produce messages the protocol can carry."""

    def test_worst_case_hash_exchange_fits_in_one_message(self) -> None:
        # A server-approved transfer must never yield a need_hashes/hashes pair that the
        # peer rejects with "message too large"; the block ceiling is derived from that.
        import json

        from filetrans.protocol import MAX_MESSAGE_SIZE

        offset = 2**63 - 1
        need = {
            "ok": True,
            "session": "f" * 32,
            "need_hashes": [{"offset": offset, "length": offset}] * MAX_BLOCK_COUNT,
        }
        reply = {
            "action": "upload_hashes",
            "session": "f" * 32,
            "hashes": [{"offset": offset, "length": offset, "sha256": "a" * 64}] * MAX_BLOCK_COUNT,
        }
        for message in (need, reply):
            encoded = json.dumps(message).encode("utf-8")
            self.assertLess(len(encoded), MAX_MESSAGE_SIZE, f"{len(encoded)} bytes")


class TrustOnFirstUseTests(unittest.TestCase):
    """First-use pinning is a compare-and-set, not a blind write."""

    def setUp(self) -> None:
        from filetrans import config

        self.config = config
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name) / ".ft"
        self._saved = (config.CONFIG_DIR, config.KNOWN_HOSTS_FILE)
        config.CONFIG_DIR = base
        config.KNOWN_HOSTS_FILE = base / "known-hosts.tsv"

    def tearDown(self) -> None:
        self.config.CONFIG_DIR, self.config.KNOWN_HOSTS_FILE = self._saved
        self._tmp.cleanup()

    def test_the_first_pin_wins_and_is_returned_to_the_loser(self) -> None:
        first = self.config.pin_known_host("h", 1, "ab" * 32)
        second = self.config.pin_known_host("h", 1, "cd" * 32)
        self.assertEqual(first, "ab" * 32)
        self.assertEqual(second, "ab" * 32, "the loser must learn the pin that won")
        self.assertEqual(self.config.known_host_fingerprint("h", 1), "ab" * 32)

    def test_concurrent_first_connections_agree_on_one_certificate(self) -> None:
        winners: list[str] = []
        barrier = threading.Barrier(8)

        def worker(index: int) -> None:
            barrier.wait(timeout=10)
            winners.append(self.config.pin_known_host("h", 1, f"{index:02x}" * 32))

        threads = [threading.Thread(target=worker, args=(index,)) for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(len(set(winners)), 1)
        self.assertEqual(winners[0], self.config.known_host_fingerprint("h", 1))

    def test_the_losing_connection_refuses_to_send_the_token(self) -> None:
        import filetrans.client as client_module

        config = client_module.ClientConfig(host="h", port=1, token="t", use_tls=True)
        other = "cd" * 32

        class _Sock:
            def getpeercert(self, binary_form: bool = False) -> bytes:
                return b"der"

        original_pin = client_module.pin_known_host
        original_fingerprint = client_module.fingerprint_from_der
        # Simulate losing the race: another connection pinned a different certificate
        # between the lookup and the write.
        client_module.pin_known_host = lambda host, port, fingerprint: other
        client_module.fingerprint_from_der = lambda der: "ab" * 32
        try:
            with self.assertRaises(client_module.FingerprintMismatch):
                client_module._verify_fingerprint(config, _Sock())
        finally:
            client_module.pin_known_host = original_pin
            client_module.fingerprint_from_der = original_fingerprint


class UploadCompletionTests(unittest.TestCase):
    """A worker exiting only means nothing was schedulable for it, not that the upload
    finished; the client confirms completeness once, after all workers joined."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.server = Server("127.0.0.1", 0, "tok", use_tls=False, root=self.root)

    def tearDown(self) -> None:
        for session in list(self.server.sessions.values()):
            session.state.close(remove_meta=True)
        self._tmp.cleanup()

    def _session(self) -> str:
        request = {
            "target": "upload.bin",
            "file_size": 4 * MIN_BLOCK_SIZE,
            "workers": 2,
            "block_size": MIN_BLOCK_SIZE,
        }
        with _PatchedSend() as sent:
            self.server._upload_prepare(_CollectingSocket(), request)
        return sent.messages[0]["session"]

    def test_status_reports_missing_blocks(self) -> None:
        session_id = self._session()
        with _PatchedSend() as sent:
            self.server._upload_status(_CollectingSocket(), {"session": session_id})
        self.assertEqual(sent.messages[0]["complete"], False)
        self.assertEqual(sent.messages[0]["pending_blocks"], 4)

    def test_status_reports_a_finished_session(self) -> None:
        session_id = self._session()
        state = self.server.sessions[session_id].state
        state.meta.statuses = bytearray([3] * state.meta.block_count)
        with _PatchedSend() as sent:
            self.server._upload_status(_CollectingSocket(), {"session": session_id})
        self.assertEqual(sent.messages[0]["complete"], True)

    def test_a_finished_session_is_reported_as_complete_after_removal(self) -> None:
        # The last worker to leave removes a completed session and records it.
        self.server.completed_sessions["done"] = time.time()
        with _PatchedSend() as sent:
            self.server._upload_status(_CollectingSocket(), {"session": "done"})
        self.assertEqual(sent.messages[0], {"ok": True, "known": False, "complete": True, "pending_blocks": 0})

    def test_a_session_that_never_existed_is_an_error(self) -> None:
        # Reporting an unknown id as complete would turn a lost session into a success.
        with _PatchedSend() as sent:
            self.server._upload_status(_CollectingSocket(), {"session": "gone"})
        self.assertFalse(sent.messages[0]["ok"])

    def test_a_late_worker_on_a_finished_session_is_told_done(self) -> None:
        # Workers connect independently, so a small upload can finish before the last of
        # them attaches; that worker must not fail an otherwise successful upload.
        self.server.completed_sessions["done"] = time.time()
        with _PatchedSend() as sent:
            self.server._upload_worker(_CollectingSocket(), {"session": "done", "worker_id": 3})
        self.assertEqual(sent.messages[0], {"ok": True, "cmd": "done"})

    def test_a_worker_on_an_unknown_session_still_fails(self) -> None:
        with self.assertRaises(ServerError):
            self.server._upload_worker(_CollectingSocket(), {"session": "nope", "worker_id": 0})


class ChunkLengthTests(unittest.TestCase):
    """The chunk length is client-controlled and must match the assigned remainder."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.server = Server("127.0.0.1", 0, "tok", use_tls=False, root=self.root)

    def tearDown(self) -> None:
        for session in list(self.server.sessions.values()):
            session.state.close(remove_meta=True)
        self._tmp.cleanup()

    def _session(self):
        request = {
            "target": "upload.bin",
            "file_size": 2 * MIN_BLOCK_SIZE,
            "workers": 1,
            "block_size": MIN_BLOCK_SIZE,
        }
        with _PatchedSend() as sent:
            self.server._upload_prepare(_CollectingSocket(), request)
        return self.server.sessions[sent.messages[0]["session"]]

    def _run_with_chunk_length(self, length: int) -> None:
        session = self._session()
        original_recv = server_module.recv_message
        received: list[int] = []
        server_module.recv_message = lambda sock: {"action": "chunk", "length": length}
        original_into_fd = server_module.recv_into_fd
        server_module.recv_into_fd = lambda *args, **kwargs: received.append(args[3])
        try:
            with _PatchedSend():
                self.server._run_upload_worker(_CollectingSocket(), session, 0)
        finally:
            server_module.recv_message = original_recv
            server_module.recv_into_fd = original_into_fd

    def test_short_chunk_is_rejected(self) -> None:
        # Accepting it would mark the block done with unwritten bytes in the middle.
        with self.assertRaises(server_module.ProtocolError):
            self._run_with_chunk_length(MIN_BLOCK_SIZE - 1)

    def test_oversized_chunk_is_rejected(self) -> None:
        # Accepting it would write past the block, and past the declared file size.
        with self.assertRaises(server_module.ProtocolError):
            self._run_with_chunk_length(MIN_BLOCK_SIZE + 1)


class ClientParameterTests(unittest.TestCase):
    """A caller cannot be protected from its own arguments by the remote server."""

    def test_worker_count_is_bounded_before_any_allocation(self) -> None:
        from filetrans.client import ClientError, _check_transfer_parameters
        from filetrans.protocol import MAX_WORKERS, MIN_BLOCK_SIZE

        _check_transfer_parameters(MAX_WORKERS, MIN_BLOCK_SIZE)
        with self.assertRaises(ClientError):
            _check_transfer_parameters(MAX_WORKERS + 1, MIN_BLOCK_SIZE)
        with self.assertRaises(ClientError):
            _check_transfer_parameters(0, MIN_BLOCK_SIZE)
        with self.assertRaises(ClientError):
            _check_transfer_parameters(4, 0)

    def test_block_size_window_matches_the_server(self) -> None:
        """The client used to accept sizes the server rejects, and sizes no meta can hold."""
        from filetrans.client import ClientError, _check_transfer_parameters
        from filetrans.protocol import MAX_BLOCK_SIZE, MIN_BLOCK_SIZE

        _check_transfer_parameters(4, MIN_BLOCK_SIZE)
        _check_transfer_parameters(4, MAX_BLOCK_SIZE)
        with self.assertRaises(ClientError):
            _check_transfer_parameters(4, MIN_BLOCK_SIZE - 1)
        with self.assertRaises(ClientError):
            _check_transfer_parameters(4, MAX_BLOCK_SIZE + 1)


class DuplicateWorkerTests(unittest.TestCase):
    """A worker id may be claimed by one live connection at a time.

    assign() returns the same mutable task for a given id, so two connections would write
    the same range and one could complete the block — closing the session and its file
    descriptor — while the other is still receiving into it.
    """

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.server = Server("127.0.0.1", 0, "tok", use_tls=False, root=self.root)
        with _PatchedSend() as sent:
            self.server._upload_prepare(
                _CollectingSocket(),
                {
                    "target": "upload.bin",
                    "file_size": 4 * MIN_BLOCK_SIZE,
                    "workers": 2,
                    "block_size": MIN_BLOCK_SIZE,
                },
            )
        self.session_id = sent.messages[0]["session"]

    def tearDown(self) -> None:
        for session in list(self.server.sessions.values()):
            session.state.close(remove_meta=True)
        self._tmp.cleanup()

    def test_a_second_connection_with_the_same_worker_id_is_rejected(self) -> None:
        with self.server._attach_worker(self.session_id, 0):
            with self.assertRaises(ServerError):
                with self.server._attach_worker(self.session_id, 0):
                    pass
            # A different id on the same session is still fine.
            with self.server._attach_worker(self.session_id, 1):
                pass

    def test_the_id_can_be_reclaimed_after_detach(self) -> None:
        with self.server._attach_worker(self.session_id, 0):
            pass
        with self.server._attach_worker(self.session_id, 0):
            pass

    def test_an_out_of_range_worker_id_is_rejected_at_attach(self) -> None:
        for bad in (-1, 2):
            with self.assertRaises(ServerError):
                with self.server._attach_worker(self.session_id, bad):
                    pass

    def test_only_one_of_many_racing_connections_claims_an_id(self) -> None:
        winners = []
        barrier = threading.Barrier(8)
        release = threading.Event()

        def worker() -> None:
            barrier.wait(timeout=10)
            try:
                with self.server._attach_worker(self.session_id, 0):
                    winners.append(1)
                    release.wait(timeout=5)
            except ServerError:
                pass

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for _ in range(200):
            if len(winners) or not any(thread.is_alive() for thread in threads):
                break
            time.sleep(0.01)
        self.assertEqual(len(winners), 1)
        release.set()
        for thread in threads:
            thread.join(timeout=10)


class ConfigLockTests(unittest.TestCase):
    """The config lock is security-critical for pin_known_host()."""

    def setUp(self) -> None:
        from filetrans import config

        self.config = config
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name) / ".ft"
        self._saved = (config.CONFIG_DIR, config.KNOWN_HOSTS_FILE)
        config.CONFIG_DIR = base
        config.KNOWN_HOSTS_FILE = base / "known-hosts.tsv"

    def tearDown(self) -> None:
        self.config.CONFIG_DIR, self.config.KNOWN_HOSTS_FILE = self._saved
        self._tmp.cleanup()

    def test_locking_is_available_on_this_platform(self) -> None:
        self.assertTrue(self.config.interprocess_locking_available())

    def test_pinning_refuses_when_no_interprocess_lock_exists(self) -> None:
        # Silently degrading to a no-op lock would keep the TOFU promise in the API while
        # dropping it in fact, so the pin is refused instead.
        saved = (self.config.fcntl, self.config.msvcrt)
        self.config.fcntl = None
        self.config.msvcrt = None
        try:
            self.assertFalse(self.config.interprocess_locking_available())
            with self.assertRaises(RuntimeError):
                self.config.pin_known_host("h", 1, "ab" * 32)
        finally:
            self.config.fcntl, self.config.msvcrt = saved

    def test_threads_are_serialized_even_without_an_interprocess_lock(self) -> None:
        # The thread lock is what still holds where fcntl and msvcrt are both missing.
        config = self.config

        overlaps = 0
        inside = 0
        state_lock = threading.Lock()
        barrier = threading.Barrier(8)

        def worker() -> None:
            nonlocal overlaps, inside
            barrier.wait(timeout=10)
            with config.config_lock():
                with state_lock:
                    inside += 1
                    if inside > 1:
                        overlaps += 1
                time.sleep(0.005)
                with state_lock:
                    inside -= 1

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(overlaps, 0)


if __name__ == "__main__":
    unittest.main()


class LyingServerLengthTests(unittest.TestCase):
    """A download must not trust the length the peer echoes back.

    The client chooses the offset and the length; the server only repeats them. Accepting
    a different value meant a short read left holes, a negative one wrote nothing, and a
    long one overwrote the neighbouring blocks -- each of them ending as `status: ok` with
    the meta file deleted, so the corruption was neither reported nor resumable.
    """

    FILE_SIZE = 300_000
    BLOCK = 100_000

    def _serve(self, announce):
        from filetrans.protocol import recv_message, send_message

        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        self.addCleanup(listener.close)

        def handle(conn: socket.socket) -> None:
            try:
                with conn:
                    recv_message(conn)
                    send_message(conn, {"ok": True})
                    while True:
                        request = recv_message(conn)
                        action = request.get("action")
                        if action == "stat":
                            send_message(
                                conn,
                                {
                                    "ok": True,
                                    "size": self.FILE_SIZE,
                                    "is_dir": False,
                                    "is_file": True,
                                    "mtime": 0,
                                    "path": "x",
                                    "name": "x",
                                },
                            )
                        elif action == "read":
                            claimed = announce(request["length"])
                            send_message(conn, {"ok": True, "length": claimed})
                            if claimed > 0:
                                conn.sendall(b"A" * claimed)
                        else:
                            send_message(conn, {"ok": True})
            except (OSError, EOFError, Exception):
                return

        def accept_loop() -> None:
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                threading.Thread(target=handle, args=(conn,), daemon=True).start()

        threading.Thread(target=accept_loop, daemon=True).start()
        return listener.getsockname()[1]

    def _run(self, announce):
        from filetrans.client import ClientConfig, ClientError, client_get

        port = self._serve(announce)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        target = Path(tmp.name) / "out.bin"
        config = ClientConfig(host="127.0.0.1", port=port, token="t", use_tls=False)
        with self.assertRaises(ClientError) as caught:
            client_get(config, "/remote/x", str(target), workers=1, block_size=self.BLOCK, reporter=False)
        self.assertIn("announced", str(caught.exception))
        # The meta file survives so the next attempt resumes instead of starting over.
        self.assertTrue((Path(tmp.name) / "out.bin.ft.meta").exists())

    def test_short_length_is_rejected(self) -> None:
        self._run(lambda requested: 10)

    def test_negative_length_is_rejected(self) -> None:
        self._run(lambda requested: -1)

    def test_overlong_length_is_rejected(self) -> None:
        self._run(lambda requested: requested + 500_000)

    def test_recv_into_fd_refuses_a_negative_length(self) -> None:
        from filetrans.protocol import ProtocolError, recv_into_fd

        with self.assertRaises(ProtocolError):
            recv_into_fd(socket.socket(), 1, 0, -1)


class PrepareFailureLeakTests(unittest.TestCase):
    """TransferState opens a descriptor and starts a thread before it can still fail."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @staticmethod
    def _flushers() -> int:
        return sum(1 for thread in threading.enumerate() if thread.name == "ft-meta-flusher")

    def _open_fds(self) -> int:
        try:
            return len(os.listdir("/proc/self/fd"))
        except OSError:  # pragma: no cover - non-Linux
            self.skipTest("no /proc/self/fd on this platform")

    def test_oversized_block_size_is_rejected_before_anything_is_created(self) -> None:
        from filetrans.protocol import MAX_BLOCK_SIZE

        fds, flushers = self._open_fds(), self._flushers()
        with self.assertRaises(ValueError):
            TransferState.prepare(self.root / "f.bin", 10 * 2**32, 1, MAX_BLOCK_SIZE + 1)
        self.assertEqual(self._open_fds(), fds)
        self.assertEqual(self._flushers(), flushers)
        # The target used to be created and truncated to its full size first.
        self.assertFalse((self.root / "f.bin").exists())

    def test_a_failing_remote_hash_releases_the_descriptor_and_thread(self) -> None:
        target = self.root / "g.bin"
        target.write_bytes(b"x" * 1000)
        fds, flushers = self._open_fds(), self._flushers()

        def boom(offset: int, length: int) -> str:
            raise KeyError((offset, length))

        with self.assertRaises(KeyError):
            TransferState.prepare(target, 5000, 1, 1000, remote_hash=boom, existing_size=1000)
        self.assertEqual(self._open_fds(), fds)
        self.assertEqual(self._flushers(), flushers)


class ServerResourceExhaustionTests(unittest.TestCase):
    """The prepare-time leaks above were reachable from an authenticated client."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.server = Server("127.0.0.1", 0, "tok", use_tls=False, root=self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @staticmethod
    def _flushers() -> int:
        return sum(1 for thread in threading.enumerate() if thread.name == "ft-meta-flusher")

    def test_repeated_oversized_prepares_leak_nothing(self) -> None:
        from filetrans.protocol import MAX_BLOCK_SIZE

        flushers = self._flushers()
        for index in range(3):
            with _PatchedSend():
                with self.assertRaises(ServerError):
                    self.server._upload_prepare(
                        _CollectingSocket(),
                        {
                            "target": f"big{index}.bin",
                            "file_size": 10 * 2**32,
                            "workers": 1,
                            "block_size": MAX_BLOCK_SIZE + 1,
                        },
                    )
        self.assertEqual(self._flushers(), flushers)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), [])

    def test_missing_hash_entries_are_rejected_without_leaking(self) -> None:
        target = self.root / "resume.bin"
        target.write_bytes(b"z" * (MIN_BLOCK_SIZE * 2))
        with _PatchedSend() as sent:
            self.server._upload_prepare(
                _CollectingSocket(),
                {
                    "target": "resume.bin",
                    "file_size": MIN_BLOCK_SIZE * 4,
                    "workers": 1,
                    "block_size": MIN_BLOCK_SIZE,
                },
            )
        session = sent.messages[-1]["session"]
        self.assertIn("need_hashes", sent.messages[-1])

        flushers = self._flushers()
        with _PatchedSend():
            with self.assertRaises(ServerError):
                # An entry the client simply omitted used to surface as a KeyError raised
                # from inside TransferState.prepare(), leaking its fd and flusher thread.
                self.server._upload_hashes(_CollectingSocket(), {"session": session, "hashes": []})
        self.assertEqual(self._flushers(), flushers)


class ConfigLockReentrancyTests(unittest.TestCase):
    """flock() is per open file description, so nesting used to deadlock."""

    def setUp(self) -> None:
        from filetrans import config

        self.config = config
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name) / ".ft"
        self._saved = (config.CONFIG_DIR, config.KNOWN_HOSTS_FILE, config.HOSTS_FILE)
        config.CONFIG_DIR = base
        config.KNOWN_HOSTS_FILE = base / "known-hosts.tsv"
        config.HOSTS_FILE = base / "hosts.tsv"

    def tearDown(self) -> None:
        self.config.CONFIG_DIR, self.config.KNOWN_HOSTS_FILE, self.config.HOSTS_FILE = self._saved
        self._tmp.cleanup()

    def test_nested_config_lock_does_not_deadlock(self) -> None:
        done = threading.Event()

        def nest() -> None:
            with self.config.config_lock():
                with self.config.config_lock():
                    with self.config.config_lock():
                        pass
            done.set()

        thread = threading.Thread(target=nest, daemon=True)
        thread.start()
        thread.join(timeout=10)
        self.assertTrue(done.is_set(), "nested config_lock() deadlocked")

    def test_public_helpers_may_be_called_under_the_lock(self) -> None:
        done = threading.Event()

        def nest() -> None:
            with self.config.config_lock():
                self.config.save_host_entry("h", 1, "tok", "note")
                self.config.save_known_host("h", 1, "ab" * 32)
            done.set()

        thread = threading.Thread(target=nest, daemon=True)
        thread.start()
        thread.join(timeout=10)
        self.assertTrue(done.is_set(), "calling a public helper under the lock deadlocked")
        self.assertEqual(self.config.known_host_fingerprint("h", 1), "ab" * 32)

    def test_the_lock_is_released_after_nesting(self) -> None:
        with self.config.config_lock():
            with self.config.config_lock():
                pass
        # A leaked depth counter would make every later acquisition a silent no-op.
        self.assertEqual(getattr(self.config._lock_depth, "value", 0), 0)


class TsvInjectionTests(unittest.TestCase):
    """Saved entries are stored as TSV, so separators in a field forge extra rows."""

    def setUp(self) -> None:
        from filetrans import config

        self.config = config
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name) / ".ft"
        self._saved = (config.CONFIG_DIR, config.HOSTS_FILE, config.KNOWN_HOSTS_FILE)
        config.CONFIG_DIR = base
        config.HOSTS_FILE = base / "hosts.tsv"
        config.KNOWN_HOSTS_FILE = base / "known-hosts.tsv"

    def tearDown(self) -> None:
        self.config.CONFIG_DIR, self.config.HOSTS_FILE, self.config.KNOWN_HOSTS_FILE = self._saved
        self._tmp.cleanup()

    def test_a_newline_in_the_host_cannot_forge_a_second_entry(self) -> None:
        with self.assertRaises(ValueError):
            self.config.save_host_entry("evil\thost\nattacker.example", 22, "tok", "n")
        self.assertEqual(self.config.load_host_entries(), [])

    def test_a_newline_in_the_token_cannot_forge_a_second_entry(self) -> None:
        with self.assertRaises(ValueError):
            self.config.save_host_entry("h", 1, "tok\nother.example\t2\tstolen", "n")
        self.assertEqual(self.config.load_host_entries(), [])

    def test_a_note_keeps_working_with_separators_collapsed(self) -> None:
        self.config.save_host_entry("h", 1, "tok", "a\tb\nc")
        entries = self.config.load_host_entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["note"], "a b c")
        self.assertEqual(entries[0]["token"], "tok")

    def test_replacing_an_entry_still_deduplicates(self) -> None:
        self.config.save_host_entry("h", 1, "tok1", "one")
        self.config.save_host_entry("h", 1, "tok2", "two")
        entries = self.config.load_host_entries()
        self.assertEqual([e["token"] for e in entries], ["tok2"])

    def test_known_hosts_rejects_separators_too(self) -> None:
        with self.assertRaises(ValueError):
            self.config.save_known_host("h\nevil.example\t1\t" + "cd" * 32, 1, "ab" * 32)
