from __future__ import annotations

import hashlib
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from filetrans.client import ClientConfig, ClientError, client_get, client_put, remote_hash, remote_list
from filetrans.server import Server, ServerError, UploadSession
from filetrans.transfer import TransferState


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class EndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls._tmp.name)
        cls.root = cls.tmp / "root"
        cls.root.mkdir()
        cls.data = os.urandom(600_000)
        (cls.root / "sample.bin").write_bytes(cls.data)
        cls.port = _free_port()
        server = Server("127.0.0.1", cls.port, "secret", use_tls=False, root=cls.root)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cls.config = ClientConfig("127.0.0.1", cls.port, "secret", use_tls=False)
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", cls.port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_list_and_hash(self) -> None:
        names = [entry["name"] for entry in remote_list(self.config, ".")]
        self.assertIn("sample.bin", names)
        digest = remote_hash(self.config, "sample.bin")["sha256"]
        self.assertEqual(digest, hashlib.sha256(self.data).hexdigest())

    def test_get_roundtrip(self) -> None:
        target = self.tmp / "get.bin"
        result = client_get(self.config, "sample.bin", target, workers=3, block_size=128 * 1024, reporter=False)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(target.read_bytes(), self.data)

    def test_get_resumes_partial_file(self) -> None:
        target = self.tmp / "resume.bin"
        target.write_bytes(self.data[:200_000])
        client_get(self.config, "sample.bin", target, workers=2, block_size=128 * 1024, reporter=False)
        self.assertEqual(target.read_bytes(), self.data)

    def test_get_into_directory(self) -> None:
        directory = self.tmp / "downloads"
        directory.mkdir()
        client_get(self.config, "sample.bin", directory, workers=2, block_size=128 * 1024, reporter=False)
        self.assertEqual((directory / "sample.bin").read_bytes(), self.data)

    def test_put_roundtrip(self) -> None:
        source = self.tmp / "upload.bin"
        source.write_bytes(self.data)
        client_put(self.config, source, "uploads/copy.bin", workers=3, block_size=128 * 1024, reporter=False)
        self.assertEqual((self.root / "uploads" / "copy.bin").read_bytes(), self.data)

    def test_path_escape_is_rejected(self) -> None:
        with self.assertRaises(ClientError):
            remote_hash(self.config, "../../etc/passwd")
        with self.assertRaises(ClientError):
            remote_hash(self.config, "/etc/passwd")

    def test_bad_token_is_rejected(self) -> None:
        bad = ClientConfig("127.0.0.1", self.port, "wrong", use_tls=False)
        with self.assertRaises(ClientError):
            remote_list(bad, ".")

    def test_invalid_request_returns_error_instead_of_hanging(self) -> None:
        from filetrans.client import _connect
        from filetrans.protocol import recv_message, send_message

        with _connect(self.config) as sock:
            send_message(sock, {"action": "read", "path": "sample.bin", "offset": 0, "length": 10**9})
            self.assertFalse(recv_message(sock)["ok"])
            send_message(sock, {"action": "nope"})
            self.assertFalse(recv_message(sock)["ok"])

    def test_hash_range_out_of_bounds_is_rejected(self) -> None:
        with self.assertRaises(ClientError):
            remote_hash(self.config, "sample.bin", offset=len(self.data) + 10)
        with self.assertRaises(ClientError):
            remote_hash(self.config, "sample.bin", offset=0, length=len(self.data) + 10)
        with self.assertRaises(ClientError):
            remote_hash(self.config, "sample.bin", offset=-1)

    def test_protocol_error_gets_an_error_reply(self) -> None:
        from filetrans.client import _connect
        from filetrans.protocol import LENGTH_STRUCT, MAX_MESSAGE_SIZE, recv_message

        with _connect(self.config) as sock:
            sock.sendall(LENGTH_STRUCT.pack(MAX_MESSAGE_SIZE + 1))
            reply = recv_message(sock)
            self.assertFalse(reply["ok"])
            self.assertIn("protocol error", reply["error"])

        with _connect(self.config) as sock:
            payload = b"not json at all"
            sock.sendall(LENGTH_STRUCT.pack(len(payload)) + payload)
            reply = recv_message(sock)
            self.assertFalse(reply["ok"])
            self.assertIn("protocol error", reply["error"])


class SessionSweeperTests(unittest.TestCase):
    """Idle sessions expire, but a session with a worker attached is never closed."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.server = Server("127.0.0.1", 0, "tok", use_tls=False, root=self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _session(self, name: str) -> UploadSession:
        state = TransferState.prepare(self.root / name, 4096, 1, 4096)
        session = UploadSession(name, state)
        with self.server.sessions_lock:
            self.server.sessions[name] = session
        return session

    def test_idle_session_is_swept(self) -> None:
        session = self._session("idle.bin")
        session.touched_at = 0.0
        self.assertEqual(self.server._sweep_once(time.time()), ["idle.bin"])
        self.assertNotIn("idle.bin", self.server.sessions)

    def test_session_with_active_worker_survives_a_long_block(self) -> None:
        session = self._session("slow.bin")
        with session.worker_active():
            # Pretend the current block has been receiving for far longer than the TTL.
            session.touched_at = 0.0
            self.assertEqual(self.server._sweep_once(time.time()), [])
            self.assertIn("slow.bin", self.server.sessions)
            # The descriptor must still be usable by the in-flight recv_into_fd().
            os.pwrite(session.state.file_fd, b"x", 0)
        session.state.close(remove_meta=True)

    def test_attach_is_atomic_with_respect_to_the_sweeper(self) -> None:
        # Looking the session up and marking it busy must not be two steps: the sweeper
        # could otherwise close the descriptor in between and the worker would write
        # through a closed, possibly recycled, fd.
        session = self._session("stale.bin")
        session.touched_at = 0.0
        self.server._sweep_once(time.time())
        with self.assertRaises(ServerError):
            with self.server._attach_worker("stale.bin"):
                pass

    def test_attached_session_survives_a_concurrent_sweep(self) -> None:
        session = self._session("racing.bin")
        session.touched_at = 0.0
        with self.server._attach_worker("racing.bin") as attached:
            self.server._sweep_once(time.time())
            self.assertIn("racing.bin", self.server.sessions)
            os.pwrite(attached.state.file_fd, b"x", 0)
        session.state.close(remove_meta=True)

    def test_sweeper_never_hands_out_a_closed_descriptor(self) -> None:
        failures: list[str] = []
        stop = threading.Event()

        def sweeper() -> None:
            while not stop.is_set():
                self.server._sweep_once(time.time())

        thread = threading.Thread(target=sweeper)
        thread.start()
        try:
            for index in range(200):
                name = f"race{index}.bin"
                session = self._session(name)
                session.touched_at = 0.0  # immediately eligible for expiry
                try:
                    with self.server._attach_worker(name) as attached:
                        os.pwrite(attached.state.file_fd, b"x", 0)
                except ServerError:
                    pass  # swept before we attached, which is the safe outcome
                except OSError as exc:
                    failures.append(str(exc))
                with self.server.sessions_lock:
                    self.server.sessions.pop(name, None)
        finally:
            stop.set()
            thread.join(timeout=10)
        self.assertEqual(failures, [])

    def test_worker_activity_refreshes_the_timestamp(self) -> None:
        session = self._session("busy.bin")
        session.touched_at = 0.0
        with session.worker_active():
            self.assertGreater(session.touched_at, 0.0)
        session.state.close(remove_meta=True)


if __name__ == "__main__":
    unittest.main()
