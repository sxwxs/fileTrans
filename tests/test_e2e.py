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
from filetrans.server import Server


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


if __name__ == "__main__":
    unittest.main()
