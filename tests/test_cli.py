from __future__ import annotations

import io
import json
import socket
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from filetrans import config, tls
from filetrans.cli import build_parser, main, show_meta
from filetrans.meta import MetaInfo
from filetrans.server import Server


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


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

    def test_meta_subcommand_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "item.ft.meta"
            MetaInfo.create(path, worker_count=1, block_size=1024, file_size=2048).write()
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["-x", str(path)]), 0)
            self.assertEqual(json.loads(buf.getvalue())["block_count"], 2)

    def test_defaults(self) -> None:
        args = build_parser().parse_args([])
        self.assertEqual(args.a, "0.0.0.0")
        self.assertEqual(args.p, 14605)
        self.assertEqual(args.m, "get")
        self.assertFalse(args.n)

    def test_invalid_worker_and_block_size_are_rejected(self) -> None:
        with self.assertRaises(SystemExit):
            main(["-a", "127.0.0.1", "-w", "0"])
        with self.assertRaises(SystemExit):
            main(["-a", "127.0.0.1", "-b", "0"])

    def test_rotate_token_is_server_only(self) -> None:
        with self.assertRaises(SystemExit):
            main(["-a", "10.0.0.2", "-r"])


class CliConfigDependentTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name) / ".ft"
        self._saved = (
            config.CONFIG_DIR,
            config.TOKEN_FILE,
            config.TOKEN_BACKUP_FILE,
            config.KNOWN_HOSTS_FILE,
            config.TLS_CERT_FILE,
            config.TLS_KEY_FILE,
            tls.TLS_CERT_FILE,
            tls.TLS_KEY_FILE,
        )
        config.CONFIG_DIR = base
        config.TOKEN_FILE = base / "token.txt"
        config.TOKEN_BACKUP_FILE = base / "token.old.txt"
        config.KNOWN_HOSTS_FILE = base / "known-hosts.tsv"
        config.TLS_CERT_FILE = tls.TLS_CERT_FILE = base / "tls-cert.pem"
        config.TLS_KEY_FILE = tls.TLS_KEY_FILE = base / "tls-key.pem"

    def tearDown(self) -> None:
        (
            config.CONFIG_DIR,
            config.TOKEN_FILE,
            config.TOKEN_BACKUP_FILE,
            config.KNOWN_HOSTS_FILE,
            config.TLS_CERT_FILE,
            config.TLS_KEY_FILE,
            tls.TLS_CERT_FILE,
            tls.TLS_KEY_FILE,
        ) = self._saved
        self._tmp.cleanup()

    def test_show_fingerprint_prints_a_sha256(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["--show-fingerprint"]), 0)
        printed = buf.getvalue().strip()
        self.assertEqual(len(printed.replace(":", "")), 64)
        self.assertEqual(printed.replace(":", ""), tls.server_fingerprint())


class CliClientTests(unittest.TestCase):
    """Exercise main() against a live server, the way the README examples do."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls._tmp.name) / "root"
        cls.root.mkdir()
        cls.payload = b"filetrans cli test payload" * 500
        (cls.root / "file.bin").write_bytes(cls.payload)
        cls.port = _free_port()
        server = Server("127.0.0.1", cls.port, "tok", use_tls=False, root=cls.root)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", cls.port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _run(self, *extra: str) -> tuple[int, str]:
        argv = ["-a", "127.0.0.1", "-p", str(self.port), "-n", "-k", "tok", *extra]
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(argv)
        return code, buf.getvalue()

    def test_list_mode(self) -> None:
        code, output = self._run("-m", "list", "-t", ".")
        self.assertEqual(code, 0)
        self.assertIn("file.bin", output)

    def test_hash_mode(self) -> None:
        import hashlib

        code, output = self._run("-m", "hash", "-f", "file.bin")
        self.assertEqual(code, 0)
        self.assertEqual(output.strip(), hashlib.sha256(self.payload).hexdigest())

    def test_get_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out.bin"
            code, output = self._run("-m", "get", "-f", "file.bin", "-t", str(target), "-w", "2")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(output)["status"], "ok")
            self.assertEqual(target.read_bytes(), self.payload)

    def test_put_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "up.bin"
            source.write_bytes(self.payload)
            code, output = self._run("-m", "put", "-f", str(source), "-t", "uploaded.bin", "-w", "2")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(output)["status"], "ok")
            self.assertEqual((self.root / "uploaded.bin").read_bytes(), self.payload)

    def test_missing_argument_is_reported(self) -> None:
        with self.assertRaises(SystemExit):
            self._run("-m", "put")

    def test_remote_error_returns_exit_code_one(self) -> None:
        code, _ = self._run("-m", "hash", "-f", "does-not-exist.bin")
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()


class TokenDisclosureTests(unittest.TestCase):
    """The token is a bearer credential; printing it on every start leaks it to logs.

    Under systemd, docker or CI the startup banner is retained far longer, and far more
    widely, than the 0600 file the token lives in.
    """

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name) / ".ft"
        self._saved = (config.CONFIG_DIR, config.TOKEN_FILE, config.TOKEN_BACKUP_FILE)
        config.CONFIG_DIR = base
        config.TOKEN_FILE = base / "token.txt"
        config.TOKEN_BACKUP_FILE = base / "token.old.txt"

    def tearDown(self) -> None:
        config.CONFIG_DIR, config.TOKEN_FILE, config.TOKEN_BACKUP_FILE = self._saved
        self._tmp.cleanup()

    def _run_server_banner(self, argv: list[str]) -> str:
        """Run main() far enough to print the banner, then stop before serve()."""
        import filetrans.cli as cli

        calls: list[tuple] = []

        def fake_serve(*args, **kwargs):
            calls.append((args, kwargs))

        saved = cli.serve
        cli.serve = fake_serve
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                main(argv)
        finally:
            cli.serve = saved
        self.assertTrue(calls, "the server never started")
        return buf.getvalue()

    def test_a_freshly_created_token_is_shown_once(self) -> None:
        port = str(_free_port())
        output = self._run_server_banner(["-a", "0.0.0.0", "-p", port, "-n", "--root", self._tmp.name])
        token = config.read_token()
        self.assertIsNotNone(token)
        self.assertIn(token, output)

    def test_an_existing_token_is_not_printed_again(self) -> None:
        token = config.load_or_create_token()
        port = str(_free_port())
        output = self._run_server_banner(["-a", "0.0.0.0", "-p", port, "-n", "--root", self._tmp.name])
        self.assertNotIn(token, output)
        self.assertIn("token file:", output)
        self.assertIn("--show-token", output)

    def test_an_explicit_token_is_never_printed(self) -> None:
        port = str(_free_port())
        output = self._run_server_banner(
            ["-a", "0.0.0.0", "-p", port, "-n", "-k", "supersecret", "--root", self._tmp.name]
        )
        self.assertNotIn("supersecret", output)

    def test_rotation_shows_the_new_token(self) -> None:
        config.load_or_create_token()
        port = str(_free_port())
        output = self._run_server_banner(
            ["-a", "0.0.0.0", "-p", port, "-n", "-r", "--root", self._tmp.name]
        )
        self.assertIn("token rotated", output)
        self.assertIn(config.read_token(), output)

    def test_show_token_prints_it_on_demand(self) -> None:
        token = config.load_or_create_token()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--show-token"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(), token)
