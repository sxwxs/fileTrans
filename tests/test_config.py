from __future__ import annotations

import stat
import tempfile
import unittest
from pathlib import Path

from filetrans import config


class ConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self._saved = {
            name: getattr(config, name)
            for name in ("CONFIG_DIR", "TOKEN_FILE", "TOKEN_BACKUP_FILE", "HOSTS_FILE", "OPLOG_FILE")
        }
        config.CONFIG_DIR = base / ".ft"
        config.TOKEN_FILE = config.CONFIG_DIR / "token.txt"
        config.TOKEN_BACKUP_FILE = config.CONFIG_DIR / "token.old.txt"
        config.HOSTS_FILE = config.CONFIG_DIR / "hosts.tsv"
        config.OPLOG_FILE = config.CONFIG_DIR / "operation.jl"

    def tearDown(self) -> None:
        for name, value in self._saved.items():
            setattr(config, name, value)
        self._tmp.cleanup()

    def test_token_is_created_once_and_reused(self) -> None:
        first = config.load_or_create_token()
        self.assertTrue(first)
        self.assertEqual(config.load_or_create_token(), first)
        self.assertEqual(config.read_token(), first)

    def test_token_file_is_private(self) -> None:
        config.load_or_create_token()
        mode = stat.S_IMODE(config.TOKEN_FILE.stat().st_mode)
        self.assertEqual(mode, 0o600)

    def test_explicit_token_wins(self) -> None:
        self.assertEqual(config.load_or_create_token("given"), "given")
        self.assertIsNone(config.read_token())

    def test_rotate_keeps_previous_token(self) -> None:
        first = config.load_or_create_token()
        second = config.rotate_token()
        self.assertNotEqual(first, second)
        self.assertEqual(config.read_token(), second)
        self.assertEqual(config.TOKEN_BACKUP_FILE.read_text(encoding="utf-8").strip(), first)

    def test_host_entry_is_updated_in_place(self) -> None:
        config.save_host_entry("10.0.0.2", 14605, "tok1", "lab")
        config.save_host_entry("10.0.0.2", 14605, "tok2", "lab renamed")
        entries = config.load_host_entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["token"], "tok2")
        self.assertEqual(entries[0]["note"], "lab renamed")


if __name__ == "__main__":
    unittest.main()
