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
            for name in (
                "CONFIG_DIR",
                "TOKEN_FILE",
                "TOKEN_BACKUP_FILE",
                "HOSTS_FILE",
                "KNOWN_HOSTS_FILE",
                "OPLOG_FILE",
            )
        }
        config.CONFIG_DIR = base / ".ft"
        config.TOKEN_FILE = config.CONFIG_DIR / "token.txt"
        config.TOKEN_BACKUP_FILE = config.CONFIG_DIR / "token.old.txt"
        config.HOSTS_FILE = config.CONFIG_DIR / "hosts.tsv"
        config.KNOWN_HOSTS_FILE = config.CONFIG_DIR / "known-hosts.tsv"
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

    def test_upgrade_tightens_a_world_readable_token(self) -> None:
        # Simulate a token file left behind by a release that used write_text().
        config.ensure_config_dir()
        config.TOKEN_FILE.write_text("legacy-token\n", encoding="utf-8")
        config.TOKEN_FILE.chmod(0o644)
        self.assertEqual(config.load_or_create_token(), "legacy-token")
        self.assertEqual(stat.S_IMODE(config.TOKEN_FILE.stat().st_mode), 0o600)

    def test_upgrade_tightens_other_credential_files(self) -> None:
        config.ensure_config_dir()
        config.HOSTS_FILE.write_text("h\t1\ttok\tnote\n", encoding="utf-8")
        config.HOSTS_FILE.chmod(0o644)
        config.KNOWN_HOSTS_FILE.write_text("h\t1\t" + "ab" * 32 + "\n", encoding="utf-8")
        config.KNOWN_HOSTS_FILE.chmod(0o644)
        config.load_host_entries()
        config.load_known_hosts()
        self.assertEqual(stat.S_IMODE(config.HOSTS_FILE.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(config.KNOWN_HOSTS_FILE.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
