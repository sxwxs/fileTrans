from __future__ import annotations

import socket
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path

from filetrans import config, tls
from filetrans.client import ClientConfig, ClientError, FingerprintMismatch, remote_list
from filetrans.server import Server

LEGACY_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUR0/3LyvQRCio+bLy9zgSLTipKZ4wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJZmlsZXRyYW5zMB4XDTI2MDMxNjE0MDQ0NVoXDTM2MDMx
MzE0MDQ0NVowFDESMBAGA1UEAwwJZmlsZXRyYW5zMIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAtp9Ic8tfN4Cx61vLo31j3sm9bB8QtICfN1fO3vRzEIuc
CgbJeEAB8TiTeXICYgElu8ffK2knacwM2iL2DEVIV1YAZIWkAjFOoNK2jY0XAFI0
scQEEl1pMGt/euHY/SvZbfRYhumgFmy+ECsm+FPu6vla8WOsVCsRcRZxaWjcbREE
+JsZ6kgE9y9Bbu++rUhUAGlmPSUTeQlaHVZnL2JQbfpr+zo+A34bueKQgd1p1b++
vhnG+PID5wGzwDqywcIbQIOSPnPGR7PKGZtyR+4311bpgbxG73tZzIe5IdHW0/PC
naalVh33yvOYEyIAdWxdHISohPhupOMaF55xKMKnIwIDAQABo1MwUTAdBgNVHQ4E
FgQUYePFonqnZSMdX4OfFHVFBkfA3w0wHwYDVR0jBBgwFoAUYePFonqnZSMdX4Of
FHVFBkfA3w0wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEALROO
Pk5Ufv3jU4WGUrrUmTl1sem4vvvxfXdryKKUS5S/qJ3q2YUxR7JsgMiUirE6Ac2F
nNXVfJ8HJ4B+/IAzTQSzVY80GoFnZf+LaNtRWESgrPIhO/8Ke5eUEYeZORIPSCY8
dIa8YGh8lv/3Tfl+0bhX0gv/+30KBRbrVphhxHV8UAJnbp05FC0V7z8CpwRuTnv3
tWPIqpr6dY5tsIAWu6u7dm5GzcZABB0ZWwhfm1NfC3ioC7wHQVOmMzOcJ5Ls0qxM
WlGw738Yw4OBWduiDmMUv8Tzq5C4ev61krWi9fwbrq8HGRwAaCI03MHm700Ko3ZG
dZNsWG7+HYpAHYzNdg==
-----END CERTIFICATE-----
"""


class TlsMaterialTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name) / ".ft"
        self._saved = {
            "config.CONFIG_DIR": config.CONFIG_DIR,
            "config.TLS_CERT_FILE": config.TLS_CERT_FILE,
            "config.TLS_KEY_FILE": config.TLS_KEY_FILE,
            "config.KNOWN_HOSTS_FILE": config.KNOWN_HOSTS_FILE,
            "tls.TLS_CERT_FILE": tls.TLS_CERT_FILE,
            "tls.TLS_KEY_FILE": tls.TLS_KEY_FILE,
        }
        config.CONFIG_DIR = base
        config.TLS_CERT_FILE = tls.TLS_CERT_FILE = base / "tls-cert.pem"
        config.TLS_KEY_FILE = tls.TLS_KEY_FILE = base / "tls-key.pem"
        config.KNOWN_HOSTS_FILE = base / "known-hosts.tsv"

    def tearDown(self) -> None:
        for name, value in self._saved.items():
            module, attribute = name.split(".")
            setattr(config if module == "config" else tls, attribute, value)
        self._tmp.cleanup()

    def test_material_is_generated_locally(self) -> None:
        cert_path, key_path = tls.ensure_tls_material()
        self.assertTrue(Path(cert_path).exists())
        self.assertEqual(stat.S_IMODE(Path(key_path).stat().st_mode), 0o600)
        self.assertNotIn("PRIVATE KEY", Path(cert_path).read_text(encoding="utf-8"))
        self.assertNotEqual(tls.server_fingerprint(), tls.LEGACY_CERT_FINGERPRINT)

    def test_material_is_stable_across_calls(self) -> None:
        first = tls.server_fingerprint()
        self.assertEqual(tls.server_fingerprint(), first)

    def test_legacy_shipped_certificate_is_replaced(self) -> None:
        self.assertEqual(tls.fingerprint_from_pem(LEGACY_CERT_PEM), tls.LEGACY_CERT_FINGERPRINT)
        config.TLS_CERT_FILE.parent.mkdir(parents=True, exist_ok=True)
        config.TLS_CERT_FILE.write_text(LEGACY_CERT_PEM, encoding="utf-8")
        config.TLS_KEY_FILE.write_text("stale", encoding="utf-8")
        tls.ensure_tls_material()
        self.assertNotEqual(tls.server_fingerprint(), tls.LEGACY_CERT_FINGERPRINT)

    def test_format_and_normalize_fingerprint(self) -> None:
        raw = "ab" * 32
        formatted = tls.format_fingerprint(raw)
        self.assertEqual(formatted.count(":"), 31)
        self.assertEqual(tls.normalize_fingerprint(formatted.upper()), raw)

    def test_mismatched_pair_is_regenerated(self) -> None:
        # A cert from one process next to the key of another, as two concurrent first
        # starts could produce; the pair must not be trusted just because both files exist.
        staging = Path(self._tmp.name) / "staging"
        staging.mkdir()
        other_cert, other_key = staging / "c.pem", staging / "k.pem"
        tls.generate_self_signed(other_cert, other_key)
        tls.ensure_tls_material()
        config.TLS_KEY_FILE.write_bytes(other_key.read_bytes())
        self.assertFalse(tls._pair_is_usable(config.TLS_CERT_FILE, config.TLS_KEY_FILE))
        tls.ensure_tls_material()
        self.assertTrue(tls._pair_is_usable(config.TLS_CERT_FILE, config.TLS_KEY_FILE))

    def test_truncated_key_is_regenerated(self) -> None:
        tls.ensure_tls_material()
        config.TLS_KEY_FILE.write_text("-----BEGIN PRIVATE KEY-----\ntruncated\n", encoding="utf-8")
        tls.ensure_tls_material()
        self.assertTrue(tls._pair_is_usable(config.TLS_CERT_FILE, config.TLS_KEY_FILE))

    def test_existing_key_permissions_are_tightened(self) -> None:
        tls.ensure_tls_material()
        config.TLS_KEY_FILE.chmod(0o644)
        tls.ensure_tls_material()
        self.assertEqual(stat.S_IMODE(config.TLS_KEY_FILE.stat().st_mode), 0o600)

    def test_concurrent_generation_yields_one_usable_pair(self) -> None:
        import threading

        errors: list[BaseException] = []
        barrier = threading.Barrier(6)

        def worker() -> None:
            try:
                barrier.wait(timeout=10)
                tls.ensure_tls_material()
            except BaseException as exc:  # pragma: no cover - failure detail
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(errors, [])
        self.assertTrue(tls._pair_is_usable(config.TLS_CERT_FILE, config.TLS_KEY_FILE))


class TlsPinningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name) / ".ft"
        self._saved = (
            config.CONFIG_DIR,
            config.TLS_CERT_FILE,
            config.TLS_KEY_FILE,
            config.KNOWN_HOSTS_FILE,
            tls.TLS_CERT_FILE,
            tls.TLS_KEY_FILE,
        )
        config.CONFIG_DIR = base
        config.TLS_CERT_FILE = tls.TLS_CERT_FILE = base / "tls-cert.pem"
        config.TLS_KEY_FILE = tls.TLS_KEY_FILE = base / "tls-key.pem"
        config.KNOWN_HOSTS_FILE = base / "known-hosts.tsv"

        self.root = Path(self._tmp.name) / "root"
        self.root.mkdir()
        (self.root / "a.txt").write_text("x", encoding="utf-8")
        self.fingerprint = tls.server_fingerprint()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        server = Server("127.0.0.1", self.port, "tok", use_tls=True, root=self.root)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)

    def tearDown(self) -> None:
        (
            config.CONFIG_DIR,
            config.TLS_CERT_FILE,
            config.TLS_KEY_FILE,
            config.KNOWN_HOSTS_FILE,
            tls.TLS_CERT_FILE,
            tls.TLS_KEY_FILE,
        ) = self._saved
        self._tmp.cleanup()

    def _config(self, **kwargs) -> ClientConfig:
        return ClientConfig("127.0.0.1", self.port, "tok", True, **kwargs)

    def test_trust_on_first_use_pins_certificate(self) -> None:
        self.assertTrue(remote_list(self._config(), "."))
        self.assertEqual(config.known_host_fingerprint("127.0.0.1", self.port), self.fingerprint)
        self.assertTrue(remote_list(self._config(), "."))

    def test_explicit_fingerprint_mismatch_is_rejected(self) -> None:
        with self.assertRaises(FingerprintMismatch):
            remote_list(self._config(fingerprint="00" * 32), ".")

    def test_pinned_mismatch_is_rejected(self) -> None:
        config.save_known_host("127.0.0.1", self.port, "11" * 32)
        with self.assertRaises(FingerprintMismatch):
            remote_list(self._config(), ".")
        self.assertTrue(config.forget_known_host("127.0.0.1", self.port))
        self.assertTrue(remote_list(self._config(), "."))

    def test_unknown_certificate_rejected_without_tofu(self) -> None:
        with self.assertRaises(ClientError):
            remote_list(self._config(trust_on_first_use=False), ".")

    def test_matching_explicit_fingerprint_is_accepted(self) -> None:
        formatted = tls.format_fingerprint(self.fingerprint).upper()
        self.assertTrue(remote_list(self._config(fingerprint=formatted), "."))


if __name__ == "__main__":
    unittest.main()
