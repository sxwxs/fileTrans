"""TLS material handling.

The server owns a self-signed certificate that is generated locally on first use and
stored in the config directory; nothing secret is ever shipped inside this package.

Because the certificate is self-signed there is no CA to validate it against, so clients
pin the server certificate fingerprint on first contact (trust on first use) and refuse to
connect when it changes afterwards.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import ssl
import subprocess
import tempfile
from pathlib import Path

from .config import TLS_CERT_FILE, TLS_KEY_FILE, ensure_config_dir

CERT_DAYS = 3650
CERT_COMMON_NAME = "filetrans"

# Fingerprint of the certificate that older releases shipped hard-coded in this module.
# Its private key was public, so any file still containing it is replaced automatically.
LEGACY_CERT_FINGERPRINT = "e727c449e2dac03cc186b6b7713324aee5b71bc0475d208b1f8237f1f425957b"


class TLSError(RuntimeError):
    """Raised when TLS material cannot be created or verified."""


def fingerprint_from_der(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def fingerprint_from_pem(pem: str) -> str:
    return fingerprint_from_der(ssl.PEM_cert_to_DER_cert(pem))


def format_fingerprint(fingerprint: str) -> str:
    """Render a hex fingerprint in the usual colon separated form."""
    raw = normalize_fingerprint(fingerprint)
    return ":".join(raw[index : index + 2] for index in range(0, len(raw), 2))


def normalize_fingerprint(fingerprint: str) -> str:
    return fingerprint.strip().lower().replace(":", "").replace(" ", "")


def _generate_with_cryptography(cert_path: Path, key_path: Path) -> bool:
    try:
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except ImportError:
        return False

    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CERT_COMMON_NAME)])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=CERT_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(CERT_COMMON_NAME), x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    _write_private_bytes(
        key_path,
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return True


def _generate_with_openssl(cert_path: Path, key_path: Path) -> bool:
    openssl = shutil.which("openssl")
    if openssl is None:
        return False
    with tempfile.TemporaryDirectory() as tmp:
        tmp_cert = Path(tmp) / "cert.pem"
        tmp_key = Path(tmp) / "key.pem"
        command = [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:3072",
            "-nodes",
            "-days",
            str(CERT_DAYS),
            "-subj",
            f"/CN={CERT_COMMON_NAME}",
            "-addext",
            f"subjectAltName=DNS:{CERT_COMMON_NAME},DNS:localhost",
            "-keyout",
            str(tmp_key),
            "-out",
            str(tmp_cert),
        ]
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode != 0:
            raise TLSError(f"openssl failed to create a certificate: {result.stderr.strip()}")
        _write_private_bytes(key_path, tmp_key.read_bytes())
        cert_path.write_bytes(tmp_cert.read_bytes())
    return True


def _write_private_bytes(path: Path, payload: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb", closefd=True) as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        path.chmod(0o600)
    except OSError:
        pass


def generate_self_signed(cert_path: Path, key_path: Path) -> None:
    if _generate_with_cryptography(cert_path, key_path):
        return
    if _generate_with_openssl(cert_path, key_path):
        return
    raise TLSError(
        "cannot create a TLS certificate: install the `cryptography` package or the "
        "`openssl` command line tool, or run with -n to disable TLS"
    )


def _needs_regeneration() -> bool:
    if not TLS_CERT_FILE.exists() or not TLS_KEY_FILE.exists():
        return True
    try:
        fingerprint = fingerprint_from_pem(TLS_CERT_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return True
    return fingerprint == LEGACY_CERT_FINGERPRINT


def ensure_tls_material() -> tuple[str, str]:
    """Return paths to the local certificate and key, creating them when needed."""
    ensure_config_dir()
    if _needs_regeneration():
        generate_self_signed(TLS_CERT_FILE, TLS_KEY_FILE)
    return str(TLS_CERT_FILE), str(TLS_KEY_FILE)


def server_fingerprint() -> str:
    cert_path, _ = ensure_tls_material()
    return fingerprint_from_pem(Path(cert_path).read_text(encoding="utf-8"))


def create_server_context() -> ssl.SSLContext:
    cert_path, key_path = ensure_tls_material()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return context


def create_client_context() -> ssl.SSLContext:
    """Context for self-signed peers; the caller must pin the certificate fingerprint."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context
