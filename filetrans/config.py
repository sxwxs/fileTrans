from __future__ import annotations

import contextlib
import json
import os
import secrets
import stat
import tempfile
import threading
import time
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX platforms
    msvcrt = None  # type: ignore[assignment]

CONFIG_DIR = Path.home() / ".ft"
TOKEN_FILE = CONFIG_DIR / "token.txt"
TOKEN_BACKUP_FILE = CONFIG_DIR / "token.old.txt"
HOSTS_FILE = CONFIG_DIR / "hosts.tsv"
KNOWN_HOSTS_FILE = CONFIG_DIR / "known-hosts.tsv"
OPLOG_FILE = CONFIG_DIR / "operation.jl"
TLS_CERT_FILE = CONFIG_DIR / "tls-cert.pem"
TLS_KEY_FILE = CONFIG_DIR / "tls-key.pem"

TOKEN_BYTES = 24
LOCK_FILE = CONFIG_DIR / "config.lock"
LOCK_TIMEOUT = 30.0

# Threads of one process share the config files just as separate processes do, and on a
# platform where no interprocess lock is available this is still the guarantee that holds.
_thread_lock = threading.RLock()
# flock() is per open file description, not per thread, so a nested config_lock() would
# take the RLock without contention and then block forever on its own file lock. The
# depth counter makes reentry a no-op instead of a deadlock.
_lock_depth = threading.local()


def _lock_file_exclusive(fd: int) -> bool:
    """Take an exclusive interprocess lock on `fd`; False when the platform has none."""
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_EX)
        return True
    if msvcrt is not None:  # pragma: no cover - Windows only
        deadline = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                return True
            except OSError:
                if time.monotonic() >= deadline:
                    raise
    return False  # pragma: no cover - no interprocess locking available


def _unlock_file(fd: int) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN)
    elif msvcrt is not None:  # pragma: no cover - Windows only
        with contextlib.suppress(OSError):
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)


def interprocess_locking_available() -> bool:
    """True when config updates are serialized across processes, not only threads."""
    return fcntl is not None or msvcrt is not None


@contextlib.contextmanager
def config_lock():
    """Serialize read-modify-write cycles on the config files.

    Reentrant: a nested call inside the same thread reuses the lock already held, so
    helpers may call either the public functions or the `_locked` variants.

    `pin_known_host()` depends on this being a real mutual exclusion, so the lock is not
    silently skipped when `fcntl` is missing: threads are always serialized by
    `_thread_lock`, and processes by `flock` or, on Windows, `msvcrt.locking`. If neither
    exists, `interprocess_locking_available()` reports it and trust on first use refuses
    to pin rather than pretending the compare-and-set was atomic.
    """
    ensure_config_dir()
    with _thread_lock:
        depth = getattr(_lock_depth, "value", 0)
        if depth:
            # The file lock is already held by this thread further up the stack.
            _lock_depth.value = depth + 1
            try:
                yield
            finally:
                _lock_depth.value = depth
            return
        fd = os.open(CONFIG_DIR / LOCK_FILE.name, os.O_RDWR | os.O_CREAT, 0o600)
        locked = False
        try:
            locked = _lock_file_exclusive(fd)
            _lock_depth.value = 1
            yield
        finally:
            _lock_depth.value = 0
            if locked:
                _unlock_file(fd)
            os.close(fd)


def ensure_config_dir() -> Path:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        CONFIG_DIR.chmod(0o700)
    except OSError:
        pass
    return CONFIG_DIR


def _write_private(path: Path, content: str) -> None:
    ensure_config_dir()
    write_private_bytes(path, content.encode("utf-8"))


def write_private_bytes(path: Path, payload: bytes) -> None:
    """Publish a 0600 file atomically, so readers never observe a partial rewrite."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def harden_permissions(path: Path) -> bool:
    """Force 0600 on a credential file, e.g. one left over by an older release.

    Returns True when the mode actually had to be changed.
    """
    try:
        current = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return False
    if current == 0o600:
        return False
    try:
        path.chmod(0o600)
    except OSError:
        return False
    return True


def read_token() -> str | None:
    """Return the stored server token, or None when it has never been created."""
    if not TOKEN_FILE.exists():
        return None
    # Releases before 0.2 created this file with the process umask, so tighten it here
    # instead of only on the write path; an upgrade must not keep a world-readable token.
    harden_permissions(TOKEN_FILE)
    token = TOKEN_FILE.read_text(encoding="utf-8").strip()
    return token or None


def load_or_create_token(explicit: str | None = None) -> str:
    """Return the explicit token, the stored one, or generate and persist a new one."""
    if explicit:
        return explicit
    ensure_config_dir()
    token = read_token()
    if token:
        return token
    with config_lock():
        # Another process may have created the token while we waited for the lock;
        # generating a second one here would leave the running server unreachable.
        existing = read_token()
        if existing:
            return existing
        return _rotate_token_locked()


def rotate_token() -> str:
    """Generate a fresh random token, keeping the previous one as a backup."""
    with config_lock():
        return _rotate_token_locked()


def _rotate_token_locked() -> str:
    ensure_config_dir()
    previous = read_token()
    if previous:
        _write_private(TOKEN_BACKUP_FILE, f"{previous}\n")
    token = secrets.token_urlsafe(TOKEN_BYTES)
    _write_private(TOKEN_FILE, f"{token}\n")
    return token


def append_operation_log(entry: dict) -> None:
    ensure_config_dir()
    payload = dict(entry)
    payload.setdefault("logged_at", time.time())
    with OPLOG_FILE.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True))
        handle.write("\n")


def _tsv_field(value: object, *, name: str) -> str:
    """Normalize one TSV cell, refusing separators that would forge extra rows.

    Only `note` used to be sanitized, so a host or token containing a tab or newline
    could inject whole additional entries into hosts.tsv -- and, because the dedup key is
    the first two columns, silently defeat the replace-existing-entry logic as well.
    """
    text = str(value).strip()
    if any(char in text for char in "\t\r\n"):
        raise ValueError(f"{name} must not contain tabs or newlines: {text!r}")
    return text


def save_host_entry(host: str, port: int, token: str, note: str) -> None:
    host = _tsv_field(host, name="host")
    token = _tsv_field(token, name="token")
    # The note is free-form text, so collapse separators there instead of rejecting it.
    note = str(note).replace("\t", " ").replace("\r", " ").replace("\n", " ").strip()
    port_text = str(int(port))
    with config_lock():
        rows = []
        if HOSTS_FILE.exists():
            rows = [line.rstrip("\n") for line in HOSTS_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]
        entry = "\t".join([host, port_text, token, note])
        rows = [row for row in rows if row.split("\t")[:2] != [host, port_text]]
        rows.append(entry)
        _write_private(HOSTS_FILE, "\n".join(rows) + ("\n" if rows else ""))


def load_host_entries() -> list[dict[str, str]]:
    ensure_config_dir()
    if not HOSTS_FILE.exists():
        return []
    harden_permissions(HOSTS_FILE)
    entries: list[dict[str, str]] = []
    for line in HOSTS_FILE.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        host, port, token, note = (line.split("\t") + ["", "", "", ""])[:4]
        entries.append({"host": host, "port": port, "token": token, "note": note})
    return entries


def load_known_hosts() -> dict[str, str]:
    """Map of "host:port" to the pinned TLS certificate fingerprint."""
    if not KNOWN_HOSTS_FILE.exists():
        return {}
    harden_permissions(KNOWN_HOSTS_FILE)
    known: dict[str, str] = {}
    for line in KNOWN_HOSTS_FILE.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        host, port, fingerprint = parts[0], parts[1], parts[2]
        known[f"{host}:{port}"] = fingerprint.strip().lower()
    return known


def known_host_fingerprint(host: str, port: int) -> str | None:
    return load_known_hosts().get(f"{host}:{port}")


def save_known_host(host: str, port: int, fingerprint: str) -> None:
    with config_lock():
        _save_known_host_locked(host, port, fingerprint)


def _save_known_host_locked(host: str, port: int, fingerprint: str) -> None:
    host = _tsv_field(host, name="host")
    port_text = str(int(port))
    value = _tsv_field(fingerprint, name="fingerprint").lower()
    rows = []
    if KNOWN_HOSTS_FILE.exists():
        rows = [line for line in KNOWN_HOSTS_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]
    rows = [row for row in rows if row.split("\t")[:2] != [host, port_text]]
    rows.append("\t".join([host, port_text, value]))
    _write_private(KNOWN_HOSTS_FILE, "\n".join(rows) + "\n")


def pin_known_host(host: str, port: int, fingerprint: str) -> str:
    """Atomically pin `fingerprint` for host:port and return the fingerprint that won.

    Trust on first use is a compare-and-set, not a blind write: if another connection
    pinned a certificate while this one was still handshaking, its value is kept and
    returned, so the caller can notice that it is talking to a different certificate
    than the one now trusted instead of both sides overwriting each other.
    """
    if not interprocess_locking_available():  # pragma: no cover - no such platform in CI
        raise RuntimeError(
            "cannot pin a certificate safely: this platform provides no interprocess "
            "file locking, so the first-use compare-and-set cannot be made atomic; "
            "pin the fingerprint explicitly with --fingerprint instead"
        )
    with config_lock():
        existing = load_known_hosts().get(f"{host}:{port}")
        if existing:
            return existing
        value = fingerprint.strip().lower()
        _save_known_host_locked(host, port, value)
        return value


def forget_known_host(host: str, port: int) -> bool:
    with config_lock():
        if not KNOWN_HOSTS_FILE.exists():
            return False
        rows = [line for line in KNOWN_HOSTS_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]
        kept = [row for row in rows if row.split("\t")[:2] != [host, str(port)]]
        if len(kept) == len(rows):
            return False
        _write_private(KNOWN_HOSTS_FILE, "\n".join(kept) + ("\n" if kept else ""))
        return True
