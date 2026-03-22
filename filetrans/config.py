from __future__ import annotations

import json
import secrets
import time
from pathlib import Path

CONFIG_DIR = Path.home() / ".ft"
TOKEN_FILE = CONFIG_DIR / "token.txt"
HOSTS_FILE = CONFIG_DIR / "hosts.tsv"
OPLOG_FILE = CONFIG_DIR / "operaton.jl"
TLS_CERT_FILE = CONFIG_DIR / "tls-cert.pem"
TLS_KEY_FILE = CONFIG_DIR / "tls-key.pem"


def ensure_config_dir() -> Path:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    return CONFIG_DIR


def load_or_create_token(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    ensure_config_dir()
    if TOKEN_FILE.exists():
        token = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if token:
            return token
    token = secrets.token_urlsafe(24)
    TOKEN_FILE.write_text(f"{token}\n", encoding="utf-8")
    return token


def append_operation_log(entry: dict) -> None:
    ensure_config_dir()
    payload = dict(entry)
    payload.setdefault("logged_at", time.time())
    with OPLOG_FILE.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True))
        handle.write("\n")


def save_host_entry(host: str, port: int, token: str, note: str) -> None:
    ensure_config_dir()
    rows = []
    if HOSTS_FILE.exists():
        rows = [line.rstrip("\n") for line in HOSTS_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]
    entry = "\t".join([host, str(port), token, note.replace("\t", " ").strip()])
    if entry not in rows:
        rows.append(entry)
    HOSTS_FILE.write_text("\n".join(rows) + ("\n" if rows else ""), encoding="utf-8")


def load_host_entries() -> list[dict[str, str]]:
    ensure_config_dir()
    if not HOSTS_FILE.exists():
        return []
    entries: list[dict[str, str]] = []
    for line in HOSTS_FILE.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        host, port, token, note = (line.split("\t") + ["", "", "", ""])[:4]
        entries.append({"host": host, "port": port, "token": token, "note": note})
    return entries

