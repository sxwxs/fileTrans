from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
from pathlib import Path

LENGTH_STRUCT = struct.Struct(">Q")
CHUNK_SIZE = 1024 * 1024


class ProtocolError(RuntimeError):
    """Raised when the peer sends invalid protocol data."""


def _read_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    remaining = size
    while remaining:
        part = sock.recv(remaining)
        if not part:
            raise EOFError("connection closed")
        chunks.extend(part)
        remaining -= len(part)
    return bytes(chunks)


def send_message(sock: socket.socket, payload: dict) -> None:
    data = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sock.sendall(LENGTH_STRUCT.pack(len(data)))
    sock.sendall(data)


def recv_message(sock: socket.socket) -> dict:
    size = LENGTH_STRUCT.unpack(_read_exact(sock, LENGTH_STRUCT.size))[0]
    data = _read_exact(sock, size)
    try:
        payload = json.loads(data.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise ProtocolError("invalid json payload") from exc
    if not isinstance(payload, dict):
        raise ProtocolError("payload must be a json object")
    return payload


def sha256_file(path: Path, offset: int = 0, length: int | None = None) -> str:
    hasher = hashlib.sha256()
    file_size = path.stat().st_size
    remaining = file_size - offset if length is None else length
    with path.open("rb") as handle:
        handle.seek(offset)
        while remaining > 0:
            chunk = handle.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                break
            hasher.update(chunk)
            remaining -= len(chunk)
    return hasher.hexdigest()


def sha256_fd(fd: int, offset: int = 0, length: int | None = None) -> str:
    hasher = hashlib.sha256()
    file_size = os.fstat(fd).st_size
    remaining = file_size - offset if length is None else length
    cursor = offset
    while remaining > 0:
        chunk = os.pread(fd, min(CHUNK_SIZE, remaining), cursor)
        if not chunk:
            break
        hasher.update(chunk)
        cursor += len(chunk)
        remaining -= len(chunk)
    return hasher.hexdigest()


def send_file_range(sock: socket.socket, fd: int, offset: int, length: int) -> None:
    remaining = length
    cursor = offset
    while remaining > 0:
        chunk = os.pread(fd, min(CHUNK_SIZE, remaining), cursor)
        if not chunk:
            raise EOFError("unexpected end of file while reading")
        sock.sendall(chunk)
        cursor += len(chunk)
        remaining -= len(chunk)


def recv_into_fd(sock: socket.socket, fd: int, offset: int, length: int, on_chunk=None) -> None:
    remaining = length
    cursor = offset
    while remaining > 0:
        chunk = sock.recv(min(CHUNK_SIZE, remaining))
        if not chunk:
            raise EOFError("connection closed while receiving bytes")
        os.pwrite(fd, chunk, cursor)
        cursor += len(chunk)
        remaining -= len(chunk)
        if on_chunk is not None:
            on_chunk(len(chunk))

