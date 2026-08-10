from __future__ import annotations

import hashlib
import json
import os
import socket
import struct

LENGTH_STRUCT = struct.Struct(">Q")
CHUNK_SIZE = 1024 * 1024
MAX_MESSAGE_SIZE = 16 * 1024 * 1024

# Transfer parameters bound allocations on both ends (per-worker lists and one thread per
# worker on the client, session state on the server), so they live with the protocol
# rather than in one peer: a client that stays inside them can never be rejected by a
# server that enforces them.
MAX_WORKERS = 64
MIN_BLOCK_SIZE = 64 * 1024
# The meta header stores the block size in a 32-bit field and the file size in a 64-bit
# one (see meta.HEADER_STRUCT), so anything wider cannot be persisted. Rejecting it up
# front matters because TransferState has already opened and truncated the target by the
# time struct.pack() would notice.
MAX_BLOCK_SIZE = 2**32 - 1
MAX_FILE_SIZE = 2**64 - 1
# Worst-case JSON for one entry of the hash exchange, which is the largest per-block
# payload the protocol carries:
#   {"offset": <20>, "length": <20>, "sha256": "<64 hex>"},
# plus separators and quoting. The block ceiling is derived from it so that a transfer
# the server accepts can never produce a response the client rejects as too large.
HASH_ENTRY_MAX_BYTES = 160
MAX_BLOCK_COUNT = MAX_MESSAGE_SIZE // HASH_ENTRY_MAX_BYTES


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
    if size > MAX_MESSAGE_SIZE:
        raise ProtocolError(f"message too large: {size} bytes")
    data = _read_exact(sock, size)
    try:
        payload = json.loads(data.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise ProtocolError("invalid json payload") from exc
    if not isinstance(payload, dict):
        raise ProtocolError("payload must be a json object")
    return payload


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
    # A negative length would otherwise skip the loop and look like a completed transfer
    # to the caller, which then marks the range as done without a single byte written.
    if length < 0:
        raise ProtocolError(f"negative receive length: {length}")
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

