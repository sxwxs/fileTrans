from __future__ import annotations

import hmac
import os
import socket
import ssl
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .config import known_host_fingerprint, pin_known_host
from .protocol import (
    MAX_BLOCK_COUNT,
    MAX_BLOCK_SIZE,
    MAX_WORKERS,
    MIN_BLOCK_SIZE,
    recv_into_fd,
    recv_message,
    send_file_range,
    send_message,
    sha256_fd,
)
from .tls import create_client_context, fingerprint_from_der, format_fingerprint, normalize_fingerprint
from .transfer import ProgressReporter, TransferState


class ClientError(RuntimeError):
    """Raised when a remote operation fails."""


class FingerprintMismatch(ClientError):
    """Raised when the server certificate does not match the pinned fingerprint."""


@dataclass
class ClientConfig:
    host: str
    port: int
    token: str
    use_tls: bool
    fingerprint: str | None = None
    trust_on_first_use: bool = True


def _verify_fingerprint(config: ClientConfig, sock: ssl.SSLSocket) -> None:
    der = sock.getpeercert(binary_form=True)
    if not der:
        raise ClientError("server did not present a TLS certificate")
    actual = fingerprint_from_der(der)
    expected = normalize_fingerprint(config.fingerprint) if config.fingerprint else None
    if expected is None:
        expected = known_host_fingerprint(config.host, config.port)
    if expected is None:
        if not config.trust_on_first_use:
            raise ClientError(
                f"unknown server certificate {format_fingerprint(actual)}; "
                f"pin it with --fingerprint or allow trust on first use"
            )
        # Compare-and-set: a concurrent first connection may have pinned a different
        # certificate in the meantime, and the loser must not send the token to a
        # certificate that is not the one now trusted.
        try:
            winner = pin_known_host(config.host, config.port, actual)
        except RuntimeError as exc:
            # Only reachable where no interprocess lock exists; pinning there would be a
            # promise the config layer cannot keep.
            raise ClientError(f"{exc}: {format_fingerprint(actual)}") from exc
        if not _constant_time_equal(actual, winner):
            raise FingerprintMismatch(
                f"TLS certificate mismatch for {config.host}:{config.port}\n"
                f"  expected {format_fingerprint(winner)} (pinned by a concurrent connection)\n"
                f"  received {format_fingerprint(actual)}\n"
                f"Two different certificates answered at the same time; retry, and if the "
                f"mismatch persists remove the entry from ~/.ft/known-hosts.tsv."
            )
        print(
            f"pinned new server certificate for {config.host}:{config.port}: {format_fingerprint(actual)}",
            file=sys.stderr,
        )
        return
    if not _constant_time_equal(actual, expected):
        raise FingerprintMismatch(
            f"TLS certificate mismatch for {config.host}:{config.port}\n"
            f"  expected {format_fingerprint(expected)}\n"
            f"  received {format_fingerprint(actual)}\n"
            f"Someone may be intercepting the connection. If the server certificate was "
            f"regenerated on purpose, remove the entry from ~/.ft/known-hosts.tsv and retry."
        )


def _constant_time_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left, right)


def _connect(config: ClientConfig) -> socket.socket:
    raw = socket.create_connection((config.host, config.port))
    if config.use_tls:
        try:
            raw = create_client_context().wrap_socket(raw, server_hostname=config.host)
            _verify_fingerprint(config, raw)
        except BaseException:
            raw.close()
            raise
    send_message(raw, {"action": "auth", "token": config.token})
    response = recv_message(raw)
    if not response.get("ok"):
        raw.close()
        raise ClientError(response.get("error", "authentication failed"))
    return raw


def _expect_ok(sock: socket.socket) -> dict:
    response = recv_message(sock)
    if not response.get("ok"):
        raise ClientError(response.get("error", "remote error"))
    return response


def remote_stat(config: ClientConfig, remote_path: str) -> dict:
    with _connect(config) as sock:
        send_message(sock, {"action": "stat", "path": remote_path})
        return _expect_ok(sock)


def remote_list(config: ClientConfig, remote_path: str) -> list[dict]:
    with _connect(config) as sock:
        send_message(sock, {"action": "list", "path": remote_path})
        return _expect_ok(sock)["entries"]


def remote_hash(config: ClientConfig, remote_path: str, offset: int = 0, length: int | None = None) -> dict:
    with _connect(config) as sock:
        send_message(sock, {"action": "hash", "path": remote_path, "offset": offset, "length": length})
        return _expect_ok(sock)


class RemoteHasher:
    def __init__(self, config: ClientConfig, remote_path: str):
        self.config = config
        self.remote_path = remote_path
        self.sock: socket.socket | None = None

    def __enter__(self) -> "RemoteHasher":
        self.sock = _connect(self.config)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def digest(self, offset: int, length: int) -> str:
        if self.sock is None:
            raise RuntimeError("hasher not connected")
        send_message(self.sock, {"action": "hash", "path": self.remote_path, "offset": offset, "length": length})
        return _expect_ok(self.sock)["sha256"]


def _start_snapshot_publisher(snapshot_func, snapshot_hook):
    if snapshot_hook is None:
        return None, None
    stop_event = threading.Event()

    def publish_loop() -> None:
        while not stop_event.wait(1):
            snapshot_hook(snapshot_func())

    thread = threading.Thread(target=publish_loop, name="ft-web-snapshot", daemon=True)
    thread.start()
    return stop_event, thread


def _check_transfer_parameters(workers: int, block_size: int, file_size: int | None = None) -> None:
    """Bound the parameters locally, with the same limit the server enforces.

    The worker count sizes per-worker lists in the meta file and spawns one thread each,
    so an unbounded value exhausts this process before any request is sent — the server
    limit cannot protect a caller from its own arguments.
    """
    if workers < 1 or workers > MAX_WORKERS:
        raise ClientError(f"worker count must be between 1 and {MAX_WORKERS}: {workers}")
    if block_size < 1:
        raise ClientError(f"block size must be positive: {block_size}")
    # Matching the server's window exactly, so a transfer that starts here is never
    # rejected halfway through by the peer.
    if block_size < MIN_BLOCK_SIZE:
        raise ClientError(f"block size must be at least {MIN_BLOCK_SIZE} bytes: {block_size}")
    if block_size > MAX_BLOCK_SIZE:
        raise ClientError(f"block size must be at most {MAX_BLOCK_SIZE} bytes: {block_size}")
    if file_size is not None:
        # The size comes from the peer and the block size from the caller, so the block
        # count is neither party's alone; MetaInfo.create() allocates a list and a
        # bytearray entry per block before anything is downloaded.
        blocks = -(-file_size // block_size) if file_size else 0
        if blocks > MAX_BLOCK_COUNT:
            raise ClientError(
                f"transfer needs {blocks} blocks (maximum {MAX_BLOCK_COUNT}); use a larger block size"
            )


def client_get(
    config: ClientConfig,
    remote_path: str,
    local_target: str | Path | None = None,
    *,
    workers: int,
    block_size: int,
    reporter: bool = True,
    snapshot_hook=None,
) -> dict:
    info = remote_stat(config, remote_path)
    if info.get("is_dir"):
        raise ClientError(f"remote path is a directory: {remote_path}")
    _check_transfer_parameters(workers, block_size, file_size=info["size"])
    target = Path(local_target).expanduser() if local_target else Path(Path(remote_path).name)
    if target.is_dir():
        target = target / Path(remote_path).name
    with RemoteHasher(config, remote_path) as hasher:
        state = TransferState.prepare(target, info["size"], workers, block_size, remote_hash=hasher.digest)
    if state.is_complete():
        state.close(remove_meta=True)
        return {"status": "skipped", "target": str(target), "size": info["size"]}

    error_box: list[BaseException] = []
    stop_event = threading.Event()
    progress = ProgressReporter(state.snapshot) if reporter else None
    if progress:
        progress.start()
    if snapshot_hook is not None:
        snapshot_hook(state.snapshot())
    publisher_stop, publisher_thread = _start_snapshot_publisher(state.snapshot, snapshot_hook)

    def worker_loop(worker_id: int) -> None:
        try:
            with _connect(config) as sock:
                while not stop_event.is_set():
                    task = state.assign(worker_id)
                    if task is None:
                        return
                    send_message(
                        sock,
                        {
                            "action": "read",
                            "path": remote_path,
                            "offset": task.offset + task.resume_from,
                            "length": task.remaining,
                        },
                    )
                    header = _expect_ok(sock)
                    # The server chose neither the offset nor the length; it is only
                    # echoing back what we asked for. A shorter value would have the
                    # block marked done with bytes missing, a negative one with nothing
                    # written at all, and a longer one would overwrite the neighbouring
                    # blocks and grow the file past its real size -- all of which end as
                    # a reported success with a corrupt result, because the meta file is
                    # deleted once every block claims to be done.
                    announced = int(header["length"])
                    if announced != task.remaining:
                        raise ClientError(
                            f"server announced {announced} bytes for a {task.remaining} byte "
                            f"request at offset {task.offset + task.resume_from} of {remote_path}"
                        )
                    recv_into_fd(
                        sock,
                        state.file_fd,
                        task.offset + task.resume_from,
                        announced,
                        on_chunk=lambda chunk: state.advance(worker_id, chunk),
                    )
                    state.complete(worker_id)
                    if snapshot_hook is not None:
                        snapshot_hook(state.snapshot())
        except BaseException as exc:
            stop_event.set()
            error_box.append(exc)

    threads = [threading.Thread(target=worker_loop, args=(worker_id,), daemon=True) for worker_id in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if publisher_stop is not None and publisher_thread is not None:
        publisher_stop.set()
        publisher_thread.join(timeout=2)
    if progress:
        progress.stop()
    if error_box:
        state.close(remove_meta=False)
        raise ClientError(str(error_box[0])) from error_box[0]
    if not state.is_complete():
        # Workers can only exit when nothing is schedulable, which must mean the file is
        # whole; verify it instead of trusting it, and keep the meta file so a retry
        # resumes rather than reporting a success that never happened.
        state.close(remove_meta=False)
        raise ClientError(f"transfer finished with incomplete blocks: {target}")
    state.close(remove_meta=True)
    result = {"status": "ok", "target": str(target), "size": info["size"]}
    if snapshot_hook is not None:
        snapshot_hook({**state.snapshot(), **result, "finished": True})
    return result


def client_put(
    config: ClientConfig,
    local_source: str | Path,
    remote_target: str | None,
    *,
    workers: int,
    block_size: int,
    reporter: bool = True,
    snapshot_hook=None,
) -> dict:
    source = Path(local_source).expanduser()
    if not source.is_file():
        raise ClientError(f"local file not found: {source}")
    file_size = source.stat().st_size
    _check_transfer_parameters(workers, block_size, file_size=file_size)
    target = remote_target or source.name
    with _connect(config) as sock:
        send_message(
            sock,
            {
                "action": "upload_prepare",
                "target": target,
                "file_size": file_size,
                "block_size": block_size,
                "workers": workers,
            },
        )
        response = _expect_ok(sock)
        if response.get("need_hashes"):
            hashes = []
            fd = os.open(source, os.O_RDONLY)
            try:
                for item in response["need_hashes"]:
                    hashes.append({"offset": item["offset"], "length": item["length"], "sha256": sha256_fd(fd, item["offset"], item["length"])})
            finally:
                os.close(fd)
            send_message(sock, {"action": "upload_hashes", "session": response["session"], "hashes": hashes})
            response = _expect_ok(sock)
        session = response["session"]
        progress_state = dict(response)
        progress_state["file_size"] = file_size

    error_box: list[BaseException] = []
    stop_event = threading.Event()
    progress_lock = threading.Lock()

    def snapshot() -> dict:
        with progress_lock:
            return dict(progress_state)

    progress = ProgressReporter(snapshot) if reporter else None
    if progress:
        progress.start()
    if snapshot_hook is not None:
        snapshot_hook(snapshot())
    publisher_stop, publisher_thread = _start_snapshot_publisher(snapshot, snapshot_hook)

    def worker_loop(worker_id: int) -> None:
        fd = os.open(source, os.O_RDONLY)
        try:
            with _connect(config) as sock:
                send_message(sock, {"action": "upload_worker", "session": session, "worker_id": worker_id})
                while not stop_event.is_set():
                    command = recv_message(sock)
                    if not command.get("ok"):
                        raise ClientError(command.get("error", "upload worker failed"))
                    if command["cmd"] == "done":
                        return
                    offset = command["offset"]
                    total_length = command["length"]
                    resume = command["resume"]
                    send_message(sock, {"action": "chunk", "length": total_length - resume})
                    send_file_range(sock, fd, offset + resume, total_length - resume)
                    ack = _expect_ok(sock)
                    with progress_lock:
                        progress_state.update(ack)
                        progress_state["file_size"] = file_size
                    if snapshot_hook is not None:
                        snapshot_hook(snapshot())
        except BaseException as exc:
            stop_event.set()
            error_box.append(exc)
        finally:
            os.close(fd)

    threads = [threading.Thread(target=worker_loop, args=(worker_id,), daemon=True) for worker_id in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if publisher_stop is not None and publisher_thread is not None:
        publisher_stop.set()
        publisher_thread.join(timeout=2)
    if progress:
        progress.stop()
    if error_box:
        raise ClientError(str(error_box[0])) from error_box[0]
    # Each worker stops when the server has nothing left to hand out, which is also true
    # while its peers are still transferring, so completeness is confirmed once here
    # rather than inferred from a worker exiting.
    with _connect(config) as sock:
        send_message(sock, {"action": "upload_status", "session": session})
        status = _expect_ok(sock)
    if not status.get("complete", True):
        raise ClientError(
            f"upload finished with {status.get('pending_blocks', '?')} block(s) still "
            f"missing on the server: {target}; retry to resume"
        )
    result = {"status": "ok", "target": target, "size": file_size}
    if snapshot_hook is not None:
        snapshot_hook({**snapshot(), **result, "finished": True})
    return result
