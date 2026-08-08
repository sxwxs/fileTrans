from __future__ import annotations

import contextlib
import hmac
import os
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .meta import STATUS_DONE, meta_path_for
from .protocol import (
    MAX_BLOCK_COUNT,
    MAX_BLOCK_SIZE,
    MAX_FILE_SIZE,
    MAX_MESSAGE_SIZE,
    MAX_WORKERS,
    MIN_BLOCK_SIZE,
    ProtocolError,
    recv_into_fd,
    recv_message,
    send_file_range,
    send_message,
    sha256_fd,
)
from .tls import create_server_context
from .transfer import TransferState

SESSION_TTL = 3600.0
SESSION_SWEEP_INTERVAL = 60.0

# Upload parameters come from an authenticated but otherwise untrusted client and drive
# allocations on this side, so they are bounded rather than merely checked for positivity.
# The values themselves are defined next to the protocol; see filetrans/protocol.py.
__all__ = ["MAX_WORKERS", "MIN_BLOCK_SIZE", "MAX_BLOCK_SIZE", "MAX_BLOCK_COUNT", "Server", "ServerError"]


class ServerError(RuntimeError):
    """Raised when a request cannot be served; reported back to the client."""


class UploadSession:
    def __init__(self, session_id: str, state: TransferState):
        self.session_id = session_id
        self.state = state
        self.touched_at = time.time()
        self.active_workers = 0
        self.active_worker_ids: set[int] = set()
        self.lock = threading.Lock()

    def touch(self) -> None:
        self.touched_at = time.time()

    def attach(self, worker_id: int | None = None) -> None:
        """Mark the session busy. Callers must hold Server.sessions_lock.

        A worker id may only be claimed by one live connection at a time: assign() hands
        the same mutable task to every caller using the same id, so two connections would
        write the same range and one could complete the block — closing the session and
        its descriptor — while the other is still inside recv_into_fd(). Reconnecting with
        the same id after a detach stays allowed, which is what a retry does.
        """
        with self.lock:
            if worker_id is not None:
                if worker_id in self.active_worker_ids:
                    raise ServerError(f"worker {worker_id} is already active on this session")
                self.active_worker_ids.add(worker_id)
            self.active_workers += 1
            self.touched_at = time.time()

    def detach(self, worker_id: int | None = None) -> None:
        with self.lock:
            if worker_id is not None:
                self.active_worker_ids.discard(worker_id)
            self.active_workers -= 1
            self.touched_at = time.time()

    @contextlib.contextmanager
    def worker_active(self, worker_id: int | None = None):
        """Mark the session busy so the sweeper cannot close the file descriptor in use."""
        self.attach(worker_id)
        try:
            yield
        finally:
            self.detach(worker_id)

    def is_idle(self, cutoff: float) -> bool:
        with self.lock:
            return self.active_workers == 0 and self.touched_at < cutoff

    def summary(self) -> dict:
        snap = self.state.snapshot()
        return {
            "session": self.session_id,
            **snap,
        }


@dataclass
class PendingUpload:
    session_id: str
    target: Path
    file_size: int
    workers: int
    block_size: int
    existing_size: int
    created_at: float = field(default_factory=time.time)


class Server:
    def __init__(self, host: str, port: int, token: str, use_tls: bool, root: Path | None = None):
        self.host = host
        self.port = port
        self.token = token
        self.use_tls = use_tls
        self.root = Path(root).expanduser().resolve() if root is not None else None
        self.sessions: dict[str, UploadSession] = {}
        self.pending_uploads: dict[str, PendingUpload] = {}
        # A finished session is remembered for a while after it is closed: its workers
        # connect independently, so a small upload can be complete before the last of
        # them has even attached, and those late arrivals must be told "done" rather than
        # "unknown upload session".
        self.completed_sessions: dict[str, float] = {}
        self.sessions_lock = threading.Lock()

    def resolve(self, raw_path: str | None, *, default: str = ".") -> Path:
        """Resolve a client supplied path, refusing to escape the configured root."""
        candidate = Path(raw_path or default).expanduser()
        if self.root is None:
            return candidate
        if candidate.is_absolute():
            resolved = candidate.resolve()
        else:
            resolved = (self.root / candidate).resolve()
        if resolved != self.root and self.root not in resolved.parents:
            raise ServerError(f"path outside of served root: {raw_path}")
        return resolved

    def _sweep_once(self, cutoff: float) -> list[str]:
        """Close and forget sessions idle since before `cutoff`; returns the dropped ids.

        Sessions with a worker attached are never swept: closing their file descriptor
        while recv_into_fd() is still writing would corrupt the upload, and a single block
        can legitimately take longer than the TTL.
        """
        with self.sessions_lock:
            stale = [key for key, session in list(self.sessions.items()) if session.is_idle(cutoff)]
            dropped = [self.sessions.pop(key) for key in stale]
            for key, pending in list(self.pending_uploads.items()):
                if pending.created_at < cutoff:
                    self.pending_uploads.pop(key, None)
            for key, finished_at in list(self.completed_sessions.items()):
                if finished_at < cutoff:
                    self.completed_sessions.pop(key, None)
        for session in dropped:
            session.state.close(remove_meta=False)
        return stale

    def _sweep_sessions(self) -> None:
        while True:
            time.sleep(SESSION_SWEEP_INTERVAL)
            self._sweep_once(time.time() - SESSION_TTL)

    def serve_forever(self) -> None:
        context = create_server_context() if self.use_tls else None
        threading.Thread(target=self._sweep_sessions, name="ft-session-sweeper", daemon=True).start()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self.host, self.port))
            listener.listen()
            root_text = str(self.root) if self.root is not None else "unrestricted"
            print(
                f"filetrans server listening on {self.host}:{self.port} "
                f"tls={'on' if self.use_tls else 'off'} root={root_text}"
            )
            while True:
                conn, _addr = listener.accept()
                thread = threading.Thread(target=self._handle, args=(conn, context), daemon=True)
                thread.start()

    def _handle(self, conn: socket.socket, context) -> None:
        with conn:
            try:
                sock = context.wrap_socket(conn, server_side=True) if context is not None else conn
                with sock:
                    auth = recv_message(sock)
                    token = auth.get("token")
                    valid = isinstance(token, str) and hmac.compare_digest(token, self.token)
                    if auth.get("action") != "auth" or not valid:
                        send_message(sock, {"ok": False, "error": "auth failed"})
                        return
                    send_message(sock, {"ok": True})
                    while True:
                        try:
                            request = recv_message(sock)
                        except EOFError:
                            return
                        except ProtocolError as exc:
                            # Framing may be desynchronised now, so report the problem and
                            # hang up instead of leaving the client waiting for a reply.
                            send_message(sock, {"ok": False, "error": f"protocol error: {exc}"})
                            return
                        action = request.get("action")
                        try:
                            if action == "stat":
                                self._stat(sock, request)
                            elif action == "list":
                                self._list(sock, request)
                            elif action == "hash":
                                self._hash(sock, request)
                            elif action == "read":
                                self._read(sock, request)
                            elif action == "upload_prepare":
                                self._upload_prepare(sock, request)
                            elif action == "upload_hashes":
                                self._upload_hashes(sock, request)
                            elif action == "upload_worker":
                                self._upload_worker(sock, request)
                                return
                            elif action == "upload_status":
                                self._upload_status(sock, request)
                            else:
                                send_message(sock, {"ok": False, "error": f"unknown action: {action}"})
                        except (OSError, ProtocolError, EOFError):
                            raise
                        except Exception as exc:
                            send_message(sock, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})
            except (OSError, ProtocolError, EOFError):
                return

    def _stat(self, sock: socket.socket, request: dict) -> None:
        path = self.resolve(request.get("path"))
        if not path.exists():
            send_message(sock, {"ok": False, "error": f"path not found: {path}"})
            return
        send_message(
            sock,
            {
                "ok": True,
                "path": str(path),
                "size": path.stat().st_size,
                "mtime": path.stat().st_mtime,
                "is_dir": path.is_dir(),
            },
        )

    def _list(self, sock: socket.socket, request: dict) -> None:
        path = self.resolve(request.get("path"))
        if not path.exists() or not path.is_dir():
            send_message(sock, {"ok": False, "error": f"directory not found: {path}"})
            return
        entries = []
        for entry in sorted(path.iterdir(), key=lambda item: item.name):
            stat = entry.stat()
            entries.append(
                {
                    "name": entry.name,
                    "path": str(entry),
                    "size": stat.st_size,
                    "mtime": stat.st_mtime,
                    "type": "dir" if entry.is_dir() else "file",
                }
            )
        send_message(sock, {"ok": True, "entries": entries})

    def _hash(self, sock: socket.socket, request: dict) -> None:
        path = self.resolve(request.get("path"))
        if not path.is_file():
            send_message(sock, {"ok": False, "error": f"file not found: {path}"})
            return
        file_size = path.stat().st_size
        offset = int(request.get("offset") or 0)
        length = request.get("length")
        length = file_size - offset if length is None else int(length)
        if offset < 0 or length < 0 or offset + length > file_size:
            send_message(
                sock,
                {"ok": False, "error": f"range out of bounds: offset={offset} length={length} size={file_size}"},
            )
            return
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            send_message(sock, {"ok": True, "sha256": sha256_fd(fd, offset, length), "length": length})
        finally:
            os.close(fd)

    def _read(self, sock: socket.socket, request: dict) -> None:
        path = self.resolve(request.get("path"))
        if not path.is_file():
            send_message(sock, {"ok": False, "error": f"file not found: {path}"})
            return
        file_size = path.stat().st_size
        offset = int(request["offset"])
        length = int(request["length"])
        if offset < 0 or length < 0 or offset + length > file_size:
            send_message(
                sock,
                {"ok": False, "error": f"range out of bounds: offset={offset} length={length} size={file_size}"},
            )
            return
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            send_message(sock, {"ok": True, "length": length})
            send_file_range(sock, fd, offset, length)
        finally:
            os.close(fd)

    def _session_target(self, target: str) -> Path:
        return self.resolve(target)

    def _collect_hash_ranges(self, file_size: int, block_size: int, existing_size: int) -> list[dict[str, int]]:
        ranges = []
        full_blocks, partial = divmod(existing_size, block_size)
        for block_index in range(full_blocks):
            offset = block_index * block_size
            length = min(block_size, file_size - offset)
            ranges.append({"offset": offset, "length": length})
        if partial:
            offset = full_blocks * block_size
            ranges.append({"offset": offset, "length": partial})
        return ranges

    def _prepare_state(
        self,
        target: Path,
        file_size: int,
        workers: int,
        block_size: int,
        existing_size: int | None = None,
        hashes: dict[tuple[int, int], str] | None = None,
    ) -> TransferState:
        if hashes is None:
            return TransferState.prepare(
                target, file_size, workers, block_size, existing_size=existing_size, no_follow=True
            )
        return TransferState.prepare(
            target,
            file_size,
            workers,
            block_size,
            existing_size=existing_size,
            remote_hash=lambda offset, length: hashes[(offset, length)],
            no_follow=True,
        )

    def _upload_prepare(self, sock: socket.socket, request: dict) -> None:
        target = self._session_target(request["target"])
        file_size = int(request["file_size"])
        workers = int(request["workers"])
        block_size = int(request["block_size"])
        if file_size < 0 or file_size > MAX_FILE_SIZE:
            raise ServerError(f"invalid file size: {file_size}")
        if workers < 1 or workers > MAX_WORKERS:
            raise ServerError(f"worker count must be between 1 and {MAX_WORKERS}: {workers}")
        if block_size < MIN_BLOCK_SIZE:
            raise ServerError(f"block size must be at least {MIN_BLOCK_SIZE} bytes: {block_size}")
        # The upper bound is what the meta header can hold; without it TransferState has
        # already created and truncated the target before struct.pack() rejects the value.
        if block_size > MAX_BLOCK_SIZE:
            raise ServerError(f"block size must be at most {MAX_BLOCK_SIZE} bytes: {block_size}")
        block_count = -(-file_size // block_size) if file_size else 0
        if block_count > MAX_BLOCK_COUNT:
            raise ServerError(
                f"too many blocks ({block_count} > {MAX_BLOCK_COUNT}); use a larger block size"
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        existing_size = target.stat().st_size if target.exists() else 0
        if existing_size > file_size:
            send_message(sock, {"ok": False, "error": f"existing file is larger than source: {target}"})
            return
        session_id = uuid.uuid4().hex
        if meta_path_for(target).exists() or existing_size == 0:
            state = self._prepare_state(target, file_size, workers, block_size, existing_size=existing_size)
            self._store_session(session_id, state)
            send_message(sock, {"ok": True, "session": session_id, **self.sessions[session_id].summary()})
            return
        need_hashes = self._collect_hash_ranges(file_size, block_size, existing_size)
        with self.sessions_lock:
            self.pending_uploads[session_id] = PendingUpload(
                session_id=session_id,
                target=target,
                file_size=file_size,
                workers=workers,
                block_size=block_size,
                existing_size=existing_size,
            )
        send_message(sock, {"ok": True, "session": session_id, "need_hashes": need_hashes})

    def _upload_hashes(self, sock: socket.socket, request: dict) -> None:
        session_id = request["session"]
        pending = self._get_pending_upload(session_id)
        raw = request.get("hashes")
        if not isinstance(raw, list):
            raise ServerError("hashes must be a list")
        hashes = {(item["offset"], item["length"]): item["sha256"] for item in raw}
        # _prepare_state() looks these up from inside TransferState.prepare(), which by
        # then holds an open descriptor and a running flusher thread; a KeyError escaping
        # from there used to leak both. Validate the set up front instead.
        required = self._collect_hash_ranges(pending.file_size, pending.block_size, pending.existing_size)
        missing = [item for item in required if (item["offset"], item["length"]) not in hashes]
        if missing:
            raise ServerError(f"missing {len(missing)} hash entr(y/ies) for session {session_id}")
        state = self._prepare_state(
            pending.target,
            pending.file_size,
            pending.workers,
            pending.block_size,
            existing_size=pending.existing_size,
            hashes=hashes,
        )
        self._store_session(session_id, state)
        self._drop_pending_upload(session_id)
        send_message(sock, {"ok": True, "session": session_id, **self.sessions[session_id].summary()})

    @contextlib.contextmanager
    def _attach_worker(self, session_id: str, worker_id: int | None = None):
        """Look the session up and mark it busy atomically with respect to _sweep_once().

        Doing this in two steps would leave a window where the sweeper can classify the
        session as idle and close its file descriptor after the lookup returned it but
        before the worker is counted, so the worker would then write through a closed
        (and possibly recycled) descriptor.
        """
        with self.sessions_lock:
            session = self.sessions.get(session_id)
            if session is None:
                raise ServerError(f"unknown upload session: {session_id}")
            if worker_id is not None and not 0 <= worker_id < session.state.meta.worker_count:
                raise ServerError(f"invalid worker id: {worker_id}")
            # Claiming the id happens under sessions_lock too, so two connections racing
            # with the same id cannot both get past it.
            session.attach(worker_id)
        try:
            yield session
        finally:
            session.detach(worker_id)

    def _upload_status(self, sock: socket.socket, request: dict) -> None:
        """Report whether a session still has unwritten blocks.

        A single worker connection cannot answer this: it stops when nothing is
        schedulable, which is normal while its peers are still transferring. The client
        therefore asks once, after all of its workers have joined.
        """
        session_id = request["session"]
        with self.sessions_lock:
            session = self.sessions.get(session_id)
        if session is None:
            with self.sessions_lock:
                finished = session_id in self.completed_sessions
            # A session that finished is removed by the last worker to leave and recorded
            # in completed_sessions; anything else is unknown and must not be reported as
            # a success.
            if not finished:
                send_message(sock, {"ok": False, "error": f"unknown upload session: {session_id}"})
                return
            send_message(sock, {"ok": True, "known": False, "complete": True, "pending_blocks": 0})
            return
        with session.state.lock:
            pending = sum(1 for status in session.state.meta.statuses if status != STATUS_DONE)
        send_message(
            sock,
            {"ok": True, "known": True, "complete": pending == 0, "pending_blocks": pending},
        )

    def _upload_worker(self, sock: socket.socket, request: dict) -> None:
        session_id = request["session"]
        worker_id = int(request["worker_id"])
        try:
            attach = self._attach_worker(session_id, worker_id)
            session = attach.__enter__()
        except ServerError:
            with self.sessions_lock:
                finished = session_id in self.completed_sessions and session_id not in self.sessions
            if not finished:
                raise
            # The upload finished while this worker was still connecting.
            send_message(sock, {"ok": True, "cmd": "done"})
            return
        try:
            self._run_upload_worker(sock, session, worker_id)
        finally:
            attach.__exit__(None, None, None)
        if session.state.is_complete():
            with self.sessions_lock:
                owned = self.sessions.pop(session.session_id, None)
                self.completed_sessions[session.session_id] = time.time()
            if owned is not None:
                owned.state.close(remove_meta=True)

    def _run_upload_worker(self, sock: socket.socket, session: UploadSession, worker_id: int) -> None:
        while True:
            session.touch()
            task = session.state.assign(worker_id)
            if task is None:
                send_message(sock, {"ok": True, "cmd": "done", "complete": session.state.is_complete()})
                return
            send_message(
                sock,
                {
                    "ok": True,
                    "cmd": "send",
                    "offset": task.offset,
                    "length": task.total_length,
                    "resume": task.resume_from,
                },
            )
            request = recv_message(sock)
            if request.get("action") != "chunk":
                raise ProtocolError("expected chunk payload")
            announced = int(request["length"])
            # The peer is authenticated but not trusted: a short chunk would have the
            # block marked done with unwritten bytes, and a long one would write past the
            # block (and past the file) at an offset we chose, not one it sent.
            if announced != task.remaining:
                raise ProtocolError(
                    f"chunk length {announced} does not match the assigned block remainder "
                    f"{task.remaining}"
                )

            def on_chunk(chunk: int) -> None:
                session.state.advance(worker_id, chunk)
                session.touch()

            recv_into_fd(
                sock,
                session.state.file_fd,
                task.offset + task.resume_from,
                announced,
                on_chunk=on_chunk,
            )
            session.state.complete(worker_id)
            send_message(sock, {"ok": True, **session.summary()})

    def _store_session(self, session_id: str, state: TransferState) -> None:
        with self.sessions_lock:
            old = self.sessions.get(session_id)
            if old is not None and old.state is not state:
                old.state.close(remove_meta=False)
            self.sessions[session_id] = UploadSession(session_id, state)

    def _get_session(self, session_id: str) -> UploadSession:
        with self.sessions_lock:
            session = self.sessions.get(session_id)
        if session is None:
            raise ServerError(f"unknown upload session: {session_id}")
        return session

    def _get_pending_upload(self, session_id: str) -> PendingUpload:
        with self.sessions_lock:
            pending = self.pending_uploads.get(session_id)
        if pending is None:
            raise ServerError(f"unknown pending upload session: {session_id}")
        return pending

    def _drop_session(self, session_id: str) -> None:
        with self.sessions_lock:
            self.sessions.pop(session_id, None)

    def _drop_pending_upload(self, session_id: str) -> None:
        with self.sessions_lock:
            self.pending_uploads.pop(session_id, None)


def serve(host: str, port: int, token: str, use_tls: bool, root: Path | None = None) -> None:
    Server(host, port, token, use_tls, root=root).serve_forever()
