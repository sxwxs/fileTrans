from __future__ import annotations

import math
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .meta import (
    MetaInfo,
    STATUS_DONE,
    STATUS_IN_PROGRESS,
    STATUS_PENDING,
    STATUS_WAIT_HASH,
    meta_path_for,
)
from .protocol import MAX_BLOCK_SIZE, MAX_FILE_SIZE, sha256_fd


def human_size(value: float) -> str:
    units = ["B", "KiB", "MiB", "GiB", "TiB"]
    current = float(value)
    for unit in units:
        if current < 1024 or unit == units[-1]:
            return f"{current:.1f}{unit}"
        current /= 1024
    return f"{current:.1f}TiB"  # pragma: no cover - unreachable guard


@dataclass
class TransferTask:
    block_index: int
    offset: int
    total_length: int
    resume_from: int = 0

    @property
    def remaining(self) -> int:
        return self.total_length - self.resume_from


class TransferState:
    def __init__(self, target: Path, meta: MetaInfo, no_follow: bool = False):
        self.target = target
        self.meta = meta
        self.lock = threading.Lock()
        self._closed = False
        # The server resolves the path before calling us, so the final component is never
        # legitimately a symlink there; O_NOFOLLOW closes the swap window between the
        # root check and this open.
        flags = os.O_RDWR | os.O_CREAT | (getattr(os, "O_NOFOLLOW", 0) if no_follow else 0)
        self.file_fd = os.open(target, flags, 0o644)
        self.stop_flusher = threading.Event()
        self.flusher = threading.Thread(target=self._flush_loop, name="ft-meta-flusher", daemon=True)
        # Everything that can still fail runs before the flusher exists, and is undone by
        # _abort() if it does: an exception here leaves no caller holding the object, so
        # the descriptor and the thread would otherwise be leaked for the process
        # lifetime. A peer that can trigger the failure repeatedly could then exhaust both.
        try:
            os.ftruncate(self.file_fd, meta.file_size)
            self.done_bytes = 0
            self.worker_done = [0] * meta.worker_count
            self.worker_tasks: dict[int, TransferTask] = {}
            self.resume_map: dict[int, int] = {}
            self._bootstrap_progress()
        except BaseException:
            self._abort()
            raise
        self.flusher.start()

    def _abort(self) -> None:
        """Release the descriptor and the flusher without touching the meta file.

        Used on construction and preparation failures, where the meta file may be exactly
        what could not be written; close() would try to write it again and mask the
        original error.
        """
        self._closed = True
        self.stop_flusher.set()
        if self.flusher.is_alive():
            self.flusher.join(timeout=5)
        try:
            os.close(self.file_fd)
        except OSError:
            pass

    @classmethod
    def prepare(
        cls,
        target: Path,
        file_size: int,
        worker_count: int,
        block_size: int,
        remote_hash: Callable[[int, int], str] | None = None,
        existing_size: int | None = None,
        no_follow: bool = False,
    ) -> "TransferState":
        target = target.expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        if worker_count < 1:
            raise ValueError(f"worker count must be positive: {worker_count}")
        if block_size < 1:
            raise ValueError(f"block size must be positive: {block_size}")
        if block_size > MAX_BLOCK_SIZE:
            raise ValueError(f"block size must be at most {MAX_BLOCK_SIZE}: {block_size}")
        if file_size < 0 or file_size > MAX_FILE_SIZE:
            raise ValueError(f"file size out of range: {file_size}")
        meta_path = meta_path_for(target)
        if meta_path.exists():
            meta = MetaInfo.load(meta_path, no_follow=no_follow)
            if meta.file_size != file_size or meta.block_size != block_size or meta.worker_count != worker_count:
                raise ValueError(f"incompatible existing meta file: {meta_path}")
            return cls(target, meta, no_follow=no_follow)

        actual_existing_size = existing_size
        if actual_existing_size is None:
            actual_existing_size = target.stat().st_size if target.exists() else 0
        if actual_existing_size > file_size:
            raise ValueError(f"existing file is larger than source: {target}")
        meta = MetaInfo.create(
            meta_path,
            worker_count=worker_count,
            block_size=block_size,
            file_size=file_size,
            no_follow=no_follow,
        )
        state = cls(target, meta, no_follow=no_follow)
        try:
            if actual_existing_size and remote_hash is not None:
                state._verify_existing_prefix(actual_existing_size, remote_hash)
            state.flush()
        except BaseException:
            # remote_hash reaches out to the peer and flush() writes the meta file, so
            # both can fail after the descriptor and the flusher already exist.
            state._abort()
            raise
        return state

    def _bootstrap_progress(self) -> None:
        for worker_id, offset in enumerate(self.meta.worker_offsets):
            partial = self.meta.worker_lengths[worker_id]
            if offset or partial:
                block_index = self.block_index_for_offset(offset)
                if block_index < self.meta.block_count:
                    self.resume_map[block_index] = partial
                    self.worker_tasks[worker_id] = TransferTask(
                        block_index=block_index,
                        offset=offset,
                        total_length=self.block_length(block_index),
                        resume_from=partial,
                    )
                    self.done_bytes += partial
        owned = {task.block_index for task in self.worker_tasks.values()}
        for index, status in enumerate(self.meta.statuses):
            if status == STATUS_DONE:
                self.done_bytes += self.block_length(index)
                continue
            if index in owned:
                continue
            # STATUS_WAIT_HASH is a transient state that the 60s flusher can persist if
            # the process dies while _verify_existing_prefix() is hashing, and a
            # STATUS_IN_PROGRESS block whose worker slot was cleared has no owner either.
            # assign() only ever schedules STATUS_PENDING, so leaving these as they are
            # makes every worker exit immediately and the caller report success for a
            # file that was never written.
            if status != STATUS_PENDING:
                self.meta.statuses[index] = STATUS_PENDING

    def _verify_existing_prefix(self, existing_size: int, remote_hash: Callable[[int, int], str]) -> None:
        full_blocks, partial = divmod(existing_size, self.meta.block_size)
        for block_index in range(full_blocks):
            offset = block_index * self.meta.block_size
            length = self.block_length(block_index)
            self.meta.statuses[block_index] = STATUS_WAIT_HASH
            local_hash = sha256_fd(self.file_fd, offset=offset, length=length)
            if local_hash == remote_hash(offset, length):
                self.meta.statuses[block_index] = STATUS_DONE
                self.done_bytes += length
            else:
                self.meta.statuses[block_index] = STATUS_PENDING
        if partial:
            block_index = full_blocks
            offset = block_index * self.meta.block_size
            self.meta.statuses[block_index] = STATUS_WAIT_HASH
            local_hash = sha256_fd(self.file_fd, offset=offset, length=partial)
            if local_hash == remote_hash(offset, partial):
                self.meta.statuses[block_index] = STATUS_IN_PROGRESS
                self.meta.worker_offsets[0] = offset
                self.meta.worker_lengths[0] = partial
                self.worker_tasks[0] = TransferTask(
                    block_index=block_index,
                    offset=offset,
                    total_length=self.block_length(block_index),
                    resume_from=partial,
                )
                self.resume_map[block_index] = partial
                self.done_bytes += partial
            else:
                self.meta.statuses[block_index] = STATUS_PENDING

    def _flush_loop(self) -> None:
        while not self.stop_flusher.wait(60):
            self.flush()

    def block_index_for_offset(self, offset: int) -> int:
        return 0 if self.meta.block_size == 0 else offset // self.meta.block_size

    def block_length(self, block_index: int) -> int:
        if block_index >= self.meta.block_count:
            return 0
        offset = block_index * self.meta.block_size
        return min(self.meta.block_size, self.meta.file_size - offset)

    def assign(self, worker_id: int) -> TransferTask | None:
        with self.lock:
            if worker_id in self.worker_tasks:
                return self.worker_tasks[worker_id]
            for block_index, status in enumerate(self.meta.statuses):
                if status != STATUS_PENDING:
                    continue
                offset = block_index * self.meta.block_size
                resume = self.resume_map.get(block_index, 0)
                task = TransferTask(
                    block_index=block_index,
                    offset=offset,
                    total_length=self.block_length(block_index),
                    resume_from=resume,
                )
                self.worker_tasks[worker_id] = task
                self.meta.statuses[block_index] = STATUS_IN_PROGRESS
                self.meta.worker_offsets[worker_id] = offset
                self.meta.worker_lengths[worker_id] = resume
                return task
            return None

    def advance(self, worker_id: int, size: int) -> None:
        with self.lock:
            task = self.worker_tasks.get(worker_id)
            if task is None:
                return
            task.resume_from += size
            self.meta.worker_lengths[worker_id] = task.resume_from
            self.resume_map[task.block_index] = task.resume_from
            self.worker_done[worker_id] += size
            self.done_bytes += size

    def complete(self, worker_id: int) -> None:
        with self.lock:
            task = self.worker_tasks.pop(worker_id, None)
            if task is None:
                return
            self.meta.statuses[task.block_index] = STATUS_DONE
            self.meta.worker_offsets[worker_id] = 0
            self.meta.worker_lengths[worker_id] = 0
            self.resume_map.pop(task.block_index, None)
        self.flush()

    def is_complete(self) -> bool:
        with self.lock:
            return all(status == STATUS_DONE for status in self.meta.statuses)

    def snapshot(self) -> dict:
        with self.lock:
            worker_block_indexes = [None] * self.meta.worker_count
            worker_block_totals = [0] * self.meta.worker_count
            for worker_id, task in self.worker_tasks.items():
                worker_block_indexes[worker_id] = task.block_index
                worker_block_totals[worker_id] = task.total_length
            now = time.time()
            elapsed = max(now - self.meta.start_time, 1e-6)
            return {
                "target": str(self.target),
                "file_size": self.meta.file_size,
                "done_bytes": self.done_bytes,
                "start_time": self.meta.start_time,
                "avg_speed": self.done_bytes / elapsed,
                "block_size": self.meta.block_size,
                "blocks": list(self.meta.statuses),
                "worker_offsets": list(self.meta.worker_offsets),
                "worker_lengths": list(self.meta.worker_lengths),
                "worker_done": list(self.worker_done),
                "worker_avg_speeds": [done / elapsed for done in self.worker_done],
                "worker_block_indexes": worker_block_indexes,
                "worker_block_totals": worker_block_totals,
            }

    def flush(self) -> None:
        with self.lock:
            if self._closed:
                return
            self.meta.write()

    def close(self, remove_meta: bool = False) -> None:
        with self.lock:
            already_closed = self._closed
            if not already_closed:
                self._closed = True
                self.stop_flusher.set()
                try:
                    self.meta.write()
                finally:
                    os.close(self.file_fd)
        if remove_meta:
            self.meta.path.unlink(missing_ok=True)


class ProgressReporter:
    def __init__(self, snapshot_func: Callable[[], dict], *, stream=None):
        self.snapshot_func = snapshot_func
        self.stream = stream
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, name="ft-progress", daemon=True)
        self.history: list[tuple[float, int]] = []

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        self.thread.join(timeout=2)
        self._emit(final=True)

    def _run(self) -> None:
        while not self.stop_event.wait(1):
            self._emit()

    def _emit(self, final: bool = False) -> None:
        import sys

        out = self.stream or sys.stderr
        snap = self.snapshot_func()
        now = time.time()
        done = snap.get("done_bytes", 0)
        total = max(snap.get("file_size", 0), 1)
        self.history.append((now, done))
        cutoff = now - 60
        self.history = [(ts, val) for ts, val in self.history if ts >= cutoff]
        start_time = snap.get("start_time", now)
        avg_speed = done / max(now - start_time, 1e-6)
        recent_speed = 0.0
        if len(self.history) > 1:
            recent_speed = (self.history[-1][1] - self.history[0][1]) / max(self.history[-1][0] - self.history[0][0], 1e-6)
        eta = (total - done) / recent_speed if recent_speed > 0 else float("inf")
        percent = 100.0 * done / total
        eta_text = "n/a" if math.isinf(eta) else f"{int(eta)}s"
        worker_avg_speeds = snap.get("worker_avg_speeds", [])
        worker_blocks = snap.get("worker_block_indexes", [])
        worker_parts = []
        for index, done_bytes in enumerate(snap.get("worker_done", [])):
            block_index = worker_blocks[index] if index < len(worker_blocks) else None
            avg = worker_avg_speeds[index] if index < len(worker_avg_speeds) else 0.0
            block_text = "-" if block_index is None else str(block_index)
            worker_parts.append(f"w{index} b{block_text} {human_size(done_bytes)} {human_size(avg)}/s")
        worker_text = f" workers [{' | '.join(worker_parts)}]" if worker_parts else ""
        line = (
            f"\r{percent:6.2f}% "
            f"{human_size(done)}/{human_size(total)} "
            f"gavg {human_size(avg_speed)}/s "
            f"1m {human_size(recent_speed)}/s "
            f"eta {eta_text}"
            f"{worker_text}"
        )
        out.write(line)
        if final:
            out.write("\n")
        out.flush()
