from __future__ import annotations

import math
import os
import struct
import time
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"FTMETA01"
HEADER_STRUCT = struct.Struct(">8sQIIQQ")
WORKER_STRUCT = struct.Struct(">QI")

STATUS_PENDING = 0
STATUS_WAIT_HASH = 1
STATUS_IN_PROGRESS = 2
STATUS_DONE = 3

STATUS_NAMES = {
    STATUS_PENDING: "pending",
    STATUS_WAIT_HASH: "wait_hash",
    STATUS_IN_PROGRESS: "in_progress",
    STATUS_DONE: "done",
}


def meta_path_for(target: Path) -> Path:
    return target.with_name(f"{target.name}.ft.meta")


def _no_follow_flag(no_follow: bool) -> int:
    return getattr(os, "O_NOFOLLOW", 0) if no_follow else 0


def _read_bytes(path: Path, no_follow: bool = False) -> bytes:
    if not no_follow:
        return path.read_bytes()
    fd = os.open(path, os.O_RDONLY | _no_follow_flag(True))
    try:
        chunks = bytearray()
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                return bytes(chunks)
            chunks.extend(chunk)
    finally:
        os.close(fd)


def _write_bytes(path: Path, payload: bytes, no_follow: bool = False) -> None:
    """Write the meta file, refusing to follow a symlink at its final component.

    Without this the meta path is the one remaining path-based write on the server side:
    a symlink planted at `target.ft.meta` (a broken one is enough, no race needed) would
    have every flush truncate and rewrite a file outside the served root.
    """
    if not no_follow:
        path.write_bytes(payload)
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _no_follow_flag(True), 0o644)
    try:
        handle = os.fdopen(fd, "wb", closefd=True)
    except BaseException:
        os.close(fd)
        raise
    with handle:
        handle.write(payload)


@dataclass
class MetaInfo:
    path: Path
    start_time: int
    worker_count: int
    block_size: int
    file_size: int
    block_count: int
    worker_offsets: list[int]
    worker_lengths: list[int]
    statuses: bytearray
    # The server resolves the transfer target before it gets here, but the meta file is
    # still reached by path; with no_follow set it is opened with O_NOFOLLOW so a symlink
    # planted at that name cannot redirect the write outside the served root.
    no_follow: bool = False

    @classmethod
    def create(
        cls, path: Path, worker_count: int, block_size: int, file_size: int, no_follow: bool = False
    ) -> "MetaInfo":
        if worker_count < 1:
            raise ValueError(f"worker count must be positive: {worker_count}")
        if block_size < 1:
            raise ValueError(f"block size must be positive: {block_size}")
        block_count = math.ceil(file_size / block_size) if file_size else 0
        return cls(
            path=path,
            start_time=int(time.time()),
            worker_count=worker_count,
            block_size=block_size,
            file_size=file_size,
            block_count=block_count,
            worker_offsets=[0] * worker_count,
            worker_lengths=[0] * worker_count,
            statuses=bytearray([STATUS_PENDING] * block_count),
            no_follow=no_follow,
        )

    @classmethod
    def load(cls, path: Path, no_follow: bool = False) -> "MetaInfo":
        data = _read_bytes(path, no_follow=no_follow)
        if len(data) < HEADER_STRUCT.size:
            raise ValueError(f"invalid meta file: {path}")
        magic, start_time, worker_count, block_size, file_size, block_count = HEADER_STRUCT.unpack_from(data, 0)
        if magic != MAGIC:
            raise ValueError(f"unsupported meta magic: {magic!r}")
        # A length check alone accepts headers that are structurally fine but
        # semantically impossible; those would silently disable parts of the transfer
        # (a short status table omits real blocks, a zero block size makes every block
        # empty) and the client would then report success for an incomplete file.
        if worker_count < 1:
            raise ValueError(f"invalid meta worker count: {worker_count}")
        if block_size < 1:
            raise ValueError(f"invalid meta block size: {block_size}")
        expected_blocks = math.ceil(file_size / block_size) if file_size else 0
        if block_count != expected_blocks:
            raise ValueError(
                f"meta block count {block_count} does not match file size {file_size} "
                f"and block size {block_size} (expected {expected_blocks})"
            )
        offset = HEADER_STRUCT.size
        expected = offset + worker_count * WORKER_STRUCT.size + block_count
        if len(data) < expected:
            raise ValueError(f"truncated meta file: {path}")
        worker_offsets: list[int] = []
        worker_lengths: list[int] = []
        for _ in range(worker_count):
            current_offset, current_length = WORKER_STRUCT.unpack_from(data, offset)
            offset += WORKER_STRUCT.size
            worker_offsets.append(current_offset)
            worker_lengths.append(current_length)
        statuses = bytearray(data[offset : offset + block_count])
        if len(statuses) != block_count:
            raise ValueError("meta file does not contain full block status table")
        unknown = sorted({status for status in statuses if status not in STATUS_NAMES})
        if unknown:
            # An unknown status is never scheduled and never counted as done, so a worker
            # would exit with nothing to do while the block stays unwritten.
            raise ValueError(f"meta file contains unknown block status values: {unknown}")
        owners: dict[int, int] = {}
        for index, (start, length) in enumerate(zip(worker_offsets, worker_lengths, strict=True)):
            if start < 0 or start > file_size:
                raise ValueError(f"meta worker {index} offset out of range: {start}")
            if length < 0 or length > block_size or start + length > file_size:
                raise ValueError(f"meta worker {index} length out of range: {length}")
            if not start and not length:
                continue  # free slot
            # _bootstrap_progress() trusts an occupied slot and keeps its partial bytes as
            # already transferred, so the claim has to be one a real transfer could have
            # made: block-aligned, on a block that is actually in progress, and not also
            # claimed by another worker.
            if start % block_size:
                raise ValueError(f"meta worker {index} offset is not block aligned: {start}")
            block_index = start // block_size
            if block_index >= block_count or statuses[block_index] != STATUS_IN_PROGRESS:
                raise ValueError(f"meta worker {index} claims a block that is not in progress: {block_index}")
            if block_index in owners:
                raise ValueError(
                    f"meta workers {owners[block_index]} and {index} claim the same block: {block_index}"
                )
            owners[block_index] = index
        return cls(
            path=path,
            start_time=start_time,
            worker_count=worker_count,
            block_size=block_size,
            file_size=file_size,
            block_count=block_count,
            worker_offsets=worker_offsets,
            worker_lengths=worker_lengths,
            statuses=statuses,
            no_follow=no_follow,
        )

    def write(self) -> None:
        payload = bytearray()
        payload.extend(
            HEADER_STRUCT.pack(
                MAGIC,
                int(self.start_time),
                int(self.worker_count),
                int(self.block_size),
                int(self.file_size),
                int(self.block_count),
            )
        )
        for offset, length in zip(self.worker_offsets, self.worker_lengths, strict=True):
            payload.extend(WORKER_STRUCT.pack(int(offset), int(length)))
        payload.extend(self.statuses)
        _write_bytes(self.path, bytes(payload), no_follow=self.no_follow)

    def summary(self) -> dict:
        return {
            "path": str(self.path),
            "start_time": self.start_time,
            "worker_count": self.worker_count,
            "block_size": self.block_size,
            "file_size": self.file_size,
            "block_count": self.block_count,
            "workers": [
                {
                    "worker": index,
                    "offset": self.worker_offsets[index],
                    "finished": self.worker_lengths[index],
                }
                for index in range(self.worker_count)
            ],
            "status_counts": {
                STATUS_NAMES[status]: self.statuses.count(status)
                for status in STATUS_NAMES
            },
        }

