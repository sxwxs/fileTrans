from __future__ import annotations

import math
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

    @classmethod
    def create(cls, path: Path, worker_count: int, block_size: int, file_size: int) -> "MetaInfo":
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
        )

    @classmethod
    def load(cls, path: Path) -> "MetaInfo":
        data = path.read_bytes()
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
        for index, (start, length) in enumerate(zip(worker_offsets, worker_lengths, strict=True)):
            if start < 0 or start > file_size:
                raise ValueError(f"meta worker {index} offset out of range: {start}")
            if length < 0 or length > block_size or start + length > file_size:
                raise ValueError(f"meta worker {index} length out of range: {length}")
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
        self.path.write_bytes(payload)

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

