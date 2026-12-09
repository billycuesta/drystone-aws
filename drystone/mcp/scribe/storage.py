"""Private, project-scoped JSONL files for the scribe."""

import fcntl
import json
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

from drystone.core.locks import acquire_file_lock

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@contextmanager
def open_store(
    project: Path, name: str, *, write: bool = False, lock_timeout: float | None = 0.25
) -> Iterator[BinaryIO | None]:
    directory = os.open(project, _DIR_FLAGS)
    try:
        if write:
            try:
                os.mkdir("mcp", mode=0o700, dir_fd=directory)
                os.fsync(directory)
            except FileExistsError:
                pass
        try:
            scoped = os.open("mcp", _DIR_FLAGS, dir_fd=directory)
        except FileNotFoundError:
            if write:
                raise
            yield None
            return
        try:
            flags = os.O_RDWR | os.O_CREAT if write else os.O_RDONLY
            try:
                fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=scoped)
            except FileNotFoundError:
                if write:
                    raise
                yield None
                return
            with os.fdopen(fd, "r+b" if write else "rb") as stream:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError("scribe file is not a regular file")
                operation = fcntl.LOCK_EX if write else fcntl.LOCK_SH
                if lock_timeout is None:
                    fcntl.flock(fd, operation)
                else:
                    acquire_file_lock(
                        fd,
                        operation,
                        timeout_seconds=lock_timeout,
                        retry_seconds=0.01,
                        timeout_message="scribe file is busy",
                        timeout_error=TimeoutError,
                    )
                if write:
                    os.fchmod(fd, 0o600)
                    os.fsync(scoped)
                yield stream
        finally:
            os.close(scoped)
    finally:
        os.close(directory)


def read_rows(stream: BinaryIO | None) -> Iterator[dict]:
    if stream is None:
        return
    stream.seek(0)
    while (line := stream.readline()).endswith(b"\n"):
        yield json.loads(line)
    # A worker killed mid-write might leave a partial tail. Ignore it on read.


def append_row(stream: BinaryIO, row: dict) -> None:
    data = json.dumps(row, ensure_ascii=True, allow_nan=False).encode() + b"\n"
    end = stream.seek(0, os.SEEK_END)
    # Recover a torn last row before appending the next one.
    while end:
        start = max(0, end - 4096)
        stream.seek(start)
        chunk = stream.read(end - start)
        newline = chunk.rfind(b"\n")
        if newline >= 0:
            end = start + newline + 1
            break
        end = start
    stream.seek(end)
    stream.truncate()
    stream.write(data)
    stream.flush()
    os.fsync(stream.fileno())
