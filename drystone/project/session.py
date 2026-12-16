"""Coordinate saved-project MCP sessions with destructive project operations."""

import fcntl
import os
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from drystone.core.locks import acquire_file_lock

_LOCK_NAME = ".session.lock"


class ProjectInUseError(OSError):
    """The project lock conflicts with another operation."""


@contextmanager
def session_lock(directory: Path, *, exclusive: bool = False) -> Iterator[Callable[[], None]]:
    """Hold a shared session or exclusive deletion lock; yield an identity check."""
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        lock_fd = os.open(
            _LOCK_NAME,
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
            dir_fd=directory_fd,
        )
        try:
            lock_stat = os.fstat(lock_fd)
            if not stat.S_ISREG(lock_stat.st_mode):
                raise OSError("project session lock must be a regular file")
            acquire_file_lock(
                lock_fd,
                fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH,
                timeout_seconds=0,
                retry_seconds=0,
                timeout_message="project session lock is already held",
                timeout_error=ProjectInUseError,
            )

            def check_current() -> None:
                # An opener may have obtained an fd just before deletion unlinked the
                # lock. Never proceed with a lock on a removed or replaced inode.
                if not os.path.samestat(directory.lstat(), os.fstat(directory_fd)):
                    raise OSError("project directory changed while acquiring or holding its lock")
                current = os.stat(_LOCK_NAME, dir_fd=directory_fd, follow_symlinks=False)
                if not os.path.samestat(current, lock_stat):
                    raise OSError("project lock changed while acquiring or holding it")

            check_current()
            yield check_current
        finally:
            os.close(lock_fd)
    finally:
        os.close(directory_fd)
