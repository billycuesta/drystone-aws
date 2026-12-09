"""Shared bounded file-lock acquisition."""

import fcntl
import time
from collections.abc import Callable


def acquire_file_lock(
    fd: int,
    operation: int,
    *,
    timeout_seconds: float,
    retry_seconds: float,
    timeout_message: str,
    timeout_error: Callable[[str], Exception],
) -> None:
    """Acquire a nonblocking advisory lock before its deadline."""
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            fcntl.flock(fd, operation | fcntl.LOCK_NB)
            return
        except BlockingIOError as exc:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise timeout_error(timeout_message) from exc
            time.sleep(min(retry_seconds, remaining))
