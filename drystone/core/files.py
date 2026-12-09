"""Safe file output for artifacts Drystone writes inside a snapshot directory."""

import os
import secrets
from pathlib import Path


def atomic_write_text(path: Path, content: str, *, mode: int = 0o666) -> None:
    """Write ``content`` to ``path`` through a temp file and ``os.replace``.

    ``os.replace`` swaps the directory entry itself, so a symlink planted at ``path``
    (a snapshot received from someone else) is replaced instead of followed, and a
    crash never leaves a half-written file behind.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # The default preserves ordinary artifact behavior; sensitive callers can request
    # a narrower mode without relying on the process umask.
    temp_path = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise
