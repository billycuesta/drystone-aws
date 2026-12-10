"""Local key for credential-marker proposal identities (not audit evidence)."""

import os
import secrets
import stat
from contextlib import suppress
from tempfile import NamedTemporaryFile

KEY_FILE = ".credential-marker-key"
_TEMP_PREFIX = KEY_FILE + "."


def read_credential_marker_key(directory):
    fd = os.open(directory / KEY_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise OSError("Unsafe credential marker key file")
        key = handle.read(33)
        if len(key) != 32:
            raise OSError("Invalid credential marker key file")
        return key


def clean_stale_credential_keys(directory):
    """Remove unpublished temporary key files under the proposal writer lock."""
    for path in directory.glob(f"{_TEMP_PREFIX}*"):
        with suppress(IsADirectoryError):  # Not a temporary file; never recurse.
            path.unlink(missing_ok=True)


def create_credential_marker_key(directory):
    """Publish a new key only after checking proposal history under the writer lock."""
    path = directory / KEY_FILE
    # Publish a complete, private file without replacing another key.
    with NamedTemporaryFile(dir=directory, prefix=_TEMP_PREFIX) as temporary:
        temporary.write(secrets.token_bytes(32))
        temporary.flush()
        os.fsync(temporary.fileno())
        try:
            os.link(temporary.name, path)
        except FileExistsError:
            pass
    return read_credential_marker_key(directory)
