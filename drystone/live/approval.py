"""Render a live command exactly as it will be presented for approval."""

import shlex
from collections.abc import Sequence

MAX_APPROVAL_COMMAND_CHARS = 2000


def approval_command(argv: Sequence[str]) -> str:
    command = shlex.join(argv)
    if any(
        not character.isascii() or not character.isprintable()
        for argument in argv
        for character in argument
    ):
        raise ValueError("command contains non-printable or non-ASCII characters")
    if len(command) > MAX_APPROVAL_COMMAND_CHARS:
        raise ValueError("command exceeds the approval length limit")
    return command
