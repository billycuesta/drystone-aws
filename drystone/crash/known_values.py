"""Exact-value matching for crash data, independent of the path parser."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from urllib.parse import unquote

from drystone.core.runlog import redact_secrets
from drystone.crash.redact import Redactor

_HEX = r"[0-9a-fA-F]"
_JSON_ESCAPE = (
    rf'\\(?:u[dD][89a-bA-B]{_HEX}{{2}}\\u[dD][c-fC-F]{_HEX}{{2}}|u{_HEX}{{4}}|["\\/bfnrt])'
)
_PERCENT_ESCAPE = rf"(?:%{_HEX}{{2}})+"
_URL_ESCAPES = re.compile(rf"{_PERCENT_ESCAPE}|\+")
_ESCAPES = re.compile(rf"{_PERCENT_ESCAPE}|{_JSON_ESCAPE}")
_FORM_ESCAPES = re.compile(rf"{_ESCAPES.pattern}|\+")


def _decoded(
    text: str, offsets: Sequence[int], pattern: re.Pattern[str]
) -> tuple[str, Sequence[int]]:
    """Decode one layer for matching, mapping each character back to its original offset."""
    pieces: list[str] = []
    positions: list[int] = []
    cursor = 0
    for match in pattern.finditer(text):
        start, end = match.span()
        pieces.append(text[cursor:start])
        positions.extend(offsets[cursor:start])
        escape = match.group()
        if escape[0] == "%":
            decoded = unquote(escape, errors="surrogateescape")
            for char in decoded:
                positions.append(offsets[start])
                start += 3 * len(char.encode("utf-8", errors="surrogateescape"))
        else:
            decoded = " " if escape == "+" else json.loads(f'"{escape}"')
            positions.append(offsets[start])
        pieces.append(decoded)
        cursor = end
    if not pieces:
        return text, offsets
    pieces.append(text[cursor:])
    positions.extend(offsets[cursor:])
    return "".join(pieces), positions


class KnownValues:
    """Bundle-scoped literals, shared by redaction and the outgoing gate."""

    def __init__(self) -> None:
        self._entries: dict[tuple[str, str], tuple[re.Pattern[str], bool]] = {}

    def add(self, kind: str, value: str, *, path: bool = False) -> None:
        if not value.strip() or (path and not value.strip("/\\")):
            return
        # All one-to-three character identifiers and plain words shorter than eight
        # characters (e.g. "default") match whole tokens only, not parts of words.
        whole = not path and (len(value) <= 3 or (len(value) < 8 and value.isalpha()))
        literal = r"[/\\]".join(re.escape(part) for part in re.split(r"[/\\]", value))
        if whole:
            literal = rf"(?<![\w-]){literal}(?![\w-])"
        self._entries[kind, value] = (re.compile(literal, re.IGNORECASE), whole)

    def _matches(self, text: str) -> Iterator[tuple[int, int, str, str]]:
        raw = (text, range(len(text) + 1))
        # A report can JSON-escape an already escaped event field. Check both layers;
        # don't actually decode the output or replace unrelated neighboring characters.
        decoded = _decoded(*raw, _FORM_ESCAPES)
        # Also view URL encoding alone: a literal Windows separator before "files"
        # is not necessarily a JSON form-feed escape.
        views = (raw, _decoded(*raw, _URL_ESCAPES), decoded, _decoded(*decoded, _ESCAPES))
        for (kind, value), (pattern, whole) in self._entries.items():
            # In particular, don't mistake the "n" of a serialized newline for a
            # one-letter profile, or split an ordinary word around a percent escape.
            candidates = views[-1:] if whole and not any(c in value for c in "\\%+") else views
            seen: set[str] = set()
            for view, offsets in candidates:
                if view in seen:
                    continue
                seen.add(view)
                for match in pattern.finditer(view):
                    yield offsets[match.start()], offsets[match.end()], kind, value

    def contains(self, text: str) -> bool:
        return next(self._matches(text), None) is not None

    def redact(self, text: str, token: Callable[[str, str], str]) -> str:
        # Prefer the longer match at a shared start (e.g. nested home and projects
        # roots). Also consume any overlapping match that extends beyond that span.
        matches = sorted(self._matches(text), key=lambda item: (item[0], -item[1]))
        pieces: list[str] = []
        cursor = 0
        for start, end, kind, value in matches:
            if start >= cursor:
                pieces.extend((text[cursor:start], token(kind, value)))
            cursor = max(cursor, end)
        return "".join([*pieces, text[cursor:]]) if pieces else text


class CrashRedactor(Redactor):
    """Apply known-value redaction before the ordinary structured/path passes."""

    def __init__(self, *, snapshot_paths: list[Path], known_values: KnownValues) -> None:
        super().__init__(snapshot_paths=snapshot_paths)
        self.known_values = known_values

    def redact_known_values(self, text: str) -> str:
        def replacement(kind: str, value: str) -> str:
            if kind == "HOME":
                return "<PATH>"
            if kind == "PROJECTS_ROOT":
                return "<PATH>/drystone/projects"
            return self.token(kind, value)

        # Do not let a literal replacement break a credential before its scrubber sees it.
        return self.known_values.redact(redact_secrets(text), replacement)

    def redact(self, text: str) -> str:
        return super().redact(self.redact_known_values(text))
