"""Exact-value matching for crash data, independent of the path parser."""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from collections.abc import Callable, Iterator, Sequence
from copy import deepcopy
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
_ESCAPE_UNITS = re.compile(rf"%{_HEX}{{2}}|{_JSON_ESCAPE}")
_GENERIC_VALUES = frozenset({"default"})


def _whole_token(value: str) -> bool:
    return len(value) <= 3 or value.casefold() in _GENERIC_VALUES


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
        self._entries: dict[tuple[str, str], re.Pattern[str]] = {}

    def add(self, kind: str, value: str, *, path: bool = False, registered: bool = False) -> None:
        if not value.strip() or (path and not value.strip("/\\")):
            return
        literal = r"[/\\]".join(re.escape(part) for part in re.split(r"[/\\]", value))
        if _whole_token(value):
            # Three-character saved identifiers used ASCII alphanumeric boundaries in 0.2.10.
            boundary = "[A-Za-z0-9]" if registered and len(value) == 3 else r"[\w-]"
            literal = rf"(?<!{boundary}){literal}(?!{boundary})"
        self._entries[kind, value] = re.compile(literal, re.IGNORECASE)

    def _matches(self, text: str) -> Iterator[tuple[int, int, str, str]]:
        raw = (text, range(len(text) + 1))
        # A report can JSON-escape an already escaped event field. Check both layers;
        # don't actually decode the output or replace unrelated neighboring characters.
        decoded = _decoded(*raw, _FORM_ESCAPES)
        # Also view URL encoding alone: a literal Windows separator before "files"
        # is not necessarily a JSON form-feed escape.
        views = (raw, _decoded(*raw, _URL_ESCAPES), decoded, _decoded(*decoded, _ESCAPES))
        # A no-op decode reuses its offsets; equal text alone does not imply equal spans.
        seen: set[int] = set()
        for view, offsets in views:
            if id(offsets) in seen:
                continue
            seen.add(id(offsets))
            escape_starts, escape_ends = [], []
            for escape in _ESCAPE_UNITS.finditer(view):
                escape_starts.append(escape.start())
                escape_ends.append(escape.end())
            for (kind, value), pattern in self._entries.items():
                for match in pattern.finditer(view):
                    start, end = match.span()
                    index = bisect_right(escape_starts, start) - 1
                    # Ignore escape syntax such as the "n" of a newline. A match that
                    # extends beyond the escape (e.g. the "beta" in a path) still counts.
                    if index >= 0 and end <= escape_ends[index]:
                        continue
                    yield offsets[start], offsets[end], kind, value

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
    """Protect intact secrets and roots before running the ordinary redactor."""

    def __init__(self, *, snapshot_paths: list[Path], profiles: list[str]) -> None:
        # Whole-token profiles use the escape-aware matcher, not the legacy profile pass.
        super().__init__(
            snapshot_paths=snapshot_paths,
            profiles=[profile for profile in profiles if not _whole_token(profile)],
        )
        self._roots = KnownValues()
        self.known_values = KnownValues()
        for profile in profiles:
            self.known_values.add("PROFILE", profile)

    def add_identifier(self, kind: str, raw: str, neutral: str) -> None:
        if neutral.casefold() not in _GENERIC_VALUES:
            self.register(kind, neutral)
        if len(neutral) <= 2:
            kind = "PROFILE"
        self.known_values.add(kind, neutral, registered=True)
        if neutral != raw:
            self.known_values.add(kind, raw, registered=True)

    def add_root(self, kind: str, raw: str, neutral: str) -> None:
        for value in (raw,) if raw == neutral else (raw, neutral):
            self._roots.add(kind, value, path=True)
            self.known_values.add(kind, value, path=True)

    def _replacement(self, kind: str, value: str) -> str:
        if kind == "HOME":
            # Keep home-relative path syntax so the structured scanner still masks private tails.
            return "~"
        if kind == "PROJECTS_ROOT":
            return "<PATH>/drystone/projects"
        return self.token(kind, value)

    def redact(self, text: str) -> str:
        value = redact_secrets(text)
        value = self._roots.redact(value, self._replacement)
        value = super().redact(value)
        return self.known_values.redact(value, self._replacement)

    def redact_label(self, text: str) -> str:
        # The local label should not consume placeholder numbers used for crash data and diagnoses.
        return deepcopy(self).redact(text)
