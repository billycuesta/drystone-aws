"""Stable redaction for crash bundles and bounded assistant context.

Registered names of four or more characters match inside tokens; three-character
names need ASCII alphanumeric boundaries. Complete long secret tokens take precedence
and reach the existing secret scrubber intact. Matching takes up to four passes,
with literal and conditional escaped scans per registered name. Long-secret
candidates add one linear scan; marker restoration adds repeated replacements.
"""

from __future__ import annotations

import ipaddress
import re
from bisect import bisect_left
from collections.abc import Iterator
from functools import lru_cache
from itertools import chain, pairwise
from pathlib import Path

from drystone.core.runlog import _LONG_BASE64_LIKE_TOKEN, redact_secrets

_ACCOUNT = re.compile(r"(?<![A-Za-z0-9])(?:\d{12}|\d{4}-\d{4}-\d{4})(?![A-Za-z0-9])")
_ARN = re.compile(r"\barn:([^:\s]+):([^:\s]*):([^:\s]*):([^:\s]*):([^\s]+)")
_EMAIL = re.compile(r"(?<![\w.%+-])[\w.%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4 = re.compile(r"(?<![0-9])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])")
_CIDR_CANDIDATE = re.compile(
    r"(?<![0-9A-Za-z:])"
    r"(?:"
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"|"
    r"(?=[0-9A-Fa-f:.]*:)[0-9A-Fa-f:.]{2,}(?:%[0-9A-Za-z_]{1,20})?"
    r")"
    r"/[0-9]{1,3}"
    r"(?![0-9A-Za-z])"
)
_IP_LITERAL_CANDIDATE = re.compile(
    r"(?<![0-9A-Za-z])(?=[0-9A-Fa-f:.]*:)(?=[0-9A-Fa-f:.]*[0-9A-Fa-f])"
    r"[0-9A-Fa-f:.]{2,}(?:%[0-9A-Za-z_]{1,20})?(?:/[0-9]{1,3})?(?![0-9A-Za-z])"
)
_MAC = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
_UUID = re.compile(
    r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b"
)
_PROFILE = re.compile(
    r"(?P<prefix>--p(?:r(?:o(?:f(?:i(?:l(?:e)?)?)?)?)?)?(?:=|\s+))(?P<value>[^\s]+)"
)
_RESOURCE_TYPES = {"role": "ROLE", "user": "USER", "policy": "POLICY"}
_REDACTION_PLACEHOLDER = re.compile(r"<(?:PATH|stdlib|[A-Z][A-Z_]*_[0-9]+)>")
_SAFE_DOTTED_PREFIXES = ("drystone.", "botocore.", "boto3.", "pydantic.")
# Standard-library or third-party module names are also valid first labels of customer
# hosts (ssl.acme.internal), so they are safe only when the last label is an exception
# or class name (capitalised), as in tracebacks.
_MODULE_PREFIXES = ("json.", "ssl.", "urllib3.")
# These are also country-code TLDs: only bare file names are unambiguously safe.
_CC_TLD_FILE_SUFFIXES = (".py", ".md", ".sh")
# Two-label names with these endings are hosts, not Python attribute references.
_CODE_ROOTS = frozenset({"self", "cls"})
_HOSTLIKE_END_LABELS = frozenset({"com", "net", "org", "corp", "local", "internal"})
_SAFE_HOST_SUFFIXES = (
    ".py",
    ".pyc",
    ".pyo",
    ".json",
    ".md",
    ".txt",
    ".toml",
    ".yaml",
    ".yml",
    ".cfg",
    ".lock",
    ".html",
    ".csv",
    ".log",
    ".gz",
    ".xml",
    ".ini",
)
# These dotted names are public vocabulary, code paths, or structured evidence rather
# than customer hostnames; keep them readable in both redaction and the final gate.
_SAFE_HOSTS = frozenset(
    {
        "amazonaws.com",
        "aws.amazon.com",
        "kms.amazonaws.com",
        "github.com",
        "pcisecuritystandards.org",
        "docs.aws.amazon.com",
    }
)
_HOST = re.compile(
    r"(?<![A-Za-z0-9_-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,}(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
_INVISIBLE_RANGES = (
    (0x00, 0x20),  # C0 controls, keeping tab and newline below
    (0x7F, 0x80),  # DEL
    (0x80, 0xA0),  # C1 controls, including ESC
    (0x00AD, 0x00AE),  # soft hyphen
    (0x061C, 0x061D),  # Arabic letter mark
    (0x180E, 0x180F),  # Mongolian vowel separator
    (0x200B, 0x2010),  # zero-width and joiner characters
    (0x2028, 0x202A),  # line and paragraph separators
    (0x202A, 0x202F),  # bidi embedding, override and isolating controls
    (0x2060, 0x2065),  # word joiner and invisible times
    (0x2066, 0x206A),  # bidi isolates
    (0x206A, 0x2070),  # deprecated invisible formatting controls
    (0xE0000, 0xE0080),  # Unicode tag characters
    (0xFEFF, 0xFEFF + 1),  # byte order mark
)
_CONTROL_CHARS = frozenset(
    chr(code)
    for start, stop in _INVISIBLE_RANGES
    for code in range(start, stop)
    if code not in {0x09, 0x0A}
)
_BACKTICK_RUN = re.compile(r"`+")
_SPACE_WORD = re.compile(r"[^\s\"'`\[\]()<>{}]+")
_TRAILING_PATH_CHARS = frozenset(".,;:!?)]}>\"'`/\\")
_UNC_START = re.compile(r"\\{2,}[a-zA-Z0-9._$-]+\\+[a-zA-Z0-9._$-]+")
_PATH_START = re.compile(r"(?=file://|[A-Za-z]:[/\\]|~[/\\]|[/\\]|<)")
_PATH_SEPARATOR = re.compile(r"[/\\]+")
_PATH_WORD_PUNCTUATION = ".+~%@$_-"
_PATH_WORD = re.compile(
    rf"(?:[\w{re.escape(_PATH_WORD_PUNCTUATION)}]+|{_REDACTION_PLACEHOLDER.pattern})+"
)
_PATH_SPACES = re.compile(r" +")
_PATH_QUOTE_OPENERS = {"'": "'", '"': '"', "`": "`", "’": "‘", "”": "“"}
_URL_PREFIX = re.compile(
    r"(?<![\w./\\+-])[a-zA-Z][a-zA-Z0-9+.-]*://"
    r"(?:<HOST_[0-9]+>|[\w.-]+|\[[0-9a-fA-F:]+\])(?::[0-9]+)?"
)
_PUBLIC_TAGGED_PATH = re.compile(r"(<path>)/usr/bin(?=</path>)")
_CLOSE_TAG = re.compile(r"</[a-zA-Z][\w-]*(?=[\s>])")
_PATH_GAP = re.compile(r"(?:<[/]?[a-zA-Z][\w-]*>|[^\w]|_)*")
_BACKSLASH_ESCAPE = re.compile(r"\\+[abfnrtv](?=\\+[\"']|[^\w/\\]|$)")
_JSON_STRING_BODY = r'(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*'
_JSON_STRING_FIELD = re.compile(
    rf'(?m)(?:^|(?<=[{{,]))[ \t]*"{_JSON_STRING_BODY}"[ \t]*:[ \t]*'
    rf'"(?P<value>{_JSON_STRING_BODY})"(?=[ \t]*(?:[,}}]|$))'
)
_JSON_ESCAPE = re.compile(r"\\(?:(?P<control>[bfnrt])|.)")
_PYTHON_VERSION_SEGMENT = re.compile(r"^python\d+\.\d+$")
_HOME_DIRS = frozenset({"home", "users"})
_PUBLIC_ROOTS = frozenset({"aws", "etc", "evidence", "home", "users"})
# Exact compatibility vocabulary, not filename patterns: a .json or .py extension
# is no evidence that the underlying name is public.
_PUBLIC_SEGMENTS = _PUBLIC_ROOTS | frozenset(
    {
        "admin.py",
        "bundle.py",
        "certs",
        "crash",
        "decoder.py",
        "dist-packages",
        "drystone",
        "example-projects",
        "facts",
        "iam",
        "json",
        "mod.py",
        "pkg",
        "pkg.py",
        "private-dir",
        "project.json",
        "projects",
        "pydantic",
        "redact.py",
        "result.json",
        "run-1",
        "session.py",
        "site-packages",
        "snapshot.json",
        "snaps",
        "ssl",
        "subdir",
        "type_adapter.py",
        "boto3",
        "x",
        "x.json",
        "x.py",
        "a.py",
        "path",
    }
)


def neutralize_untrusted(text: str) -> str:
    """Remove control, bidi and zero-width characters from untrusted text.

    Keeps tab and newline. Without the invisible characters, a crash message or an AI
    diagnosis could reorder what the terminal or GitHub renders.
    """
    return "".join(ch for ch in text if ch not in _CONTROL_CHARS)


def fenced_block(body: str, language: str = "") -> str:
    """Return a markdown fence longer than any backtick run in body."""
    longest = max((len(match.group(0)) for match in _BACKTICK_RUN.finditer(body)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{language}\n{body}\n{fence}\n"


def _parse_ip_host(literal: str) -> str:
    if "%" not in literal:
        return literal
    address, zone_and_prefix = literal.split("%", 1)
    if "/" in zone_and_prefix:
        _, prefix = zone_and_prefix.split("/", 1)
        return f"{address}/{prefix}"
    return address


@lru_cache(maxsize=1)
def _aws_service_names_and_regions() -> tuple[frozenset[str], frozenset[str]]:
    """Use botocore's trusted catalogue, never customer text, for public endpoints."""
    try:
        from botocore.session import get_session

        session = get_session()
        services = frozenset(session.get_available_services())
        regions = frozenset(
            region
            for partition in session.get_data("endpoints")["partitions"]
            for region in partition.get("regions", {})
        )
        return services, regions
    except Exception:  # noqa: BLE001 - missing catalogue must fail closed
        return frozenset(), frozenset()


def _public_aws_service_host(host: str) -> bool:
    if not host.endswith(".amazonaws.com"):
        return False
    labels = host.removesuffix(".amazonaws.com").split(".")
    services, regions = _aws_service_names_and_regions()
    return bool(
        labels[0] in services and (len(labels) == 1 or (len(labels) == 2 and labels[1] in regions))
    )


def _safe_hostname(host: str) -> bool:
    lowered = host.lower()
    if lowered.endswith(_CC_TLD_FILE_SUFFIXES) and lowered.count(".") > 1:
        return False
    if lowered in _SAFE_HOSTS or lowered.endswith(_SAFE_HOST_SUFFIXES):
        return True
    if _public_aws_service_host(lowered):
        return True
    if lowered.startswith(_SAFE_DOTTED_PREFIXES):
        return True
    if lowered.startswith(_MODULE_PREFIXES) and host.rsplit(".", 1)[-1][:1].isupper():
        return True
    # ".sh" is also a country-code TLD: only a bare script name (two labels) is safe.
    return lowered.endswith(".sh") and lowered.count(".") == 1


def _code_reference(host: str) -> bool:
    """Keep dotted Python-identifier chains before a call or index readable.

    A chain ending in a host-like label stays a host. Beyond two labels the chain must
    start from ``self`` or ``cls``: a module name such as ``email`` or ``os`` may also begin a
    customer host, so it is never trusted as a code root.
    """
    labels = host.split(".")
    if len(labels) < 2 or not all(label.isidentifier() for label in labels):
        return False
    if labels[-1].lower() in _HOSTLIKE_END_LABELS:
        return False
    return len(labels) == 2 or labels[0] in _CODE_ROOTS


_PLACEHOLDER_SPLIT = re.compile(r"(<[A-Z][A-Z_]*_[0-9]+>)")


def _distinctive_profile(profile: str) -> bool:
    """Whether a profile name is unlikely to be an ordinary word (separator, digit or long)."""
    return len(profile) >= 8 or any(c in profile for c in "-_") or any(c.isdigit() for c in profile)


def _profile_pattern(profile: str) -> re.Pattern[str]:
    """Distinctive names are masked as substrings; short common words only as whole words.

    Whole-word matching ends a word at ``.`` or ``-`` unless a word character follows
    (``admin.`` ends a sentence, ``admin.corp`` is a hostname).
    """
    if _distinctive_profile(profile):
        return re.compile(re.escape(profile), re.IGNORECASE)
    return re.compile(rf"(?<![\w.-]){re.escape(profile)}(?![\w-]|\.\w)", re.IGNORECASE)


def hostname_leaks(text: str) -> tuple[str, ...]:
    """Return hostname-shaped tokens not covered by the shared public-safe vocabulary."""
    leaks = []
    for match in _HOST.finditer(text):
        host = match.group(0)
        if match.end() < len(text) and text[match.end()] in "([" and _code_reference(host):
            continue
        labels = host.split(".")
        if len(labels) >= 2 and not _safe_hostname(host):
            leaks.append(host)
    return tuple(leaks)


def _is_ipv6_literal(literal: str) -> bool:
    if _MAC.fullmatch(literal):
        return True
    host = _parse_ip_host(literal)
    try:
        return ipaddress.ip_address(host).version == 6
    except ValueError:
        pass
    try:
        return ipaddress.ip_network(host, strict=False).version == 6
    except ValueError:
        return False


def _ip_literal(token: str) -> str | None:
    for end in range(len(token), 1, -1):
        prefix = token[:end]
        candidates = (prefix.rstrip("."), prefix.rstrip(".:"))
        for literal in dict.fromkeys(candidates):
            if literal and _is_ipv6_literal(literal):
                return literal
    return None


def _is_slice_like_bracketed_candidate(text: str, match: re.Match[str]) -> bool:
    token = match.group(0)
    return (
        match.start() > 0
        and match.end() < len(text)
        and text[match.start() - 1] == "["
        and text[match.end()] == "]"
        and not token.startswith("::")
        and re.fullmatch(r"[0-9:]+", token) is not None
    )


def _is_ipv6_candidate_context(text: str, match: re.Match[str]) -> bool:
    token = match.group(0)
    if not re.search(r"[0-9A-Fa-f]", token):
        return False
    if token.startswith("::") and match.start() > 0:
        previous = text[match.start() - 1]
        if previous == ":" or previous.isalnum() or previous == "_":
            return False
    return not _is_slice_like_bracketed_candidate(text, match)


def contains_ip_literal(text: str) -> bool:
    return any(
        _is_ipv6_candidate_context(text, match) and _ip_literal(match.group(0)) is not None
        for match in _IP_LITERAL_CANDIDATE.finditer(text)
    )


def _is_cidr_prefix_separator(text: str, i: int) -> bool:
    if i <= 0 or text[i] != "/":
        return False
    start = i - 1
    while start >= 0 and text[start] not in " \t\r\n\"'`[](){}<>,;!":
        start -= 1
    candidate_start = start + 1
    prefix_end = i + 1
    while prefix_end < len(text) and text[prefix_end].isdigit():
        prefix_end += 1
    if prefix_end == i + 1:
        return False
    candidate = text[candidate_start:prefix_end]
    return _valid_ip_network(candidate)


def _valid_ip_network(candidate: str) -> bool:
    try:
        ipaddress.ip_network(_parse_ip_host(candidate), strict=False)
    except ValueError:
        return False
    return True


def _plain_path_start(text: str, i: int) -> bool:
    """Use the original filesystem boundaries for text outside a masked path."""
    if i and (text[i - 1].isalnum() or text[i - 1] in "_.-/\\><"):
        return False
    if text.startswith("file://", i):
        return True
    if text.startswith("\\\\", i):
        return _UNC_START.match(text, i) is not None
    if text.startswith("~/", i) or re.match(r"[A-Za-z]:[/\\]", text[i : i + 3]):
        return True
    return (
        text[i] == "/"
        and i + 1 < len(text)
        and text[i + 1] not in "/<>"
        and not _is_cidr_prefix_separator(text, i)
    )


def _trim_plain_path(text: str, start: int, end: int) -> int:
    while end > start and text[end - 1] in _TRAILING_PATH_CHARS:
        if text[end - 1] == ">":
            marker_start = text.rfind("<", start, end)
            if marker_start >= start and _REDACTION_PLACEHOLDER.fullmatch(text, marker_start, end):
                break
        end -= 1
    return end


def _scan_plain_path(text: str, start: int) -> int:
    line_end = len(text)
    for newline in ("\n", "\r"):
        position = text.find(newline, start)
        if position != -1:
            line_end = min(line_end, position)
    if start and text[start - 1] in {'"', "'"}:
        close = text.find(text[start - 1], start, line_end)
        return _trim_plain_path(text, start, line_end if close == -1 else close)

    end = start
    while end < line_end:
        char = text[end]
        if char in {'"', "'", "`"}:
            break
        if char.isspace():
            spaces_end = end
            while spaces_end < line_end and text[spaces_end] == " ":
                spaces_end += 1
            word = _SPACE_WORD.match(text, spaces_end)
            if word is None:
                break
            next_word = word.group()
            if (
                ("/" in next_word or "\\" in next_word)
                and not next_word.startswith(("/", "\\", "~"))
                and not _plain_path_start(text, spaces_end)
            ):
                end = word.end()
                continue
            break
        end += 1
    return _trim_plain_path(text, start, end)


def _plain_private_paths(text: str) -> Iterator[tuple[int, int]]:
    cursor = 0
    for match in _PATH_START.finditer(text):
        start = match.start()
        if start < cursor or not _plain_path_start(text, start):
            continue
        end = _scan_plain_path(text, start)
        if end <= start:
            continue
        cursor = end
        if text[start:end] == "~":
            continue
        marker = _REDACTION_PLACEHOLDER.search(text, start, end)
        if marker is None:
            yield start, end
            continue
        prefix = text[start : marker.start()].removeprefix("file://")
        if not prefix.startswith("~/") and (
            prefix.startswith("/root/")
            or any(segment.lower() in _HOME_DIRS for segment in _split_segments(prefix)[:-1])
        ):
            yield start, end


def _path_starts(text: str) -> Iterator[tuple[str, int, int]]:
    """Find starts independently of the extent or safety of any previous path."""
    # URL separators, tag syntax and separators right after placeholders are not
    # independent starts. A masked filesystem prefix is checked at its '<' instead.
    marker_ends = {m.end() for m in _REDACTION_PLACEHOLDER.finditer(text)}
    continuations = marker_ends | {m.end(1) for m in _PUBLIC_TAGGED_PATH.finditer(text)}
    continuations.update(m.start() + 1 for m in _CLOSE_TAG.finditer(text))
    for match in _URL_PREFIX.finditer(text):
        if not match.group().startswith("file://"):
            continuations.update((text.index(":", match.start(), match.end()) + 1, match.end()))

    for match in _PATH_START.finditer(text):
        start = match.start()
        previous = text[start - 1] if start else ""
        boundary = start
        while boundary and text[boundary - 1] == "_":
            boundary -= 1
        if (boundary and text[boundary - 1].isalnum()) or previous in ("/", "\\"):
            continue
        char = text[start]
        if char == "<":
            while boundary and text[boundary - 1] in _PATH_WORD_PUNCTUATION:
                boundary -= 1
            if start in marker_ends or (
                boundary and (text[boundary - 1].isalnum() or text[boundary - 1] in "/\\")
            ):
                continue
            body = start
            while marker := _REDACTION_PLACEHOLDER.match(text, body):
                body = marker.end()
            if body > start and _PATH_SEPARATOR.match(text, body):
                yield "masked", start, body
        elif char in "/\\":
            if start in continuations or _BACKSLASH_ESCAPE.match(text, start):
                continue
            if (
                start + 1 < len(text)
                and text[start + 1].isdigit()
                and _is_cidr_prefix_separator(text, start)
            ):
                continue
            kind = "network" if text.startswith(("//", "\\\\"), start) else "posix"
            yield kind, start, start
        elif text.startswith("file://", start):
            continuations.add(start + 5)
            yield "file", start, start + 7
        elif char == "~":
            continuations.add(start + 1)
            yield "home", start, start + 1
        else:
            continuations.add(start + 2)
            yield "drive", start, start + 2


def _scan_candidate(text: str, kind: str, start: int, body: int, limit: int) -> int:
    """Read path components without letting quotes claim the rest of the text."""
    position = body
    while separator := _PATH_SEPARATOR.match(text, position, limit):
        word = _PATH_WORD.match(text, separator.end(), limit)
        if word is None:
            break
        position = word.end()
        # Spaces belong to a component only with evidence of a continuation:
        # a following separator or the end of a quoted path.
        extra_end = position
        while spaces := _PATH_SPACES.match(text, extra_end, limit):
            extra = _PATH_WORD.match(text, spaces.end(), limit)
            if extra is None:
                break
            extra_end = extra.end()
            if _PATH_SEPARATOR.match(text, extra_end, limit):
                position = extra_end
                break
            if extra_end < limit and (opener := _PATH_QUOTE_OPENERS.get(text[extra_end])):
                line_start = max(text.rfind("\n", 0, body), text.rfind("\r", 0, body)) + 1
                if text.rfind(opener, line_start, start) != -1 and _has_unmasked_private_path(
                    kind, text[start:position]
                ):
                    return extra_end
    return position


def _split_segments(candidate: str) -> list[str]:
    normalized = candidate.replace("\\\\", "\\").replace("\\", "/")
    return [segment for segment in normalized.split("/") if segment]


def _bare_home_path(candidate: str) -> bool:
    """True when the candidate is a home directory and nothing below it.

    The user name is the only part that identifies a customer machine, so it is the only
    part allowed to collapse to "~". Anything below it goes through the tail rule.
    """
    segments = _split_segments(candidate)
    if len(segments) == 2 and segments[0].lower() in {"users", "home"}:
        return True
    if len(segments) == 3 and segments[0].endswith(":") and segments[1].lower() == "users":
        return True
    return False


def _allowlisted_tail(candidate: str) -> str | None:
    segments = _split_segments(candidate)
    for index in range(len(segments) - 1, -1, -1):
        if segments[index] in {"site-packages", "dist-packages"}:
            return "<PATH>/" + "/".join(segments[index:])
    for index in range(len(segments) - 1, -1, -1):
        if _PYTHON_VERSION_SEGMENT.fullmatch(segments[index]):
            tail = "/".join(segments[index + 1 :])
            return "<stdlib>/" + tail if tail else "<stdlib>"
    for index in range(len(segments) - 1, -1, -1):
        if segments[index] == "drystone":
            return "<PATH>/" + "/".join(segments[index:])
    return None


def _path_replacement(candidate: str) -> str | None:
    """Return the public form of a path candidate, or None if it has no public form."""
    if _bare_home_path(candidate):
        return "~"
    return _allowlisted_tail(candidate)


def _json_path_boundaries(text: str) -> str:
    """Treat serialized controls as path boundaries without changing output offsets."""
    pieces: list[str] = []
    cursor = 0
    for field in _JSON_STRING_FIELD.finditer(text):
        for escape in _JSON_ESCAPE.finditer(text, *field.span("value")):
            if escape["control"]:
                # Unlike a literal backslash pair, a control can end one path and
                # delimit the start of the next. Keep both bytes' positions intact.
                pieces.extend((text[cursor : escape.start()], "\n "))
                cursor = escape.end()
    return "".join([*pieces, text[cursor:]]) if pieces else text


def _independent_paths(text: str) -> Iterator[tuple[str, int, int]]:
    starts = _path_starts(text)
    for (kind, start, body), (_, limit, _) in pairwise(chain(starts, [("", len(text), 0)])):
        end = _scan_candidate(text, kind, start, body, limit)
        if end == body and kind == "file":
            # A file URI may have a raw authority rather than a third slash.
            host = _PATH_WORD.match(text, body, limit)
            if host:
                end = _scan_candidate(text, kind, start, host.end(), limit)
        if end > body:
            yield kind, start, end


def _has_unmasked_private_path(kind: str, candidate: str) -> bool:
    segments = _split_segments(candidate.removeprefix("file://"))
    if kind in {"drive", "home"}:
        segments = segments[1:]
    masked = [bool(_REDACTION_PLACEHOLDER.fullmatch(segment)) for segment in segments]
    if not any(masked):
        return True
    if kind in {"drive", "network"} or (
        kind == "file" and not candidate.removeprefix("file://").startswith("/")
    ):
        return not all(masked)
    if all(masked):
        return False
    if kind in {"posix", "file"} and segments[0].lower() not in _PUBLIC_ROOTS:
        return True
    for index, (segment, is_masked) in enumerate(zip(segments, masked, strict=True)):
        if is_masked:
            continue
        if segment.lower() in _HOME_DIRS:
            if index + 1 == len(segments) or not masked[index + 1]:
                return True
        elif segment not in _PUBLIC_SEGMENTS:
            return True
    return False


def _private_paths(text: str, *, split_raw: bool = False) -> Iterator[tuple[int, int]]:
    """Keep plain-text detection unchanged; check masked paths and adjacent starts strictly."""
    plain = _plain_private_paths(text)
    markers = list(_REDACTION_PLACEHOLDER.finditer(text))
    if not markers and not split_raw:
        yield from plain
        return
    plain = list(plain)
    if not markers and not plain:
        return

    boundaries = _json_path_boundaries(text) if markers else text
    paths = list(_independent_paths(boundaries))
    starts = [start for _, start, _ in paths]
    marker_ends = [marker.end() for marker in markers]
    strict: dict[int, tuple[int, bool]] = {}
    masked_end = 0
    for kind, start, end in paths:
        marker_index = bisect_left(marker_ends, start + 1)
        previous_end = marker_ends[marker_index - 1] if marker_index else 0
        adjacent = max(masked_end, previous_end)
        has_marker = marker_index < len(markers) and marker_ends[marker_index] <= end
        if has_marker or (adjacent and _PATH_GAP.fullmatch(boundaries, adjacent, start)):
            strict[start] = (end, _has_unmasked_private_path(kind, text[start:end]))
        if has_marker:
            masked_end = end

    if split_raw:
        # Do not let a plain span consume multiple independent paths as one replacement.
        for start, end in plain:
            index = bisect_left(starts, start)
            stop = bisect_left(starts, end, lo=index)
            if stop - index > 1 and starts[index] == start:
                parts = [
                    (kind, left, right)
                    for kind, left, right in paths[index:stop]
                    if left in strict or _plain_path_start(text, left)
                ]
                if len(parts) > 1:
                    for kind, left, right in parts:
                        strict[left] = (right, _has_unmasked_private_path(kind, text[left:right]))

    strict_starts = sorted(strict)
    # Strict spans own their components. Preserve the plain scanner everywhere else.
    candidates = {start: (end, True) for start, end in plain} | strict
    cursor = 0
    for start, (end, private) in sorted(candidates.items()):
        if start < cursor:
            continue
        if start not in strict:
            next_strict = bisect_left(strict_starts, start)
            if next_strict < len(strict_starts) and strict_starts[next_strict] < end:
                end = _trim_plain_path(text, start, strict_starts[next_strict])
        if end > start:
            cursor = end
            if private:
                yield start, end


def contains_private_absolute_path(text: str) -> bool:
    """True when text still holds a raw path candidate, even with masked components."""
    return next(_private_paths(text), None) is not None


class Redactor:
    """Bundle-scoped redactor with stable placeholders."""

    def __init__(
        self, *, snapshot_paths: list[Path] | None = None, profiles: list[str] | None = None
    ) -> None:
        self.maps: dict[str, dict[str, str]] = {}
        self.snapshot_paths = {str(p) for p in snapshot_paths or [] if str(p)}
        self.snapshot_names = {p.name for p in snapshot_paths or [] if p.name}
        self.profiles = {p for p in profiles or [] if p}
        self._registered: list[tuple[str, str, str]] = []
        self._registered_set: set[tuple[str, str, str]] = set()
        self._uuid_pool: list[str] = []

    def token(self, kind: str, value: str) -> str:
        table = self.maps.setdefault(kind, {})
        if value not in table:
            table[value] = f"<{kind}_{len(table) + 1}>"
        return table[value]

    def register(self, kind: str, value: str) -> str:
        """Register a known client identifier and return its stable placeholder."""
        if not value or len(value) <= 2:
            return ""
        safe_kind = kind.upper()
        placeholder = self.token(safe_kind, value)
        entry = (safe_kind, value, placeholder)
        if entry not in self._registered_set:
            self._registered.append(entry)
            self._registered_set.add(entry)
        return placeholder

    def mask_accounts(self, text: str) -> str:
        """Replace only AWS account ids (bare or inside ARNs) with stable placeholders."""
        return _ACCOUNT.sub(lambda m: self.token("ACCOUNT", m.group(0)), text)

    def known_identifiers(self) -> tuple[str, ...]:
        """Return placeholders for identifiers explicitly registered by the caller."""
        return tuple(placeholder for _, _, placeholder in self._registered)

    def restore(self, text: str) -> str:
        """Restore known placeholders once, leaving unknown placeholders untouched."""
        replacements = {
            placeholder: original
            for values in self.maps.values()
            for original, placeholder in values.items()
        }
        if not replacements:
            return text
        pattern = re.compile(
            "|".join(re.escape(token) for token in sorted(replacements, key=len, reverse=True))
        )
        restored = pattern.sub(lambda match: replacements[match.group(0)], text)
        return self._unshield_uuids(restored)

    def _registered_replacements(self, text: str) -> str:
        """Replace registered identifiers until nothing changes.

        One longest-first pass is not enough when two identifiers touch: the boundary
        rule keeps ``ab`` from matching inside ``abc``, but once ``c`` became a
        placeholder ``ab`` is a whole token and must be masked too.
        """
        ordered = sorted(self._registered, key=lambda item: (-len(item[1]), item[1]))
        # Shield placeholders, except exact names explicitly registered by the client.
        # Generated placeholders are shielded immediately so they cannot become names.
        shielded: list[str] = []
        registered_names = {original for _kind, original, _ph in self._registered}
        sentinel = "\x00"
        while sentinel in text or any(sentinel in name for name in registered_names):
            sentinel += "\x00"

        def marker(original: str) -> str:
            shielded.append(original)
            return f"{sentinel}{len(shielded) - 1}{sentinel}"

        def shield(match: re.Match[str]) -> str:
            if match.group(0) in registered_names:
                return match.group(0)
            return marker(match.group(0))

        value = _REDACTION_PLACEHOLDER.sub(shield, text)
        for _ in range(4):
            before = value
            for _kind, original, placeholder in ordered:
                value = self._replace_registered_value(value, original, marker(placeholder))
            if value == before:
                break
        for index, original in enumerate(shielded):
            value = value.replace(f"{sentinel}{index}{sentinel}", original)
        return value

    def _replace_registered_value(self, text: str, needle: str, placeholder: str) -> str:
        value = self._replace_registered_variant(text, needle, placeholder)
        escaped = needle.replace("\\", "\\\\").replace('"', '\\"').replace("/", "\\/")
        if escaped != needle:
            value = self._replace_registered_variant(value, escaped, placeholder)
        return value

    def _replace_registered_variant(self, text: str, needle: str, placeholder: str) -> str:
        boundary = r"(?<![A-Za-z0-9])" if len(needle) == 3 else ""
        end_boundary = r"(?![A-Za-z0-9])" if len(needle) == 3 else ""
        pattern = re.compile(rf"{boundary}{re.escape(needle)}{end_boundary}", re.IGNORECASE)
        return pattern.sub(lambda _match: placeholder, text)

    def _replace_literal(self, text: str, needle: str, kind: str) -> str:
        """Replace ``needle`` only when it is really present, so numbering stays meaningful.

        Allocating a placeholder before checking the text would burn ``<SNAPSHOT_1>`` for a value
        that never appears in the report, and every later placeholder of that kind would be off by
        one for nobody's benefit.
        """
        if not needle or needle in {".", ".."}:
            return text
        # Whole path components only: "prod" must not rewrite "production" or "products".
        pattern = re.compile(rf"(?<![\w.-]){re.escape(needle)}(?![\w-]|\.\w)")
        if not pattern.search(text):
            return text
        placeholder = self.token(kind, needle)
        return pattern.sub(lambda _match: placeholder, text)

    def redact(self, text: str) -> str:
        # The pool lives as long as the redactor, so a marker that ended up inside a
        # placeholder map (a KMS key ARN) stays unique and can be restored later.
        def protect_uuid(match: re.Match[str]) -> str:
            self._uuid_pool.append(match.group(0))
            return f"__DRYSTONE_UUID_{len(self._uuid_pool) - 1}__"

        # Keep whole long-secret candidates out of identifier and path matching, then
        # restore them immediately before the existing secret scrubber. One extra linear
        # regex scan avoids splitting candidates across the bounded identifier passes.
        long_tokens: list[str] = []
        sentinel = "\x00"
        while sentinel in text or any(sentinel in name for _, name, _ in self._registered):
            sentinel += "\x00"

        def protect_long_token(match: re.Match[str]) -> str:
            long_tokens.append(match.group(0))
            return f"{sentinel}{len(long_tokens) - 1}{sentinel}"

        value = _LONG_BASE64_LIKE_TOKEN.sub(protect_long_token, text)
        # Registered identifiers go first: a client UUID (KMS key id, request id) that was
        # declared must be tokenised, and only the remaining UUIDs are shielded from the
        # secret scrubber below.
        value = self._registered_replacements(value)
        value = _UUID.sub(protect_uuid, value)
        value = _CIDR_CANDIDATE.sub(self._cidr_replacement, value)
        # Handle absolute paths before rewriting snapshot arguments or their basenames.
        value = self._absolute_paths(value)
        value = self._snapshot_path_args(value)
        for index, original in enumerate(long_tokens):
            value = value.replace(f"{sentinel}{index}{sentinel}", original)
        value = redact_secrets(value)
        for name in sorted(self.snapshot_names, key=lambda v: (-len(v), v)):
            value = self._replace_literal(value, name, "SNAPSHOT")
        value = _PROFILE.sub(
            lambda m: (
                m.group("prefix")
                + (
                    m.group("value")
                    if _REDACTION_PLACEHOLDER.fullmatch(m.group("value"))
                    else self.token("PROFILE", m.group("value"))
                )
            ),
            value,
        )
        for profile in self._ordered_profiles():
            value = self._mask_profile(value, profile)
        value = _ARN.sub(self._arn, value)
        value = _ACCOUNT.sub(lambda m: self.token("ACCOUNT", m.group(0)), value)
        value = _EMAIL.sub(lambda m: self.token("EMAIL", m.group(0)), value)
        value = _IP_LITERAL_CANDIDATE.sub(self._ip_literal_replacement, value)
        value = _IPV4.sub(lambda m: self.token("IP", m.group(0)), value)
        value = _HOST.sub(self._host, value)
        # Safety net: a distinctive name that survives inside an email or host token the
        # structured passes chose to keep readable (file names, code references) is masked now.
        for profile in self._ordered_profiles():
            if _distinctive_profile(profile):
                value = self._mask_profile(value, profile, protect=False)
        # Later structured passes may introduce a masked prefix (for example a host).
        # Apply the same path rules to the final form that the sharing gate will see.
        value = self._unshield_uuids(value)
        return self._absolute_paths(value) if _REDACTION_PLACEHOLDER.search(value) else value

    def _ordered_profiles(self) -> list[str]:
        return sorted(self.profiles, key=lambda v: (-len(v), v))

    def _mask_profile(self, value: str, profile: str, *, protect: bool = True) -> str:
        pattern = _profile_pattern(profile)
        if not pattern.search(value):
            return value
        token = self.token("PROFILE", profile)
        issued = {t for tokens in self.maps.values() for t in tokens.values()}
        distinctive = _distinctive_profile(profile)

        def mask(part: str) -> str:
            # Distinctive names match as substrings: leave email and hostname tokens to their
            # own passes, which mask the whole token instead of splitting it around the name.
            protected = (
                [m.span() for structured in (_EMAIL, _HOST) for m in structured.finditer(part)]
                if distinctive and protect
                else []
            )

            def replace(match: re.Match[str]) -> str:
                start, end = match.span()
                if any(lo < end and start < hi for lo, hi in protected):
                    return match.group(0)
                return token

            return pattern.sub(replace, part)

        # Never rewrite a placeholder this redactor already issued.
        parts = _PLACEHOLDER_SPLIT.split(value)
        return "".join(
            part if index % 2 and part in issued else mask(part) for index, part in enumerate(parts)
        )

    def _unshield_uuids(self, text: str) -> str:
        """Put shielded UUIDs back in text; map keys keep their markers until restore()."""
        value = text
        for index, uuid in enumerate(self._uuid_pool):
            value = value.replace(f"__DRYSTONE_UUID_{index}__", uuid)
        return value

    def _snapshot_path_args(self, text: str) -> str:
        value = text
        for snapshot_path in sorted(self.snapshot_paths, key=lambda v: (-len(v), v)):
            value = self._replace_literal(value, snapshot_path, "SNAPSHOT")
        return value

    def _absolute_paths(self, text: str) -> str:
        pieces: list[str] = []
        cursor = 0
        for start, end in _private_paths(text, split_raw=True):
            candidate = text[start:end]
            public = _path_replacement(candidate)
            if public is not None and contains_private_absolute_path(public):
                public = None
            pieces.append(text[cursor:start])
            pieces.append(public if public is not None else self.token("PATH", candidate))
            cursor = end
        if not pieces:
            return text
        pieces.append(text[cursor:])
        return "".join(pieces)

    def _cidr_replacement(self, match: re.Match[str]) -> str:
        candidate = match.group(0)
        if not _valid_ip_network(candidate):
            return candidate
        return self.token("IP", candidate)

    def _ip_literal_replacement(self, match: re.Match[str]) -> str:
        token = match.group(0)
        if not _is_ipv6_candidate_context(match.string, match):
            return token
        literal = _ip_literal(token)
        if literal is None:
            return token
        return self.token("IP", literal) + token[len(literal) :]

    def _host(self, match: re.Match[str]) -> str:
        host = match.group(0)
        if _safe_hostname(host):
            return host
        if (
            match.end() < len(match.string)
            and match.string[match.end()] in "(["
            and _code_reference(host)
        ):
            return host
        if len(host.split(".")) < 2:
            return host
        return self.token("HOST", host)

    def _arn(self, match: re.Match[str]) -> str:
        partition, service, region, account, resource = match.groups()
        if service == "iam" and account == "aws" and resource.startswith("policy/"):
            head, comma, tail = resource.partition(",")
            if not comma:
                return match.group(0)
            prefix = f"arn:{partition}:{service}:{region}:{account}:{head}{comma}"
            return prefix + self.redact(tail)
        safe_account = (
            self.token("ACCOUNT", account) if account.isdigit() and len(account) == 12 else account
        )
        safe_resource = self._resource(resource)
        return f"arn:{partition}:{service}:{region}:{safe_account}:{safe_resource}"

    def _resource(self, resource: str) -> str:
        if _REDACTION_PLACEHOLDER.fullmatch(resource):
            return resource
        if "/" in resource:
            typ, rest = resource.split("/", 1)
            kind = _RESOURCE_TYPES.get(typ.lower())
            if kind is None:
                return self.token("RESOURCE", resource)
            if _REDACTION_PLACEHOLDER.fullmatch(rest):
                return resource
            return f"{typ}/{self.token(kind, rest)}"
        if ":" in resource:
            typ, rest = resource.split(":", 1)
            kind = _RESOURCE_TYPES.get(typ.lower())
            if kind is None:
                return self.token("RESOURCE", resource)
            if _REDACTION_PLACEHOLDER.fullmatch(rest):
                return resource
            return f"{typ}:{self.token(kind, rest)}"
        return self.token("RESOURCE", resource)


def redact_for_sharing(
    text: str, *, snapshot_paths: list[Path] | None = None, profiles: list[str] | None = None
) -> str:
    return Redactor(snapshot_paths=snapshot_paths, profiles=profiles).redact(text)
