"""Run the installed Archify CLI in a private staging directory."""

import base64
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from drystone.diagrams.evidence import ELEMENTS

ARCHIFY_ENV = "DRYSTONE_ARCHIFY"

# Archify's shared template starts with a UTF-8 declaration, before any resource tags.
_HTML_PROLOGUE = re.compile(
    rb"\A(?:\xef\xbb\xbf)?[\t\n\f\r ]*<!doctype html>[\t\n\f\r ]*"
    rb'<html(?:[\t\n\f\r ]+[a-z][a-z0-9-]*="[^"<>]*")*>[\t\n\f\r ]*'
    rb'<head>[\t\n\f\r ]*<meta charset="UTF-8"[\t\n\f\r ]*>',
    re.IGNORECASE,
)
# The viewer embeds its code, styles, icons, and fonts. Image exports also use
# document-created blob URLs; there is deliberately no origin or network source.
_OFFLINE_POLICY = (
    b'<meta http-equiv="Content-Security-Policy" content="'
    b"default-src 'none'; script-src %s; style-src 'unsafe-inline'; "
    b"img-src data: blob:; font-src data:; connect-src 'none'; "
    b"base-uri 'none'; form-action 'none'"
    b'">'
)


class ArchifyUnavailable(Exception):
    """An optional diagram dependency is missing."""


class ArchifyRefused(Exception):
    """Archify did not validate and deliver the submitted candidate."""


_SCRIPT_EDGE = re.compile(r"</?script(?=[\t\n\f />]|$)", re.ASCII | re.IGNORECASE)
_JSON_SCRIPT = re.compile(
    r'<script (?:id="(archify-[a-z0-9-]+)" type="application/json"|'
    r'type="application/json" id="(archify-[a-z0-9-]+)")>'
)
_POLICY_ERROR = "Could not safely hash the Archify HTML scripts for an offline policy."


class _Scripts(HTMLParser):
    """Recognize the shared template's script markup, not arbitrary HTML scripts."""

    CDATA_CONTENT_ELEMENTS = (*HTMLParser.CDATA_CONTENT_ELEMENTS, "title")

    def __init__(self) -> None:
        super().__init__()
        self.all: list[str] = []
        self.classic: list[str] = []
        self.data_ids: set[str] = set()
        self.current: str | None = None
        self.parts: list[str] = []
        self.foreign_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # The installed viewer registers its listeners in JavaScript. Do not
        # authorize inline handlers, even if a future renderer emits them.
        if any(name.startswith("on") for name, _ in attrs):
            raise ArchifyRefused(_POLICY_ERROR)
        if tag in ("svg", "math"):
            self.foreign_depth += 1
        if tag != "script":
            return
        raw = self.get_starttag_text() or ""
        data = _JSON_SCRIPT.fullmatch(raw)
        if self.foreign_depth or (raw != "<script>" and data is None):
            raise ArchifyRefused(_POLICY_ERROR)
        self.current = (data[1] or data[2]) if data else ""

    def handle_endtag(self, tag: str) -> None:
        if tag in ("svg", "math"):
            self.foreign_depth -= 1
        if tag != "script":
            return
        if self.current is None:
            raise ArchifyRefused(_POLICY_ERROR)
        source = "".join(self.parts)
        if "<!--" in source:  # HTML script-data escape states are not supported.
            raise ArchifyRefused(_POLICY_ERROR)
        if self.current:
            if self.current in self.data_ids or "<" in source:
                raise ArchifyRefused(_POLICY_ERROR)
            json.loads(source)
            self.data_ids.add(self.current)
        else:
            self.classic.append(source)
        self.all.append(source)
        self.parts.clear()
        self.current = None

    def handle_data(self, data: str) -> None:
        if self.current is not None:
            self.parts.append(data)


def _scripts(content: bytes) -> _Scripts:
    # Browser input preprocessing converts CRLF and CR to LF before hashing.
    text = content.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    if "\0" in text:
        raise ArchifyRefused(_POLICY_ERROR)
    parser = _Scripts()
    parser.feed(text)
    parser.close()
    # Refuse ambiguous boundaries, e.g. a script-like tag hidden in a comment,
    # attribute or other raw text, instead of guessing at the browser's parse.
    if parser.current is not None or len(_SCRIPT_EDGE.findall(text)) != 2 * len(parser.all):
        raise ArchifyRefused(_POLICY_ERROR)
    return parser


def _offline_html(content: bytes, template: Path) -> bytes:
    prologue = _HTML_PROLOGUE.match(content)
    if prologue is None:
        raise ArchifyRefused("Could not install an offline policy in the Archify HTML head.")
    try:
        # Classic scripts are static in Archify's shared template. Do not sign
        # executable text introduced by candidate interpolation or new markup.
        trusted = _scripts(template.read_bytes()).classic
        scripts = _scripts(content)
    except (OSError, ValueError, RecursionError, AssertionError) as exc:
        # HTMLParser on older Python versions asserts on some malformed declarations.
        raise ArchifyRefused(_POLICY_ERROR) from exc
    if not trusted or scripts.classic != trusted:
        raise ArchifyRefused(_POLICY_ERROR)
    hashes = [base64.b64encode(hashlib.sha256(source.encode()).digest()) for source in scripts.all]
    policy = _OFFLINE_POLICY % b" ".join(b"'sha256-" + digest + b"'" for digest in hashes)
    offset = prologue.end()
    return content[:offset] + b"\n  " + policy + content[offset:]


def archify_location() -> Path:
    configured = os.environ.get(ARCHIFY_ENV)
    if configured:
        location = Path(configured).expanduser().resolve()
    elif executable := shutil.which("archify"):
        location = Path(executable).resolve()
    else:
        location = Path.home() / ".claude" / "skills" / "archify" / "bin" / "archify.mjs"
    if not location.is_file():
        raise ArchifyUnavailable
    return location


def _command(location: Path) -> list[str]:
    node = shutil.which("node")
    if not node:
        raise ArchifyUnavailable
    if location.suffix in {".mjs", ".js", ".cjs"}:
        return [node, str(location)]
    if not os.access(location, os.X_OK):
        raise ArchifyUnavailable
    return [str(location)]


def _failure(receipt: dict[str, Any], diagram_type: str) -> str:
    messages = []
    for diagnostic in receipt.get("diagnostics", []) or []:
        if not isinstance(diagnostic, dict):
            continue
        if diagnostic.get("code") == "viewer/chrome-unavailable":
            raise ArchifyUnavailable
        message = ": ".join(
            str(diagnostic[key]) for key in ("code", "message") if key in diagnostic
        )
        fixes = diagnostic.get("supportedFixes")
        if isinstance(fixes, list):
            message += " " + "; ".join(str(fix) for fix in fixes[:2])
        subject = diagnostic.get("subject")
        pointer = subject.get("path") if isinstance(subject, dict) else None
        if isinstance(pointer, str) and re.fullmatch(r"(?:/[\w-]+)+", pointer):
            _, top, *_ = pointer.split("/")
            if top in (
                "meta",
                "layout",
                "cards",
                *(k for group in ELEMENTS[diagram_type] for k in group),
            ):
                # Preserve candidate locations without passing them through as absolute paths.
                field = pointer[1:].replace("/", ".")
                message = message.replace(pointer, field)
        if message.strip():
            messages.append(message[:700])
    return "\n".join(messages[:8]) or str(receipt.get("error") or "")[:700]


def render_archify(diagram_type: str, candidate: dict[str, Any], staging: Path) -> bytes:
    location = archify_location()
    command = _command(location)
    source = staging / "candidate.json"
    source.write_text(json.dumps(candidate, ensure_ascii=False, allow_nan=False), encoding="utf-8")
    args = [*command, "finalize", diagram_type, source.name, "diagram.html", "--json"]
    args += ["--browser-check", "--no-update-notice"]
    meta = candidate.get("meta")
    profile = meta.get("quality_profile") if isinstance(meta, dict) else None
    if profile in ("standard", "showcase"):
        args += ["--quality", profile]
    # Finalize's update check is separate from the on-page update notice.
    env = {key: value for key, value in os.environ.items() if not key.startswith("AWS_")}
    env["ARCHIFY_UPDATE_CHECK_DISABLED"] = "1"
    try:
        process = subprocess.Popen(
            args,
            cwd=staging,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except (FileNotFoundError, PermissionError) as exc:
        raise ArchifyUnavailable from exc
    with process:
        try:
            stdout, _ = process.communicate(timeout=150)
        except subprocess.TimeoutExpired as exc:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate()
            raise ArchifyRefused from exc
    try:
        parsed = json.loads(stdout)
        receipt = parsed if isinstance(parsed, dict) else {}
    except (ValueError, UnicodeError):
        receipt = {}
    output = staging / "diagram.html"
    if process.returncode or receipt.get("ok") is not True or not output.is_file():
        raise ArchifyRefused(_failure(receipt, diagram_type).replace(str(staging) + os.sep, ""))
    browser = receipt.get("browserCheck")
    if not isinstance(browser, dict) or browser.get("ran") is not True:
        raise ArchifyUnavailable
    return _offline_html(output.read_bytes(), location.parent.parent / "assets" / "template.html")
