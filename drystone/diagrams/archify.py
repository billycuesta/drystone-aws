"""Run the installed Archify CLI in a private staging directory."""

import json
import os
import re
import shutil
import signal
import subprocess
from pathlib import Path
from typing import Any

from drystone.diagrams.evidence import ELEMENTS

ARCHIFY_ENV = "DRYSTONE_ARCHIFY"

# Archify's shared template starts with a UTF-8 declaration, before any resource tags.
_HTML_PROLOGUE = re.compile(
    rb"\A(?:\xef\xbb\xbf)?\s*<!doctype html>\s*<html\b[^<>]*>\s*<head>\s*"
    rb"<meta charset=\"UTF-8\"\s*>",
    re.IGNORECASE,
)
# The viewer embeds its code, styles, icons, and fonts. Image exports also use
# document-created blob URLs; there is deliberately no origin or network source.
_OFFLINE_POLICY = (
    b'<meta http-equiv="Content-Security-Policy" content="'
    b"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    b"img-src data: blob:; font-src data:; connect-src 'none'; "
    b"base-uri 'none'; form-action 'none'"
    b'">'
)


class ArchifyUnavailable(Exception):
    """An optional diagram dependency is missing."""


class ArchifyRefused(Exception):
    """Archify did not validate and deliver the submitted candidate."""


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


def _command() -> list[str]:
    location = archify_location()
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
    command = _command()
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
    content = output.read_bytes()
    prologue = _HTML_PROLOGUE.match(content)
    if prologue is None:
        raise ArchifyRefused("Could not install an offline policy in the Archify HTML head.")
    offset = prologue.end()
    return content[:offset] + b"\n  " + _OFFLINE_POLICY + content[offset:]
