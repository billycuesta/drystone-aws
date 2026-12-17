"""Once-a-day check for a newer public Drystone release, printed to the terminal.

Only `drystone audit` and `drystone project list` call this module. It never runs inside
the MCP server, the hooks or the chat. Every failure is silent: the check must never delay
or break the command that ran it.
"""

import importlib.metadata
import json
import os
import re
import threading
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import TextIO
from urllib.parse import unquote, urlparse

from drystone.cli.style import sanitize_text
from drystone.core.files import atomic_write_text
from drystone.mcp.i18n import engine_text
from drystone.project.store import projects_dir

RELEASE_API = "https://api.github.com/repos/billycuesta/drystone-aws/releases/latest"
RELEASE_URL = "https://github.com/billycuesta/drystone-aws/releases/latest"
DISABLE_ENV = "DRYSTONE_NO_UPDATE_CHECK"
CACHE_FILENAME = "update-check.json"
INTERVAL_SECONDS = 24 * 60 * 60
TIMEOUT_SECONDS = 2.0
_MAX_RESPONSE_BYTES = 1024 * 1024
_TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def fetch_latest_version() -> str | None:
    """Return the latest release as "X.Y.Z", or None on any failure. Never raises."""
    try:
        request = urllib.request.Request(
            RELEASE_API,
            headers={
                "User-Agent": "drystone-update-check",
                "Accept": "application/vnd.github+json",
            },
        )
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            payload = json.loads(response.read(_MAX_RESPONSE_BYTES))
        tag = payload.get("tag_name") if isinstance(payload, dict) else None
    except Exception:  # noqa: BLE001 - network, HTTP and JSON failures are all silent
        return None
    match = _TAG.fullmatch(tag) if isinstance(tag, str) else None
    return ".".join(match.groups()) if match else None


def notify_if_outdated(err: TextIO, language: str, *, now: Callable[[], float] = time.time) -> None:
    """Print one line to `err` when a newer release exists. Never raises."""
    try:
        if os.environ.get(DISABLE_ENV) or not err.isatty():
            return
        installed = _parse(_installed_version())
        if installed is None:
            return
        latest = _latest_release(now())
        newest = _parse(latest)
        if latest is None or newest is None or newest <= installed:
            return
        checkout = _editable_checkout()
        print(_message(latest, _format(installed), language, checkout), file=err)
    except Exception:  # noqa: BLE001 - an update notice must never break the command
        return


def _message(latest: str, current: str, language: str, checkout: Path | None) -> str:
    if checkout is not None:
        return engine_text(
            "update.available.checkout",
            language,
            new=latest,
            current=current,
            path=sanitize_text(str(checkout)),
        )
    return engine_text(
        "update.available.release", language, new=latest, current=current, url=RELEASE_URL
    )


def _format(version: tuple[int, int, int]) -> str:
    return ".".join(str(part) for part in version)


def _parse(text: object) -> tuple[int, int, int] | None:
    match = _VERSION.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        return None
    major, minor, patch = (int(part) for part in match.groups())
    return major, minor, patch


def _installed_version() -> str | None:
    try:
        return importlib.metadata.version("drystone")
    except importlib.metadata.PackageNotFoundError:
        return None


def _editable_checkout() -> Path | None:
    """Local checkout of an editable install, from its direct_url.json; None otherwise."""
    try:
        raw = importlib.metadata.distribution("drystone").read_text("direct_url.json")
    except importlib.metadata.PackageNotFoundError:
        return None
    info = json.loads(raw) if raw else None
    if not isinstance(info, dict):
        return None
    dir_info = info.get("dir_info")
    if not isinstance(dir_info, dict) or dir_info.get("editable") is not True:
        return None
    url = info.get("url")
    parsed = urlparse(url) if isinstance(url, str) else None
    if parsed is None or parsed.scheme != "file" or parsed.netloc not in ("", "localhost"):
        return None
    path = Path(unquote(parsed.path))
    return path if path.is_dir() else None


def _latest_release(now: float) -> str | None:
    """Cached latest version when checked within a day; otherwise one fresh check."""
    path = projects_dir().parent / CACHE_FILENAME
    fresh, cached = _read_cache(path, now)
    if fresh:
        return cached
    latest = _fetch_with_deadline()
    try:
        atomic_write_text(
            path, json.dumps({"checked_at": now, "latest": latest}) + "\n", mode=0o600
        )
    except OSError:
        pass  # Without a cache the next run simply checks again.
    return latest


def _read_cache(path: Path, now: float) -> tuple[bool, str | None]:
    """Return (fresh, latest). A missing, damaged or old cache is not fresh."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, None
    if not isinstance(data, dict):
        return False, None
    checked_at = data.get("checked_at")
    latest = data.get("latest")
    if isinstance(checked_at, bool) or not isinstance(checked_at, int | float):
        return False, None
    if not 0 <= now - checked_at < INTERVAL_SECONDS:
        return False, None
    if latest is not None and _parse(latest) is None:
        return False, None
    return True, latest


def _fetch_with_deadline() -> str | None:
    """Run the fetch in a daemon thread so a stalled DNS lookup cannot exceed the deadline."""
    result: list[str | None] = [None]

    def run() -> None:
        try:
            result[0] = fetch_latest_version()
        except Exception:  # noqa: BLE001 - keep the worker quiet on any failure
            result[0] = None

    worker = threading.Thread(target=run, name="drystone-update-check", daemon=True)
    worker.start()
    worker.join(TIMEOUT_SECONDS)
    return None if worker.is_alive() else result[0]
