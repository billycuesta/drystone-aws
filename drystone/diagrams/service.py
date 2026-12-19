"""Validate, filter and publish a diagram from local evidence."""

import html
import os
import re
from collections.abc import Callable
from dataclasses import replace
from ipaddress import IPv6Network
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from uuid import uuid4

from drystone.brand import sanitize_text
from drystone.diagrams.evidence import (
    MARKS,
    Issue,
    candidate_fields,
    label_field,
    top_level_issues,
    validate,
)
from drystone.mcp.i18n import engine_text
from drystone.mcp.reading import _current_names, _withhold_rendered_names
from drystone.privacy.account_aliases import mask_tool_accounts
from drystone.privacy.gate import mask_for_model
from drystone.privacy.redact import Redactor
from drystone.project.models import ProjectModel
from drystone.project.snapshots import current_snapshot
from drystone.report.service import _mask_text

Renderer = Callable[[str, dict[str, Any], Path], bytes]
# Browser-recognized schemes are refused even with no payload. For other schemes,
# require an attached payload so punctuation such as "Network: private" remains prose.
_BROWSER_URL = re.compile(
    r"[\\/]{2}|(?<![\w+.-])(?:https?|ftps?|wss?|file|data|javascript|vbscript|blob|"
    r"about|mailto|tel|sms):",
    re.IGNORECASE | re.ASCII,
)
_SCHEME = re.compile(r"(?<![\w+./-])[a-z][a-z0-9+.-]*:(?=[^\s\"'<>),;\]}])", re.I | re.ASCII)
_ARN = re.compile(
    r"(?<![\w-])arn:aws(?:-[a-z0-9-]+)?:[a-z0-9-]+:[a-z0-9-]*:\d{0,12}:[\w+=,.@:/%*?-]+",
    re.ASCII,
)
_IPV6 = re.compile(r"(?<![\w:])[a-fA-F0-9]*:[a-fA-F0-9:]+(?:/\d{1,3})?(?![\w:/])")
_CITATION = re.compile(r"\[\[evidence:[\w.<>-]+/[\w-]+/[\w-]+@[\w-]+\]\]", re.ASCII)
_URL_WHITESPACE = str.maketrans("", "", "\t\n\r")


def _without_ipv6(match: re.Match[str]) -> str:
    try:
        IPv6Network(match[0], strict=False)
    except ValueError:
        return match[0]
    return " "


def _has_url(text: str) -> bool:
    # Also check the form that can reach the renderer after entity/control normalization.
    for value in (text, sanitize_text(html.unescape(text))):
        if _BROWSER_URL.search(value) or _BROWSER_URL.search(value.translate(_URL_WHITESPACE)):
            return True
        literals_removed = _IPV6.sub(_without_ipv6, _ARN.sub(" ", _CITATION.sub(" ", value)))
        if _SCHEME.search(literals_removed):
            return True
    return False


def _contains_url(value: Any) -> bool:
    if isinstance(value, dict):
        return any(_has_url(key) or _contains_url(child) for key, child in value.items())
    if isinstance(value, list):
        return any(_contains_url(child) for child in value)
    return isinstance(value, str) and _has_url(value)


def _url_issues(candidate: dict[str, Any], diagram_type: str) -> list[Issue]:
    fields = candidate_fields(diagram_type)
    issues = []
    for index, (key, value) in enumerate(candidate.items()):
        # Do not echo arbitrary candidate keys, which can carry private or unsafe text.
        element = key if key in fields else f"candidate field [{index}]"
        if _has_url(key):
            issues.append(Issue(element, "external_url"))
            continue
        if isinstance(value, list):
            issues.extend(
                Issue(f"{element}[{i}]", "external_url")
                for i, child in enumerate(value)
                if _contains_url(child)
            )
        elif _contains_url(value):
            issues.append(Issue(element, "external_url"))
    return issues


def _privacy(directory: Path, project: ProjectModel) -> Callable[[str], str]:
    names = _current_names(directory)
    masker = Redactor()

    def filter_text(text: str) -> str:
        text = mask_for_model(sanitize_text(html.unescape(text)))
        # Do not let a user-supplied token invoke the read tool's citation-preservation rule.
        text = text.replace("[[", "((").replace("]]", "))")
        text = _withhold_rendered_names(text, names)
        aliased = mask_tool_accounts(text, directory, project.account_id, project.language)
        return _mask_text(masker, project.account_id, aliased)

    return filter_text


def safe_diagnostics(text: str, directory: Path, project: ProjectModel) -> str:
    return _privacy(directory, project)(text)


def _safe_issues(issues: list[Issue], directory: Path, project: ProjectModel) -> list[Issue]:
    if not any(issue.identifier is not None for issue in issues):
        return issues
    filter_text = _privacy(directory, project)
    results = []
    for issue in issues:
        identifier = issue.identifier
        element = issue.element
        if identifier is not None and not _has_url(identifier):
            value = repr(filter_text(identifier)[:160])
            if issue.reason == "unknown_field":
                element = value
                if issue.expected_field:
                    element += f" → '{issue.expected_field}'"
            else:
                element += f" ({value})"
        results.append(replace(issue, element=element, identifier=None))
    return results


_REFERENCES = frozenset(
    {
        "id",
        "from",
        "to",
        "parent",
        "participant",
        "wraps",
        "focus",
        "mainPath",
        "lane",
        "group",
        "nodeIds",
        "allowedRoots",
        "allowedTerminals",
    }
)


def _filter(
    value: Any, filter_text: Callable[[str], str], ids: dict[str, str], field: str = ""
) -> Any:
    if isinstance(value, dict):
        result = {}
        for key, child in value.items():
            # Never turn an unknown key into a native schema key after evidence validation.
            safe_key = key if filter_text(key) == key else f"withheld-key-{uuid4().hex}"
            result[safe_key] = _filter(child, filter_text, ids, key)
        return result
    if isinstance(value, list):
        return [_filter(item, filter_text, ids, field) for item in value]
    if isinstance(value, str):
        return ids[value] if field in _REFERENCES and value in ids else filter_text(value)
    if type(value) in (int, float):
        # JSON numbers can carry account ids too, including in payloads.
        masked = filter_text(str(value))
        return value if masked == str(value) else masked
    return value


def _identifiers(value: Any, filter_text: Callable[[str], str]) -> dict[str, str]:
    """Keep references intact when an internal identifier itself needs withholding."""
    found: dict[str, str] = {}

    def visit(part: Any) -> None:
        if isinstance(part, dict):
            value = part.get("id")
            if isinstance(value, str) and filter_text(value) != value:
                found.setdefault(value, f"element-{uuid4().hex}")
            for child in part.values():
                visit(child)
        elif isinstance(part, list):
            for child in part:
                visit(child)

    visit(value)
    return found


def _add_markings(candidate: dict, marks: dict[str, str], language: str, diagram_type: str) -> None:
    for element, mark in marks.items():
        key, index = element[:-1].split("[")
        obj = candidate[key][int(index)]
        field = label_field(key)
        obj[field] = f"{MARKS[mark]} {obj[field]}"
        # Use native stroke and label emphasis wherever the element schema allows it.
        # Dataflow stages have no style field; their visible marker is the distinction.
        if key == "phases":
            obj["variant"] = "dashed"
        elif key not in ("stages", "activations") and (diagram_type, key) != (
            "lifecycle",
            "groups",
        ):
            obj["emphasis"] = True
    if marks:
        cards = candidate.setdefault("cards", [])
        if isinstance(cards, list):
            cards.append(
                {
                    "dot": "amber",
                    "title": engine_text("diagram.legend", language),
                    "items": [
                        f"{marker} {engine_text(f'diagram.{mark}', language)}"
                        for mark, marker in MARKS.items()
                        if mark in marks.values()
                    ],
                }
            )


def _publish(directory: Path, content: bytes) -> str:
    """Publish atomically without following a symlink outside the project."""
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    project_fd = os.open(directory, flags)
    try:
        try:
            os.mkdir("diagrams", mode=0o700, dir_fd=project_fd)
        except FileExistsError:
            pass
        folder = os.open("diagrams", flags, dir_fd=project_fd)
        try:
            name = f"diagram-{uuid4()}.html"
            pending = f".{name}.tmp"
            with os.fdopen(
                os.open(pending, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=folder),
                "wb",
            ) as output:
                try:
                    output.write(content)
                    output.flush()
                    os.link(pending, name, src_dir_fd=folder, dst_dir_fd=folder)
                finally:
                    os.unlink(pending, dir_fd=folder)
        finally:
            os.close(folder)
    finally:
        os.close(project_fd)
    return f"diagrams/{name}"


def create_diagram(
    directory: Path,
    project: ProjectModel,
    diagram_type: str,
    candidate: dict[str, Any],
    renderer: Renderer,
) -> tuple[str | None, list[Issue]]:
    # Refuse bad top-level fields before resolving evidence. Check URLs on the intact input.
    issues = top_level_issues(diagram_type, candidate) + _url_issues(candidate, diagram_type)
    if issues:
        return None, _safe_issues(issues, directory, project)
    try:
        snapshot = current_snapshot(directory)
    except (OSError, ValueError):
        snapshot = None
    issues, marks = validate(directory, snapshot, diagram_type, candidate)
    if issues:
        return None, _safe_issues(issues, directory, project)

    _add_markings(candidate, marks, project.language, diagram_type)
    # Accept a top-level title as shorthand, but send only the native meta.title to Archify.
    if "title" in candidate:
        title = candidate.pop("title")
        if isinstance(meta := candidate.setdefault("meta", {}), dict):
            meta.setdefault("title", title)
    filter_text = _privacy(directory, project)
    prepared = _filter(candidate, filter_text, _identifiers(candidate, filter_text))
    # Leave malformed input for finalize to diagnose.
    if isinstance(meta := prepared.get("meta"), dict):
        meta["output"] = "diagram.html"
        meta["feedback_links"] = False
        meta["locale"] = project.language
    with TemporaryDirectory(prefix="drystone-diagram-") as temporary:
        html_bytes = renderer(diagram_type, prepared, Path(temporary))
    return _publish(directory, html_bytes), []
