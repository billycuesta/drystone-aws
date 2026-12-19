"""Auditor-provided framework references: local, per-phase reference material only."""

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.resolve import Elicit, ElicitationResult, Resolve
from pydantic import BaseModel, Field, StrictInt, create_model

from drystone.core.files import atomic_write_text
from drystone.logbook.store import append, read_logbook
from drystone.mcp.confirm import (
    accepted_reply,
    ask_confirmation,
    confirmation_value,
    protect_confirmation,
)
from drystone.mcp.i18n import engine_text
from drystone.mcp.reading import _resolve_phase_id, _wrapped
from drystone.mcp.review_focus import (
    evidence_types,
    missing_resources,
    review_run_open,
    sorted_evidence_types,
)
from drystone.phases.loader import get_phase
from drystone.privacy.gate import model_gate
from drystone.project.models import resolve_project_language
from drystone.project.snapshots import current_snapshot
from drystone.project.store import load_project, project_dir

MAX_BYTES = 2 * 1024 * 1024
# Prepared value when the reference dialog was not shown: no choice was made, so never "without".
NOT_OFFERED = "not_offered"
# Bundled references ship next to the installed package, as the launcher's plugins folder does.
FRAMEWORKS_DIR = Path(__file__).resolve().parents[2] / "frameworks"
# Supported project frameworks (casefolded names) and the folder of their bundled references.
BUNDLED_FOLDERS = {"pci dss v4.0.1": "pci-dss-4.0.1-aws"}


def _focus_schema() -> dict:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["evidence"],
        "properties": {
            "evidence": {
                "type": "array",
                "minItems": 1,
                "items": {"type": "string", "enum": list(sorted_evidence_types())},
            },
            "resources": {
                "type": "array",
                "minItems": 1,
                "items": {"type": "string", "minLength": 1},
            },
        },
    }


def schema() -> dict:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["framework", "version", "controls"],
        "properties": {
            "framework": {"type": "string", "minLength": 1},
            "version": {"type": "string", "minLength": 1},
            "review_focus": _focus_schema(),
            "controls": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["id", "text"],
                    "properties": {
                        "id": {"type": "string", "minLength": 1},
                        "text": {"type": "string", "minLength": 1},
                        "requirement": {"type": "string", "minLength": 1},
                        "title": {"type": "string"},
                        "guidance": {"type": "string"},
                        "testing_procedures": {"type": "array", "items": {"type": "string"}},
                        "review_focus": _focus_schema(),
                    },
                },
            },
        },
    }


EXAMPLE = {
    "framework": "Example framework",
    "version": "1",
    "review_focus": {"evidence": ["ec2/network_acls"]},
    "controls": [
        {"id": "example:1", "text": "Synthetic example control.", "requirement": "Example group 1"}
    ],
}


def dialog_schema() -> str:
    return (
        'JSON: {"framework": non-empty string, "version": non-empty string, '
        'optional "review_focus": {"evidence": non-empty array of valid evidence types, '
        'optional "resources": non-empty array of identifier strings}, '
        '"controls": non-empty array of {"id": non-empty string, "text": non-empty string, '
        'optional "requirement": non-empty string, optional "title" and "guidance": strings, '
        'optional "testing_procedures": array of strings, optional "review_focus" that '
        "replaces the top-level one for that control}}. "
        "Unique ids; no other fields; file up to 2 MB.\n"
        "Valid evidence types: "
        + ", ".join(sorted_evidence_types())
        + ".\n"
        + json.dumps(EXAMPLE, ensure_ascii=False)
    )


def schema_output() -> str:
    return (
        "Framework reference JSON schema:\n"
        + json.dumps(schema(), indent=2)
        + ("\nSynthetic example:\n" + json.dumps(EXAMPLE, indent=2) + "\n")
        + engine_text("framework.focus_rule", "en")
        + "\n"
        + engine_text("framework.focus_rule", "es")
        + "\n"
    )


class ReferenceError(ValueError):
    def __init__(self, path: str, reason: str, requirement_id: str = "") -> None:
        self.path, self.reason, self.requirement_id = path, reason, requirement_id


def _focus(value: object, path: str, req_id: str) -> dict:
    def fail(location: str, reason: str) -> None:
        raise ReferenceError(location, reason, req_id)

    if not isinstance(value, dict):
        fail(path, "object")
    for key in value:
        if key not in {"evidence", "resources"}:
            fail(f"{path}.{key}", "unknown")
    if "evidence" not in value:
        fail(f"{path}.evidence", "required")
    evidence = value["evidence"]
    if not isinstance(evidence, list) or not evidence:
        fail(f"{path}.evidence", "nonempty_list")
    for index, key in enumerate(evidence):
        if not isinstance(key, str) or not key.strip():
            fail(f"{path}.evidence[{index}]", "nonempty")
        if key not in evidence_types():
            fail(f"{path}.evidence[{index}]", "evidence_type")
    if "resources" in value:
        resources = value["resources"]
        if not isinstance(resources, list) or not resources:
            fail(f"{path}.resources", "nonempty_list")
        for index, identifier in enumerate(resources):
            if not isinstance(identifier, str) or not identifier.strip():
                fail(f"{path}.resources[{index}]", "nonempty")
    return value


def validate(data: object) -> dict:
    def fail(path: str, reason: str, req_id: str = "") -> None:
        raise ReferenceError(path, reason, req_id)

    def obj(value: object, path: str, keys: set[str], required: set[str], req_id="") -> dict:
        if not isinstance(value, dict):
            fail(path or "reference", "object", req_id)
        for key in value:
            if key not in keys:
                fail(f"{path}.{key}" if path else key, "unknown", req_id)
        for key in required:
            if key not in value:
                fail(f"{path}.{key}" if path else key, "required", req_id)
        return value

    if isinstance(data, dict) and "requirements" in data and "controls" not in data:
        fail("requirements", "renamed")
    root = obj(
        data,
        "",
        {"framework", "version", "controls", "review_focus"},
        {"framework", "version", "controls"},
    )
    for key in ("framework", "version"):
        if not isinstance(root[key], str) or not root[key].strip():
            fail(key, "nonempty")
    if "review_focus" in root:
        _focus(root["review_focus"], "review_focus", "")
    rows = root["controls"]
    if not isinstance(rows, list) or not rows:
        fail("controls", "nonempty_list")
    seen: set[str] = set()
    for index, value in enumerate(rows):
        path = f"controls[{index}]"
        req_id = value.get("id", "") if isinstance(value, dict) else ""
        req_id = req_id if isinstance(req_id, str) else ""
        row = obj(
            value,
            path,
            {
                "id",
                "text",
                "requirement",
                "title",
                "guidance",
                "testing_procedures",
                "review_focus",
            },
            {"id", "text"},
            req_id,
        )
        for key in ("id", "text"):
            if not isinstance(row[key], str) or not row[key].strip():
                fail(f"{path}.{key}", "nonempty", req_id)
        if row["id"] in seen:
            fail(f"{path}.id", "duplicate", req_id)
        seen.add(row["id"])
        if "requirement" in row and (
            not isinstance(row["requirement"], str) or not row["requirement"].strip()
        ):
            fail(f"{path}.requirement", "nonempty", req_id)
        for key in ("title", "guidance"):
            if key in row and not isinstance(row[key], str):
                fail(f"{path}.{key}", "string", req_id)
        if "testing_procedures" in row:
            values = row["testing_procedures"]
            if not isinstance(values, list):
                fail(f"{path}.testing_procedures", "list", req_id)
            for i, item in enumerate(values):
                if not isinstance(item, str):
                    fail(f"{path}.testing_procedures[{i}]", "string", req_id)
        if "review_focus" in row:
            _focus(row["review_focus"], f"{path}.review_focus", req_id)
    return root


class _Selection(BaseModel):
    decision: Literal["reuse", "replace", "without"] = Field(title="Decision")
    path: str = Field(default="", title="JSON file path")


_PROJECT_VERSION = re.compile(r"(.+?)\s+[vV]?(\d[\w.\-]*)")
_QUALIFIER = re.compile(r"\s*\(.*\)\s*$")


def _name(text: str) -> str:
    return " ".join(text.split()).casefold()


def _version(text: str) -> str:
    bare = _QUALIFIER.sub("", text).strip()
    if bare[:1] in ("v", "V"):
        bare = bare[1:]
    return bare.strip().casefold()


def _matches_project(data: dict, framework: str) -> bool:
    if framework in {data["framework"], f"{data['framework']} {data['version']}"}:
        return True
    # Project frameworks read "<name> v<version>"; references carry name and version apart.
    project = _PROJECT_VERSION.fullmatch(framework.strip())
    if project is None:
        return False
    return _name(data["framework"]) == _name(project[1]) and _version(data["version"]) == _version(
        project[2]
    )


def not_offered(selection: object) -> bool:
    """The dialog was not shown: the SDK wraps a resolver that returned None as an accepted None."""
    return (
        getattr(selection, "action", None) == "accept" and getattr(selection, "data", None) is None
    )


class _Match(BaseModel):
    decision: Literal["accept", "decline"] = Field(default="decline", title="Decision")


def _reference_path(directory: Path, phase_id: str) -> Path:
    # get_phase enforces catalog IDs before they become filesystem components.
    get_phase(phase_id)
    return directory / "framework_references" / f"{phase_id}.json"


def _read_refs(directory: Path):
    folder = directory / "framework_references"
    if not folder.exists() or folder.is_symlink():
        return
    for path in sorted(folder.glob("*.json")):
        if path.is_symlink() or not path.stem.startswith("phase-") or not path.stem[6:].isdigit():
            continue
        try:
            stored = json.loads(path.read_text(encoding="utf-8"))
            yield path.stem, validate(stored["reference"])
        except (OSError, ValueError, KeyError, TypeError):
            continue


def _current_view(directory: Path):
    try:
        return current_snapshot(directory)
    except (OSError, ValueError):
        return None


def reference_for_phase(directory: Path, phase_id: str) -> tuple[dict, str] | None:
    """Validated saved copy and its load hash; never return it as client evidence."""
    path = _reference_path(directory, phase_id)
    if path.is_symlink() or path.parent.is_symlink():
        return None
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
        data = validate(stored["reference"])
        digest = stored["source_hash"]
        if not isinstance(digest, str) or not digest:
            return None
        return data, digest
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _file_digest(path: Path) -> str | None:
    """SHA-256 of a readable, non-empty file within the size limit; None otherwise."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
    except OSError:
        return None
    if not raw or len(raw) > MAX_BYTES:
        return None
    return hashlib.sha256(raw).hexdigest()


def bundled_path(framework: str, phase_id: str) -> Path | None:
    """The bundled reference file of a phase for a supported project framework, if shipped."""
    folder = BUNDLED_FOLDERS.get(_name(framework))
    if folder is None:
        return None
    path = FRAMEWORKS_DIR / folder / f"{phase_id}.json"
    if path.is_symlink() or path.parent.is_symlink() or not path.is_file():
        return None
    return path


def _bundled_changed(path: Path, framework: str) -> bool:
    """The phase's reference was loaded from the bundled file, which has since changed."""
    bundled = bundled_path(framework, path.stem)
    if bundled is None or path.is_symlink() or path.parent.is_symlink():
        return False
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(stored, dict) or stored.get("origin") != "bundled":
        return False
    current = _file_digest(bundled)
    return current is not None and current != stored.get("source_hash")


def register_framework_tools(server: MCPServer, slug: str, root: Path) -> tuple:

    def language() -> str:
        return resolve_project_language(load_project(slug, base=root).language)

    protect_confirmation(
        server,
        "framework_load",
        unavailable=lambda: engine_text("framework.confirmation_unavailable", language()),
        chained=True,
    )

    def location(phase_id: str | StrictInt) -> Path:
        project = load_project(slug, base=root)
        resolved = _resolve_phase_id(phase_id, project)
        return _reference_path(project_dir(slug, base=root), resolved)

    def run_open(phase_id: str | StrictInt) -> bool:
        """A review run is open for the phase: its reference may not be loaded or replaced."""
        path = location(phase_id)
        directory = path.parent.parent
        return review_run_open(
            read_logbook(directory), directory, path.stem, reference_for_phase(directory, path.stem)
        )

    async def choose(phase_id: str | StrictInt) -> Elicit[_Selection] | None:
        if run_open(phase_id):
            return None
        path = location(phase_id)
        lang = language()
        message = engine_text(
            "framework.dialog",
            lang,
            schema=dialog_schema(),
            focus_rule=engine_text("framework.focus_rule", lang),
            existing=engine_text(
                "framework.existing" if path.exists() else "framework.missing", lang
            ),
        )
        framework = load_project(slug, base=root).framework
        bundled = bundled_path(framework, path.stem)
        if bundled is None:
            return ask_confirmation(message, _Selection)
        # With a bundled reference the dialog proposes it: reuse once loaded, else replace.
        loaded = reference_for_phase(path.parent.parent, path.stem) is not None
        # Model-bound text may not carry absolute paths: name the file relative to the install.
        shown = bundled.relative_to(FRAMEWORKS_DIR.parent).as_posix()
        message += "\n" + engine_text("framework.bundled", lang, path=shown)
        if _bundled_changed(path, framework):
            message += "\n" + engine_text("framework.bundled_changed", lang)
        selection = create_model(
            "_BundledSelection",
            __base__=_Selection,
            decision=(
                Literal["reuse", "replace", "without"],
                Field(default="reuse" if loaded else "replace", title="Decision"),
            ),
            path=(str, Field(default=str(bundled), title="JSON file path")),
        )
        return ask_confirmation(message, selection)

    def prepare(
        phase_id: str | StrictInt,
        selection: Annotated[ElicitationResult[_Selection], Resolve(choose)],
    ):
        if not_offered(selection):
            return NOT_OFFERED
        reply = accepted_reply(selection)
        if reply is None or reply.decision == "without":
            return None
        path = location(phase_id)
        if reply.decision == "reuse":
            try:
                if path.is_symlink():
                    raise ValueError("unsafe reference")
                stored = json.loads(path.read_text(encoding="utf-8"))
                validate(stored["reference"])
                if not isinstance(stored["source_hash"], str) or not stored["loaded_at"]:
                    raise ValueError("incomplete reference")
            except ReferenceError as exc:
                return exc if exc.reason == "renamed" else ReferenceError("reference", "replace")
            except (OSError, ValueError, KeyError, TypeError):
                return ReferenceError("reference", "replace")
            return "reuse"
        try:
            if reply.path.strip():
                source = Path(reply.path).expanduser()
            else:
                # An empty path under replace loads the phase's bundled reference, if shipped.
                bundled = bundled_path(load_project(slug, base=root).framework, path.stem)
                if bundled is None:
                    raise ReferenceError("file", "unreadable")
                source = bundled
            if source.is_symlink() or not source.is_file():
                raise ReferenceError("file", "unreadable")
            with source.open("rb") as handle:
                raw = handle.read(MAX_BYTES + 1)
            if not raw:
                raise ReferenceError("file", "empty")
            if len(raw) > MAX_BYTES:
                raise ReferenceError("file", "oversized")
            data = validate(json.loads(raw))
            return data, hashlib.sha256(raw).hexdigest()
        except (OSError, UnicodeError, json.JSONDecodeError):
            return ReferenceError("file", "invalid")
        except ReferenceError as exc:
            return exc

    async def mismatch(
        phase_id: str | StrictInt, prepared: Annotated[object, Resolve(prepare)]
    ) -> Elicit[_Match] | None:
        if not isinstance(prepared, tuple):
            return None
        data, digest = prepared
        project = load_project(slug, base=root)
        if _matches_project(data, project.framework):
            return None
        message = engine_text(
            "framework.mismatch",
            language(),
            framework=data["framework"],
            version=data["version"],
            expected=project.framework,
        )
        return ask_confirmation(message, _Match)

    @server.tool(structured_output=False)
    def framework_load(
        phase_id: str | StrictInt,
        selection: Annotated[ElicitationResult[_Selection], Resolve(choose)],
        prepared: Annotated[object, Resolve(prepare)],
        confirmation: Annotated[ElicitationResult[_Match], Resolve(mismatch)],
    ) -> str:
        """Ask the auditor to load, reuse or skip a framework reference for one phase."""
        lang = language()
        if run_open(phase_id):
            return engine_text("framework.open_run_refused", lang)
        if prepared == NOT_OFFERED:
            return engine_text("framework.not_offered", lang)
        if prepared is None:
            return engine_text("framework.without", lang)
        if isinstance(prepared, ReferenceError):
            return engine_text(
                "framework.error",
                lang,
                path=confirmation_value(prepared.path)[1:-1],
                requirement_id=confirmation_value(prepared.requirement_id or "—")[1:-1],
                reason=engine_text("framework.reason." + prepared.reason, lang),
            )
        if prepared == "reuse":
            return engine_text("framework.reused", lang)
        data, digest = prepared
        project = load_project(slug, base=root)
        if not _matches_project(data, project.framework):
            answer = accepted_reply(confirmation)
            if (
                answer is None
                or answer.decision != "accept"
                or "decision" not in answer.model_fields_set
            ):
                return engine_text("framework.without", lang)
        path = location(phase_id)
        if path.is_symlink() or path.parent.is_symlink():
            return engine_text(
                "framework.error",
                lang,
                path="reference",
                requirement_id="—",
                reason=engine_text("framework.reason.unreadable", lang),
            )
        loaded = datetime.now(UTC)
        bundled = bundled_path(project.framework, path.stem)
        origin = (
            "bundled" if bundled is not None and _file_digest(bundled) == digest else "provided"
        )
        payload = {
            "reference": data,
            "source_hash": digest,
            "origin": origin,
            "loaded_at": loaded.isoformat(),
        }
        previous = path.read_bytes() if path.exists() else None
        try:
            path.parent.mkdir(mode=0o700, exist_ok=True)
            atomic_write_text(path, json.dumps(payload, ensure_ascii=False) + "\n", mode=0o600)
        except OSError:
            if previous is None:
                path.unlink(missing_ok=True)
            elif path.exists() and path.read_bytes() != previous:
                atomic_write_text(path, previous.decode("utf-8"), mode=0o600)
            return engine_text("framework.write_failed", lang)
        try:
            append(
                path.parent.parent,
                {
                    "type": "framework_reference_loaded",
                    "phase_id": path.stem,
                    "framework": data["framework"],
                    "version": data["version"],
                    "source_hash": digest,
                    "loaded_at": loaded,
                },
            )
        except (OSError, ValueError):
            if previous is None:
                path.unlink()
            else:
                atomic_write_text(path, previous.decode("utf-8"), mode=0o600)
            return engine_text("framework.write_failed", lang)
        notice = engine_text("framework.loaded", lang)
        missing = missing_resources(path.parent.parent, data, _current_view(path.parent.parent))
        if missing:
            notice += "\n" + engine_text(
                "framework.resource_warning",
                lang,
                ids=", ".join(confirmation_value(resource)[1:-1] for resource in missing),
            )
        return notice

    @server.tool(structured_output=False)
    def framework_control(id: str, page: int = 1, page_size: int = 20) -> str:
        """Read a loaded framework control by id (reference, not client evidence)."""
        return consult(id, search=False, page=page, page_size=page_size)

    @server.tool(structured_output=False)
    def framework_search(query: str, page: int = 1, page_size: int = 20) -> str:
        """Search locally loaded framework reference controls by keyword."""
        return consult(query, search=True, page=page, page_size=page_size)

    def consult(term: str, *, search: bool, page: int, page_size: int) -> str:
        lang = language()
        if page < 1 or not 1 <= page_size <= 100 or not term.strip():
            return engine_text("framework.invalid_query", lang)
        refs = list(_read_refs(project_dir(slug, base=root)))
        if not refs:
            return engine_text("framework.none", lang)
        matches = [
            (phase, ref, row)
            for phase, ref in refs
            for row in ref["controls"]
            if (
                term.casefold() in json.dumps(row, ensure_ascii=False).casefold()
                if search
                else row["id"] == term
            )
        ]
        if not matches:
            return engine_text("framework.no_match", lang)
        lines = [
            _wrapped(
                "framework reference",
                engine_text(
                    "framework.label",
                    lang,
                    framework=ref["framework"],
                    version=ref["version"],
                    phase=phase,
                )
                + "\n"
                + json.dumps(row, ensure_ascii=False),
            )
            for phase, ref, row in matches[(page - 1) * page_size : page * page_size]
        ]
        response = "\n".join(lines) or engine_text("framework.no_match", lang)
        model_gate(response)
        return response

    # The automatic review reuses the same dialog, validation, mismatch and save path.
    return choose, prepare, mismatch, framework_load
