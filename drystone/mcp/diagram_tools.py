"""MCP tools to create and list evidence-backed diagrams."""

import asyncio
import hashlib
import json
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from drystone.ai.safety import CredentialLeakError
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.diagrams.archify import ArchifyRefused, ArchifyUnavailable, render_archify
from drystone.diagrams.evidence import ELEMENTS, Issue, _citation
from drystone.diagrams.service import create_diagram, safe_diagnostics
from drystone.logbook.citations import read_snapshot_entry
from drystone.logbook.models import DiagramCreated, EntryType
from drystone.logbook.store import append, read_logbook
from drystone.mcp.i18n import engine_text
from drystone.mcp.reading import _wrapped
from drystone.privacy.gate import PrivacyLeakError
from drystone.project.models import ProjectModel, resolve_project_language
from drystone.project.snapshots import current_snapshot
from drystone.project.store import ProjectError, load_project, project_dir


def _fingerprint(entries: Iterable[EvidenceEntry | None]) -> str | None:
    payload = []
    for entry in entries:
        if entry is None or entry.status != CollectionStatus.collected:
            return None
        # Like reports, hash canonical content. Capture identity and collection times
        # must not make identical evidence stale.
        payload.append(entry.model_dump(mode="json", include={"key", "region", "data"}))
    payload.sort(key=lambda row: (row["key"], row["region"]))
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _remove_unlogged_diagram(directory: Path, file_name: str) -> None:
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    project_fd = os.open(directory, flags)
    try:
        folder_fd = os.open("diagrams", flags, dir_fd=project_fd)
        try:
            os.unlink(file_name, dir_fd=folder_fd)
        finally:
            os.close(folder_fd)
    finally:
        os.close(project_fd)


def _create_logged_diagram(
    directory: Path, project: ProjectModel, diagram_type: str, candidate: dict[str, Any]
) -> tuple[str | None, list[Issue]]:
    # Validation strips citations in place. Save the raw inputs, but resolve them only
    # if validation succeeds and the service invokes the renderer.
    raw_citations = [
        raw
        for group in ELEMENTS[diagram_type]
        for field in group
        if isinstance(elements := candidate.get(field), list)
        for element in elements
        if isinstance(element, dict) and isinstance(refs := element.get("citations"), list)
        for raw in refs
    ]
    payload: dict[str, object] = {}

    def render(kind: str, prepared: dict[str, Any], staging: Path) -> bytes:
        citations = tuple(dict.fromkeys(_citation(raw, directory) for raw in raw_citations))
        fingerprint = _fingerprint(read_snapshot_entry(directory, ref) for ref in citations)
        if fingerprint is None:
            raise ValueError("cited evidence is no longer available")
        meta = prepared.get("meta")
        title = meta.get("title") if isinstance(meta, dict) else None
        subject = " ".join(title.split()) if isinstance(title, str) else ""
        payload.update(
            type=EntryType.diagram_created,
            subject=subject or kind,
            diagram_type=kind,
            citations=citations,
            evidence_fingerprint=fingerprint,
        )
        return render_archify(kind, prepared, staging)

    path, issues = create_diagram(directory, project, diagram_type, candidate, render)
    if path is not None:
        file_name = Path(path).name
        try:
            append(directory, {**payload, "file_name": file_name})
        except (OSError, ValueError):
            _remove_unlogged_diagram(directory, file_name)
            raise
    return path, issues


def _list_diagrams(directory: Path, language: str) -> str:
    folder = directory / "diagrams"
    diagrams = []
    if not folder.is_symlink() and folder.is_dir():
        for entry in read_logbook(directory).entries:
            if isinstance(entry, DiagramCreated):
                file = folder / entry.file_name
                if not file.is_symlink() and file.is_file():
                    diagrams.append(entry)
    if not diagrams:
        return engine_text("diagram.list_empty", language)
    snapshot = None
    if any(entry.citations for entry in diagrams):
        try:
            snapshot = current_snapshot(directory)
        except (OSError, ValueError):
            # Unavailable evidence cannot establish that a cited diagram is current.
            pass
    evidence = snapshot or {}
    lines = [engine_text("diagram.list_header", language, count=len(diagrams))]
    for entry in diagrams:
        records = (evidence.get((ref.key, ref.region), (None, ""))[0] for ref in entry.citations)
        current = _fingerprint(records) == entry.evidence_fingerprint
        status = engine_text("diagram.list_current" if current else "diagram.list_stale", language)
        path = f"diagrams/{entry.file_name}"
        lines.append(
            f"- {path} | {entry.subject} | {entry.ts.date().isoformat()} | #{entry.seq} | {status}"
        )
    return _wrapped("diagram list", "\n".join(lines))


def register_diagram_tools(server: MCPServer, slug: str, root: Path) -> None:
    @server.tool(name="diagram_context", structured_output=False)
    def diagram_context() -> str:
        """Read the active phase and item, the default subject for a diagram.

        The auditor may ask for any other subject. This tool only reads project state.
        """
        try:
            project = load_project(slug, base=root)
        except (ProjectError, OSError, ValueError):
            return engine_text("diagram.context_failed", resolve_project_language())
        language = resolve_project_language(project.language)
        unset = engine_text("diagram.context_unset", language)
        return engine_text(
            "diagram.context",
            language,
            phase=project.active_phase or unset,
            item=project.active_item or unset,
        )

    @server.tool(name="diagram_create", structured_output=False)
    async def diagram_create(diagram_type: str, candidate: dict[str, Any]) -> str:
        """Create standalone HTML in the project's diagrams folder using saved evidence only.

        Before composing a candidate for an unspecified subject, call diagram_context and use
        the active phase and item as the default subject. If no active item is recorded, use
        the current item in the conversation if clear. The auditor may ask for any other
        subject; follow that request instead of the default.
        Supply native Archify JSON with schema_version and the matching diagram_type. Use the
        element arrays named for that type; unknown top-level fields are refused:
        - architecture: components, connections, boundaries
        - workflow: nodes, edges, lanes, phases, groups
        - sequence: participants, messages, activations, segments
        - dataflow: nodes, flows, stages
        - lifecycle: states, transitions, groups
        - erd: entities, relationships
        - class: types, relationships
        - tree: nodes
        - timeline: events, lanes
        - waterfall: spans
        Use opaque local ids; references must match ids in the candidate. No links, repository
        sources or brand assets. Drystone chooses the output path.

        Add citations to every factual element in those arrays. For example:
        "citations": ["[[evidence:…/ec2/vpcs@eu-west-1]]"]. A citation object with snapshot, key
        and region is also accepted. Use current collected snapshot evidence, not references
        quoted in evidence, logbook ids, or live results. Use exact saved labels or resource ids.
        A connection needs a single record explicitly showing the relationship and its label,
        if set; the same file listing both endpoints is not enough.

        Minimal network example (replace VPC_REF and SUBNETS_REF with current snapshot citations
        for ec2/vpcs and ec2/subnets, respectively; copy the saved region and resource ids):
        {
          "schema_version": 1, "diagram_type": "architecture",
          "meta": {"title": "Saved network", "quality_profile": "standard"},
          "components": [
            {"id": "v", "type": "cloud", "label": "vpc-example", "pos": [80, 190],
             "citations": ["VPC_REF"]},
            {"id": "a", "type": "cloud", "label": "subnet-example-a", "pos": [490, 110],
             "citations": ["SUBNETS_REF"]},
            {"id": "b", "type": "cloud", "label": "subnet-example-b", "pos": [490, 270],
             "citations": ["SUBNETS_REF"]}
          ],
          "boundaries": [{"kind": "region", "label": "eu-west-1", "wraps": ["v", "a", "b"],
                          "citations": ["VPC_REF", "SUBNETS_REF"]}],
          "connections": [{"from": "v", "to": "a", "citations": ["SUBNETS_REF"]},
                          {"from": "v", "to": "b", "citations": ["SUBNETS_REF"]}]
        }
        Each connection cites the EC2 subnet record with that SubnetId and its VpcId. Draw VPCs
        and subnets as components inside the region boundary, not as boundaries. Cite regional
        evidence showing the wrapped members. Use security-group boundaries only for groups.

        For an actual inference or auditor statement use marking="inference" or
        marking="auditor_statement" with a nonempty label, instead of citations. Do not mark an
        unsupported fact as a statement. Use titles and cards for context, not uncited facts.
        On refusal repair the specified element(s) or explain what cannot be drawn and why.
        The returned path is relative to the project. This tool never calls AWS.
        """
        try:
            project = load_project(slug, base=root)
            directory = project_dir(slug, base=root)
            language = resolve_project_language(project.language)
            project = project.model_copy(update={"language": language})
        except (ProjectError, OSError, ValueError):
            return engine_text("diagram.project")

        def text(key: str, **values: object) -> str:
            return engine_text(f"diagram.{key}", language, **values)

        if diagram_type not in ELEMENTS:
            return text("type")
        try:
            path, issues = await asyncio.to_thread(
                _create_logged_diagram, directory, project, diagram_type, candidate
            )
        except ArchifyUnavailable:
            return text("install")
        except ArchifyRefused as exc:
            try:
                detail = await asyncio.to_thread(safe_diagnostics, str(exc), directory, project)
            except (OSError, ValueError, CredentialLeakError, PrivacyLeakError):
                detail = ""
            return f"{text('repair')}\n{detail}".rstrip()
        except (OSError, ValueError, CredentialLeakError, PrivacyLeakError):
            return text("failed")
        if issues:
            lines = [text("refused")]
            for issue in issues:
                detail = text(issue.reason)
                if issue.citation is not None:
                    detail = text("citation", index=issue.citation, reason=detail)
                lines.append(f"- {issue.element}: {detail}")
            return "\n".join(lines)
        return text("created", path=path)

    @server.tool(name="diagram_list", structured_output=False)
    async def diagram_list() -> str:
        """List saved diagrams with their subject, date and current or stale status. Read only.

        To redraw a stale diagram, use its subject and logbook entry as context, read the current
        evidence, and call diagram_create with a refreshed candidate and current citations.
        The new diagram is saved separately; the old diagram is not overwritten.
        """
        try:
            project = load_project(slug, base=root)
            directory = project_dir(slug, base=root)
        except (ProjectError, OSError, ValueError):
            return engine_text("diagram.list_failed")
        language = resolve_project_language(project.language)
        try:
            return await asyncio.to_thread(_list_diagrams, directory, language)
        except (OSError, ValueError, CredentialLeakError, PrivacyLeakError):
            return engine_text("diagram.list_failed", language)
