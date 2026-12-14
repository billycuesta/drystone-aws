"""Create and list on-demand reports: scope, sidecar file and outdated detection.

The sidecar (`<report>.json`, next to the HTML) records the resolved scope, the filters, the
findings flags, the snapshot id the report was built from and a hash of the DETERMINISTIC
content only (item data blocks and findings block). The agent's comments and free blocks are
left out of the hash, so the listing can recompute it from saved facts and the logbook.
"""

import asyncio
import hashlib
import json
import os
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from drystone.ai.safety import CredentialLeakError, credential_gate
from drystone.brand import sanitize_text
from drystone.logbook.models import SnapshotCollected
from drystone.logbook.store import read_logbook
from drystone.mcp.i18n import engine_text
from drystone.phases.loader import CatalogError, get_phase, get_phase_title, list_phases
from drystone.phases.models import Phase
from drystone.privacy.account_aliases import mask_tool_accounts
from drystone.privacy.redact import Redactor
from drystone.project.models import resolve_project_language
from drystone.project.store import ProjectError, load_project, project_dir

from .blocks import (
    EvidenceBlock,
    FindingsBlock,
    ItemDataBlock,
    LimitsBlock,
    NoticeBlock,
    ParagraphBlock,
    ReportBlock,
    ReportError,
    RowLimitBlock,
    TitleBlock,
    parse_blocks,
)
from .comments import FOREIGN_FREE, free_block_warnings, missing_comment_warnings, validate_comments
from .data import FILTERS, item_data_blocks
from .findings import findings_block
from .render import ReportHeader, render_report
from .store import REPORTS_FOLDER, store_report
from .summary import REMAINING, Selection, flatten, layout, phase_items, select, summary_sections

SIDECAR_VERSION = 1
DETAILS = ("summary", "full")
_MAX_SIDECAR = 1_000_000
_MAX_FREE_BLOCKS = 100
_MAX_FILTER_VALUE = 200
_MAX_HTML = 3_000_000
_MAX_FREE_TEXT = 300_000
_SNAPSHOT_MARK = "snapshot-id-placeholder"
_TWELVE = re.compile(r"(?<!\d)\d{12}(?!\d)")
_SNAPSHOT_TIME = re.compile(r"\d{8}T$")
_SEP = r"[ ._\u00a0-]"
_SEPARATED = re.compile(
    rf"(?<!\d)(?:(\d{{4}}){_SEP}(\d{{4}}){_SEP}(\d{{4}})|(\d{{6}}){_SEP}(\d{{6}}))(?!\d)"
)
_YEAR = re.compile(r"(?:19|20)\d\d")
_ACCOUNT_SHAPE = re.compile(r"(?<!\d)(?:\d{12}|\d{4}-\d{4}-\d{4})(?!\d)")
_SIDECAR_DATE = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)
_SIDECAR_SNAPSHOT = re.compile(r"(?:\d{12}|<ACCOUNT_\d+>)-\d{8}T\d{12}Z(?:-\d{1,3})?", re.ASCII)
_FREE_TYPES = frozenset({"paragraph", "notice", "limits", "evidence"})
_FREE_BLOCKS = (ParagraphBlock, NoticeBlock, LimitsBlock, EvidenceBlock)
_MASKED_TAG = re.compile(r"<(ACCOUNT_\d+)>")
_ITEM = re.compile(r"\d{1,2}\.\d{1,3}", re.ASCII)
_PHASE = re.compile(r"phase-\d{1,3}", re.ASCII)
_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.html")
_PHASE_KEY = "phase:"  # section key of one phase title and conclusion
_MISSING = "item has no agent comment: "
_FOREIGN = "agent comment contains a number not found in the item data or its citations: "


@dataclass(frozen=True)
class CreatedReport:
    name: str
    items: int
    counts: Mapping[str, int]
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class ListedReport:
    name: str
    date: str | None
    scope: str | None
    snapshot_id: str | None
    state: str  # current | outdated | unknown
    masked: bool = False


async def create_report(
    slug: str,
    root: Path,
    *,
    title: str,
    items: Sequence[str] | None = None,
    phase: str | None = None,
    phases: Sequence[str] | None = None,
    all_phases: bool = False,
    filters: Mapping[str, object] | None = None,
    comments: Sequence[Mapping[str, Any]] = (),
    free_blocks: Sequence[Mapping[str, Any]] = (),
    include_findings: bool = True,
    include_proposals: bool = False,
    include_unconfirmed: bool = False,
    mask_accounts: bool = True,
    row_offset: int = 0,
    detail: str = "summary",
    progress=None,
) -> CreatedReport:
    """Build, validate, render and store a report; nothing is written unless all checks pass.

    One phase is the phase summary (or the item pages with detail "full"). Several phases, or
    all available phases, are always one summary: a general conclusion, then one block per
    phase in phase order.
    """
    project, directory, language = _project(slug, root)
    mask_accounts = True  # Legacy callers cannot disable report privacy.
    filters = dict(filters or {})
    masker = Redactor()
    own = project.account_id
    _check_request(items, filters, free_blocks, language)
    _check_safe_scope(json.dumps(filters, ensure_ascii=False), directory, own, language)
    heading = parse_blocks([{"type": "paragraph", "text": title}])[0]
    if detail not in DETAILS:
        raise ReportError(engine_text("report.error.detail", language))
    flags = {
        "include_findings": include_findings,
        "include_proposals": include_proposals,
        "include_unconfirmed": include_unconfirmed,
    }
    listed = _phase_scope(items, phase, phases, all_phases, language)
    several = listed is not None and len(listed) > 1
    if listed is not None and not several:
        phase = listed[0]
    if several and detail != "summary":
        raise ReportError(engine_text("report.error.full_phases", language))
    summary_mode = (several or phase is not None) and items is None and detail == "summary"
    if summary_mode:
        if filters or row_offset:
            raise ReportError(engine_text("report.error.summary_scope", language))
        if not include_findings:
            raise ReportError(engine_text("report.error.summary_findings", language))
        groups = _summary_groups(
            directory, listed if several else (phase,), language, comments, include_proposals
        )
        sections = _summary_structure(groups, several, language)
        data = flatten(sections)
        ids = [item.item_id for group in groups for item in group.selection.shown]
        added = _added_scope(groups, several)
        findings = None
    else:
        data = await item_data_blocks(
            slug,
            root,
            items=items,
            phase=phase,
            filters=filters,
            row_offset=row_offset,
            progress=progress,
        )
        sections = _sections(data)
        ids = list(sections)
        added = None
        findings = _findings(slug, root, ids, flags) if include_findings else None
    intro_free, item_free = _free(free_blocks, ids, listed if several else (), language)
    item_comments = _comments(comments, ids)

    blocks: list[ReportBlock] = [heading, *intro_free]
    for key, section in sections.items():
        blocks.extend(section)
        blocks.extend(item_free.get(key, ()))
        blocks.extend(item_comments.get(key, ()))
    if findings is not None and findings.items:
        blocks.append(TitleBlock(type="title", text=engine_text("report.findings", language)))
        blocks.append(findings)
    final = tuple(blocks)
    _reject_credentials(heading, intro_free, item_free, item_comments)

    free = [heading, *intro_free, *(b for group in item_free.values() for b in group)]
    conclusions = frozenset(
        id(block)
        for key, group in item_free.items()
        if key.startswith(_PHASE_KEY)
        for block in group
    )
    warnings = (
        *validate_comments(final, slug, root),
        *free_block_warnings(final, free[1:], whole=conclusions),
        *missing_comment_warnings(final),
    )
    snapshot_id = current_snapshot_id(directory)
    today = date.today().isoformat()
    header_snapshot = _SNAPSHOT_MARK if mask_accounts and snapshot_id else snapshot_id
    document = render_report(
        final,
        ReportHeader(
            project.name,
            today,
            header_snapshot,
            language,
            masked=mask_accounts,
            name=heading.text,
            scope=", ".join(listed if several else ([phase] if phase else ids))
            + (f" | filters: {json.dumps(filters, sort_keys=True)}" if filters else ""),
        ),
    )
    if mask_accounts:
        _reject_separated_title(masker, own, heading.text, language)
    shown_title = _mask_text(
        masker, own, mask_tool_accounts(heading.text, directory, own, language)
    )
    stem = _stem(shown_title, today)
    if mask_accounts:
        if _ACCOUNT_SHAPE.search(stem):
            raise ReportError(engine_text("report.error.title", language))
        document = _mask_text(masker, own, mask_tool_accounts(document, directory, own, language))
        if snapshot_id:
            document = document.replace(_SNAPSHOT_MARK, _mask_bounded(masker, own, snapshot_id))
        document = _MASKED_TAG.sub(r"&lt;\1&gt;", document)
    if len(document.encode("utf-8")) > _MAX_HTML:
        raise ReportError(
            engine_text("report.error.too_large", language, mb=_MAX_HTML // 1_000_000)
        )
    scope: dict[str, Any] = {
        "items": ids,
        "phase": None if several else phase,
        "filters": filters,
        "row_offset": row_offset,
        "added": added,
    }
    if several:
        scope["phases"] = list(listed or ())
    sidecar = {
        "version": SIDECAR_VERSION,
        "title": shown_title,
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "date": today,
        "snapshot_id": _stored_snapshot(snapshot_id, mask_accounts),
        "detail": "summary" if summary_mode else "full",
        "scope": scope,
        "flags": flags,
        "content_hash": content_hash(data, findings),
        "masked": mask_accounts,
    }

    def mask(text: str) -> str:
        return _mask_text(masker, own, mask_tool_accounts(text, directory, own, language))

    # Keep raw filters for selection, but never persist their account identifiers.
    # Hashes may contain digit runs by chance.
    _check_safe_scope(
        json.dumps(sidecar, ensure_ascii=False), directory, own, language, hash_present=True
    )
    filter_masker = Redactor()
    filter_masker.token("ACCOUNT", own)
    filter_masker.token("ACCOUNT", _forms(own)[1])
    sidecar["scope"]["filters"] = json.loads(
        _mask_text(filter_masker, own, json.dumps(filters, ensure_ascii=False))
    )
    _check_safe_scope(
        json.dumps(sidecar, ensure_ascii=False), directory, own, language, hash_present=True
    )
    shown = tuple(mask(w) for w in warnings)
    if mask_accounts:
        _fail_if_present(own, document, json.dumps(sidecar, ensure_ascii=False), stem, *shown)
    path = store_report(slug, document, stem=stem, base=root)
    _write_sidecar(path, sidecar)
    counts: dict[str, int] = {}
    for block in final:
        counts[block.type] = counts.get(block.type, 0) + 1
    return CreatedReport(f"{REPORTS_FOLDER}/{path.name}", len(ids), counts, shown)


def list_reports(slug: str, root: Path) -> tuple[ListedReport, ...]:
    """Every report of the project with its state. Reads only; never changes a file."""
    _, directory, _ = _project(slug, root)
    folder = directory / REPORTS_FOLDER
    if folder.is_symlink() or not folder.is_dir():
        return ()
    snapshot_id = current_snapshot_id(directory)
    cache: dict[str, str] = {}
    listed = []
    for path in sorted(folder.iterdir()):
        if path.is_symlink() or not path.is_file() or not _FILE.fullmatch(path.name):
            continue
        sidecar = _read_sidecar(path.with_suffix(".json"))
        if sidecar is None:
            listed.append(ListedReport(path.name, None, None, None, "unknown"))
            continue
        scope = sidecar["scope"]
        state = "unknown"
        masked = sidecar.get("masked") is True
        if sidecar["snapshot_id"] != _stored_snapshot(snapshot_id, masked):
            state = "outdated"
        else:
            detail = sidecar.get("detail", "full")
            key = json.dumps([scope, sidecar["flags"], detail], sort_keys=True)
            if key not in cache:
                try:
                    account = load_project(slug, base=root).account_id
                    raw_scope = dict(scope)
                    if masked:
                        raw_scope["filters"] = _restore_own_filters(scope["filters"], account)
                    cache[key] = asyncio.run(
                        _recompute(slug, root, raw_scope, sidecar["flags"], detail)
                    )
                except Exception:  # noqa: BLE001 - a report that cannot be checked is unknown
                    cache[key] = ""
            if cache[key]:
                state = "current" if cache[key] == sidecar["content_hash"] else "outdated"
        listed.append(
            ListedReport(
                path.name,
                sidecar["date"],
                _scope_summary(scope),
                sidecar["snapshot_id"],
                state,
                masked,
            )
        )
    return tuple(listed)


async def list_reports_async(slug: str, root: Path) -> tuple[ListedReport, ...]:
    """Same as list_reports, for a caller already running inside an event loop."""
    return await asyncio.to_thread(list_reports, slug, root)


def localize_warning(warning: str, language: str) -> str:
    if warning.startswith(_MISSING):
        title = warning[len(_MISSING) :]
        return engine_text("report.warning.missing_comment", language, title=title)
    if warning.startswith(FOREIGN_FREE):
        number = warning[len(FOREIGN_FREE) :]
        return engine_text("report.warning.foreign_number_free", language, number=number)
    if warning.startswith(_FOREIGN):
        number = warning[len(_FOREIGN) :]
        return engine_text("report.warning.foreign_number", language, number=number)
    return warning


def project_language(slug: str, root: Path) -> str:
    return _project(slug, root)[2]


def current_snapshot_id(directory: Path) -> str | None:
    view = read_logbook(directory)
    full = next(
        (
            e
            for e in reversed(view.entries)
            if isinstance(e, SnapshotCollected) and e.kind == "full"
        ),
        None,
    )
    return full.snapshot if full else None


def content_hash(data: Sequence[ReportBlock], findings: FindingsBlock | None) -> str:
    payload = [b.model_dump(mode="json") for b in data]
    payload.append(None if findings is None else findings.model_dump(mode="json"))
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def _recompute(
    slug: str, root: Path, scope: Mapping, flags: Mapping, detail: str = "full"
) -> str:
    if detail == "summary":
        return _summary_hash(slug, root, scope, flags)
    data = await item_data_blocks(
        slug,
        root,
        items=scope["items"],
        filters=scope["filters"],
        row_offset=scope.get("row_offset", 0),
    )
    findings = _findings(slug, root, scope["items"], flags) if flags["include_findings"] else None
    return content_hash(data, findings)


def _phase(phase_id: str):
    try:
        return get_phase(phase_id)
    except CatalogError as exc:
        raise ReportError(str(exc)) from exc


@dataclass(frozen=True)
class _Group:
    phase: Phase
    selection: Selection


def _phase_scope(
    items: Sequence[str] | None,
    phase: str | None,
    phases: Sequence[str] | None,
    all_phases: bool,
    language: str,
) -> tuple[str, ...] | None:
    """The phase ids of a request by phases, in phase order; None when it is not by phases."""
    if phases is None and not all_phases:
        return None
    if phase is not None or items is not None or (phases is not None and all_phases):
        raise ReportError(engine_text("report.error.phases_scope", language))
    catalog = {info.id: info for info in list_phases()}
    if all_phases:
        return tuple(info.id for info in catalog.values() if info.available)
    requested = list(phases or ())
    if not requested:
        raise ReportError(engine_text("report.error.phases_scope", language))
    repeated = sorted({p for p in requested if requested.count(p) > 1})
    if repeated:
        text = ", ".join(repeated)[:80]
        raise ReportError(engine_text("report.error.phases_repeated", language, phases=text))
    for phase_id in requested:
        if phase_id not in catalog or not catalog[phase_id].available:
            raise ReportError(
                engine_text("report.error.phase_unknown", language, phase=str(phase_id)[:20])
            )
    return tuple(sorted(requested, key=lambda p: catalog[p].number))


def _summary_groups(
    directory: Path,
    phase_ids: Sequence[str],
    language: str,
    comments: Sequence[Mapping[str, Any]],
    include_proposals: bool,
) -> list[_Group]:
    """One selection per phase; an agent comment belongs to the phase of its item."""
    groups = []
    known: set[str] = set()
    for phase_id in phase_ids:
        phase = _phase(phase_id)
        own_ids = {item.id for item in phase.items}
        known |= own_ids
        items = phase_items(directory, phase, language, include_proposals=include_proposals)
        commented = [c.get("item") for c in comments if c.get("item") in own_ids]
        groups.append(_Group(phase, select(items, commented, language)))
    for entry in comments:
        if entry.get("item") not in known:
            text = str(entry.get("item"))[:20]
            raise ReportError(engine_text("report.error.not_shown", language, item=text))
    return groups


def _summary_structure(
    groups: Sequence[_Group], several: bool, language: str
) -> dict[str, list[ReportBlock]]:
    """Blocks per section, in report order. With several phases, each phase starts with its title.

    The keys are item ids (comments and item blocks are placed by them), the phase key for a
    phase title and conclusion, and a remaining key per phase.
    """
    if not several:
        return summary_sections(groups[0].selection, language)
    structure: dict[str, list[ReportBlock]] = {}
    for group in groups:
        phase_id = group.phase.id
        title = f"{phase_id} {get_phase_title(phase_id, language)}"
        structure[f"{_PHASE_KEY}{phase_id}"] = [TitleBlock(type="title", text=title)]
        for key, content in summary_sections(group.selection, language).items():
            structure[f"{phase_id}/{REMAINING}" if key == REMAINING else key] = content
    return structure


def _added_scope(groups: Sequence[_Group], several: bool) -> str | list[str] | None:
    """The item the agent added: one per phase; a single phase keeps the single id form."""
    if not several:
        return groups[0].selection.added
    return [group.selection.added for group in groups if group.selection.added]


def _added_list(added: str | Sequence[str] | None) -> list[str]:
    if added is None:
        return []
    return [added] if isinstance(added, str) else list(added)


def _summary_hash(slug: str, root: Path, scope: Mapping, flags: Mapping) -> str:
    _, directory, language = _project(slug, root)
    phase_ids = tuple(scope["phases"]) if scope.get("phases") else (scope["phase"],)
    several = len(phase_ids) > 1
    added = _added_list(scope.get("added"))
    groups = []
    for phase_id in phase_ids:
        phase = _phase(phase_id)
        own_ids = {item.id for item in phase.items}
        items = phase_items(
            directory, phase, language, include_proposals=flags["include_proposals"]
        )
        groups.append(_Group(phase, layout(items, [a for a in added if a in own_ids])))
    return content_hash(flatten(_summary_structure(groups, several, language)), None)


def _findings(slug: str, root: Path, ids: Sequence[str], flags: Mapping) -> FindingsBlock:
    return findings_block(
        slug,
        root,
        items=ids,
        include_proposals=flags["include_proposals"],
        include_unconfirmed=flags["include_unconfirmed"],
    )


def _project(slug: str, root: Path):
    try:
        project = load_project(slug, base=root)
        directory = project_dir(slug, base=root)
    except ProjectError as exc:
        raise ReportError("project is not available") from exc
    return project, directory, resolve_project_language(project.language)


def _sections(data: Sequence[ReportBlock]) -> dict[str, list[ReportBlock]]:
    sections: dict[str, list[ReportBlock]] = {}
    pending: TitleBlock | None = None
    for block in data:
        if isinstance(block, TitleBlock):
            pending = block
        elif isinstance(block, (ItemDataBlock, RowLimitBlock)):
            if pending is not None:
                sections[block.item] = [pending]
                pending = None
            sections[block.item].append(block)
    return sections


def _free(free_blocks, ids, phases: Sequence[str], language: str):
    """Free blocks by place: the general conclusion, one item, or one phase (several-phase only)."""
    intro: list[ReportBlock] = []
    placed: dict[str, list[ReportBlock]] = {}
    for entry in free_blocks:
        raw = entry.get("block")
        kind = raw.get("type") if isinstance(raw, Mapping) else None
        if kind not in _FREE_TYPES:
            raise ReportError(
                f"block type not allowed here: {str(kind)[:40]}; use one of "
                + ", ".join(sorted(_FREE_TYPES))
            )
        (block,) = parse_blocks([raw])
        item = entry.get("item")
        phase = entry.get("phase")
        if phase is not None and item is not None:
            raise ReportError(engine_text("report.error.phase_and_item", language))
        if phase is not None:
            if not phases:
                raise ReportError(engine_text("report.error.phase_block", language))
            if phase not in phases:
                text = str(phase)[:40]
                raise ReportError(engine_text("report.error.phase_outside", language, phase=text))
            placed.setdefault(f"{_PHASE_KEY}{phase}", []).append(block)
        elif item is None:
            intro.append(block)
        elif item in ids:
            placed.setdefault(item, []).append(block)
        else:
            raise ReportError(f"block names an item outside the report scope: {str(item)[:40]}")
    return intro, placed


def _comments(comments, ids) -> dict[str, list[ReportBlock]]:
    result: dict[str, list[ReportBlock]] = {}
    for entry in comments:
        item = entry.get("item")
        if item not in ids:
            raise ReportError(f"comment names an item outside the report scope: {str(item)[:40]}")
        if item in result:
            raise ReportError(f"more than one comment for item {item}")
        raw = {
            "type": "item_comment",
            "text": entry.get("text"),
            "citations": list(entry.get("citations") or ()),
        }
        result[item] = list(parse_blocks([raw]))
    return result


def _stored_snapshot(snapshot_id: str | None, masked: bool) -> str | None:
    """A masked report stores the snapshot id with its account part masked, deterministically."""
    if snapshot_id is None or not masked:
        return snapshot_id
    return Redactor().mask_accounts(snapshot_id)


def _check_safe_scope(
    text: str, directory: Path, own: str, language: str, *, hash_present: bool = False
) -> None:
    from drystone.privacy.gate import mask_model_ips

    try:
        credential_gate(text)
        if (
            mask_tool_accounts(text, directory, own, language) != text
            or mask_model_ips(text) != text
            or (
                not hash_present
                and _mask_text(Redactor(), own, _without_own_account(text, own))
                != _without_own_account(text, own)
            )
        ):
            raise ReportError(engine_text("report.error.unsafe_scope", language))
    except (CredentialLeakError, ValueError) as exc:
        raise ReportError(engine_text("report.error.unsafe_scope", language)) from exc


def _check_request(items, filters, free_blocks, language: str) -> None:
    """Size and content limits on the request itself, before anything is read or written."""
    repeated = sorted({i for i in items or () if list(items).count(i) > 1})
    if repeated:
        ids = ", ".join(repeated)[:80]
        raise ReportError(engine_text("report.error.repeated", language, ids=ids))
    if len(free_blocks) > _MAX_FREE_BLOCKS:
        raise ReportError(engine_text("report.error.blocks", language, count=_MAX_FREE_BLOCKS))
    if sum(len(text) for block in free_blocks for text in _texts(block)) > _MAX_FREE_TEXT:
        raise ReportError(engine_text("report.error.free_text", language, count=_MAX_FREE_TEXT))
    for value in filters.values():
        if len(json.dumps(value, ensure_ascii=False)) > _MAX_FILTER_VALUE:
            raise ReportError(
                engine_text("report.error.filter_size", language, count=_MAX_FILTER_VALUE)
            )
    if any(sanitize_text(text) != text for text in (*filters, *_texts(filters))):
        raise ReportError(engine_text("report.error.filter_chars", language))
    credential_gate(sanitize_text(json.dumps(filters, ensure_ascii=False)))


def _restore_own_filters(filters: Mapping[str, object], own: str) -> dict:
    """Restore only the two own-account placeholders reserved for report filters."""
    plain, separated = _forms(own)
    return json.loads(
        json.dumps(filters, ensure_ascii=False)
        .replace("<ACCOUNT_1>", plain)
        .replace("<ACCOUNT_2>", separated)
    )


def _without_own_account(text: str, own: str) -> str:
    """Exclude only this project's account forms from the generic account check."""
    for form in _forms(own):
        text = text.replace(form, "OWN_ACCOUNT")
    return text


def _forms(own: str) -> tuple[str, str]:
    return own, f"{own[:4]}-{own[4:8]}-{own[8:]}"


def _mask_bounded(masker: Redactor, own: str, text: str) -> str:
    """The project's own id as a literal (no boundary rule), then the usual account masking."""
    for form in _forms(own):
        text = text.replace(form, masker.token("ACCOUNT", form))
    return masker.mask_accounts(text)


def _twelve(masker: Redactor, match: re.Match) -> str:
    text = match.string
    time_part = _SNAPSHOT_TIME.search(text, max(0, match.start() - 9), match.start())
    if time_part and text.startswith("Z", match.end()):
        return match.group(0)  # the time part of a snapshot id, not an account
    return masker.token("ACCOUNT", match.group(0))


def _separated(masker: Redactor, match: re.Match) -> str:
    return masker.token("ACCOUNT", "".join(g for g in match.groups() if g))


def _mask_canonical(masker: Redactor, own: str, text: str) -> str:
    return _TWELVE.sub(lambda m: _twelve(masker, m), _mask_bounded(masker, own, text))


def _mask_text(masker: Redactor, own: str, text: str) -> str:
    """Also masks any 12-digit run, glued to letters or not, and 4-4-4 or 6+6 groups.

    Some false positives are accepted. The time part of a snapshot id is left alone.
    """
    return _SEPARATED.sub(lambda m: _separated(masker, m), _mask_canonical(masker, own, text))


def _reject_separated_title(masker: Redactor, own: str, title: str, language: str) -> None:
    """A title cannot hide an account in a separated form; groups that are all years pass."""
    masked = _mask_canonical(masker, own, title)
    for match in _SEPARATED.finditer(masked):
        groups = [g for g in match.groups() if g]
        if len(groups) == 3 and all(_YEAR.fullmatch(g) for g in groups):
            continue
        raise ReportError(engine_text("report.error.title", language))


def _fail_if_present(own: str, *texts: str) -> None:
    if any(form in text for form in _forms(own) for text in texts):
        raise ReportError("the project account id could not be masked; report not created")


def _reject_credentials(heading, intro, per_item, comments) -> None:
    """Agent-written text never carries a credential; fail closed before anything is written."""
    blocks = [heading, *intro]
    for group in (*per_item.values(), *comments.values()):
        blocks.extend(group)
    for block in blocks:
        for text in _texts(block.model_dump(mode="json", exclude={"citations"})):
            credential_gate(text)


def _texts(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _texts(item)
    elif isinstance(value, Sequence):
        for item in value:
            yield from _texts(item)


def _stem(title: str, today: str) -> str:
    title = Redactor().mask_accounts(title)
    ascii_title = unicodedata.normalize("NFKD", title).encode("ascii", "ignore").decode()
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_title.lower()).strip("-")[:40].strip("-")
    return f"report-{today}-{slug or 'untitled'}"


def _write_sidecar(html_path: Path, sidecar: Mapping) -> None:
    path = html_path.with_suffix(".json")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        fd = os.open(path, flags, 0o600)
        created = True
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(sidecar, handle, indent=2, ensure_ascii=False)
    except OSError as exc:
        html_path.unlink(missing_ok=True)
        if created:  # never remove a file this call did not create
            path.unlink(missing_ok=True)
        raise ReportError("report could not be created: sidecar was not written") from exc


def _read_sidecar(path: Path) -> dict | None:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_SIDECAR:
            return None
        raw = json.loads(path.read_text(encoding="utf-8"))
        scope, flags = raw["scope"], raw["flags"]
        valid = (
            raw["version"] == SIDECAR_VERSION
            and isinstance(raw["content_hash"], str)
            and isinstance(raw["date"], str)
            and bool(_SIDECAR_DATE.fullmatch(raw["date"]))
            and (
                raw["snapshot_id"] is None
                or (
                    isinstance(raw["snapshot_id"], str)
                    and bool(_SIDECAR_SNAPSHOT.fullmatch(raw["snapshot_id"]))
                )
            )
            and isinstance(scope["items"], list)
            and len(scope["items"]) <= _catalog_size()
            and (bool(scope["items"]) or raw.get("detail") == "summary")
            and len(set(scope["items"])) == len(scope["items"])
            and all(isinstance(i, str) and _ITEM.fullmatch(i) for i in scope["items"])
            and (scope["phase"] is None or bool(_PHASE.fullmatch(str(scope["phase"]))))
            and (scope.get("phases") is None or _phases_valid(scope["phases"]))
            and raw.get("detail", "full") in DETAILS
            and _added_valid(scope.get("added"))
            and isinstance(scope["filters"], dict)
            and set(scope["filters"]) <= FILTERS
            and isinstance(scope.get("row_offset", 0), int)
            and isinstance(flags, dict)
            and all(
                isinstance(flags.get(k), bool)
                for k in ("include_findings", "include_proposals", "include_unconfirmed")
            )
        )
    except (OSError, ValueError, KeyError, TypeError, RecursionError, MemoryError):
        return None
    return raw if valid else None


def _phases_valid(value: object) -> bool:
    return (
        isinstance(value, list)
        and 2 <= len(value) <= 9
        and len(set(value)) == len(value)
        and all(isinstance(p, str) and bool(_PHASE.fullmatch(p)) for p in value)
    )


def _added_valid(value: object) -> bool:
    """One added item (single phase) or a list of them (several phases), or none."""
    if value is None:
        return True
    if isinstance(value, str):
        return bool(_ITEM.fullmatch(value))
    return (
        isinstance(value, list)
        and len(value) <= 9
        and all(isinstance(i, str) and bool(_ITEM.fullmatch(i)) for i in value)
    )


def _catalog_size() -> int:
    return sum(len(get_phase(phase.id).items) for phase in list_phases() if phase.available)


def _scope_summary(scope: Mapping) -> str:
    items = ", ".join(scope["items"])
    if len(items) > 120:
        items = f"{len(scope['items'])} items"
    if scope.get("phases"):
        head = ", ".join(scope["phases"]) + ": "
    else:
        head = f"{scope['phase']}: " if scope["phase"] else ""
    filters = sorted(str(k)[:30] for k in scope["filters"])
    return head + items + (f" [{', '.join(filters)}]" if filters else "")
