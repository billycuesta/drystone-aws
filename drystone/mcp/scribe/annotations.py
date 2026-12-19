"""Validate model annotations and send them through the canonical project writers."""

import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Annotated, Literal
from uuid import NAMESPACE_URL, uuid5

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from drystone.ai.safety import mask_credentials
from drystone.logbook.citations import ArtefactCitation, Citation, SnapshotCitation, check_citation
from drystone.logbook.models import (
    FindingBasis,
    FindingId,
    ItemBasis,
    ItemReviewed,
    LogbookError,
    Note,
    NoteBasis,
    SensitivityAnswer,
    validate_external_reference_url,
)
from drystone.logbook.store import (
    LogbookView,
    append,
    has_collected_evidence,
    has_item_evidence,
    read_logbook,
)
from drystone.mcp.audit_identity import resolve_audit_identity
from drystone.mcp.i18n import engine_text, scribe_label, scribe_reason
from drystone.phases.loader import get_phase
from drystone.phases.progress import PhaseStatus, ProgressError, phase_status, record_resolution
from drystone.privacy.gate import PrivacyLeakError
from drystone.project.store import load_project

from .context import (
    PhaseEvidence,
    active_phase_opening,
    current_item_reviews,
    current_snapshot_citations,
    live_read_citations,
)
from .language import audit_language
from .privacy import (
    SNAPSHOT_ALIAS,
    citation_token,
    hide_snapshot_account,
    live_citation_token,
    safe_text,
)

_NOTE_BASIS: dict[str, NoteBasis] = {
    "note": "pending_verification",
    "fact": "verified",
    "inference": "inferred",
    "auditor_declaration": "auditor_declaration",
    "evidence_limitation": "pending_verification",
}
_ORIGIN = {"origin": "agent_proposed", "confirmed_by_auditor": True}
_CITATIONS = TypeAdapter(list[Citation])
CLARIFY_CORRECTION = "clarify which note or review to correct"
_MISSING_IDENTITY = re.compile(
    r"(?:no (?:audit|caller) identity (?:was |is )?recorded(?: in (?:the )?snapshot)?"
    r"|the snapshot (?:does not|doesn't) record (?:it|(?:the )?(?:audit |caller )?identity)"
    r"|(?:la instantánea no registra|no se registró) la identidad "
    r"(?:de auditoría|del auditor)(?: en la instantánea)?)[.!]?",
    re.IGNORECASE,
)


class Annotation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    citations: list[Citation] = Field(default_factory=list)
    phase_id: str | None = None
    item_id: str | None = None


class NoteAnnotation(Annotation):
    kind: Literal["note", "fact", "inference", "auditor_declaration", "evidence_limitation"]
    text: str
    basis: NoteBasis | None = None
    url: str | None = None
    contradicts_review_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")


class ItemAddressed(Annotation):
    kind: Literal["item_addressed"]
    phase_id: str
    item_id: str
    basis: ItemBasis = "evidence"
    conclusion: str | None = None
    reason: str | None = None


class ProposedFinding(Annotation):
    kind: Literal["proposed_finding"]
    phase_id: str
    item_id: str
    title: str
    description: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    depends_on: list[Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]] = Field(default_factory=list)


class FindingDisposition(Annotation):
    kind: Literal["finding_discard", "finding_undo_discard"]
    finding_id: FindingId
    reason: str
    citations: list[Citation] = Field(default_factory=list, max_length=0)


class FindingRevalidation(Annotation):
    kind: Literal["finding_revalidate"]
    finding_id: FindingId
    basis: FindingBasis
    statement: str | None = None


class ClientQuestion(Annotation):
    kind: Literal["client_question"]
    phase_id: str
    item_id: str
    question: str
    reason: str
    priority: Literal["normal", "high"] = "normal"


class ClientAnswer(Annotation):
    kind: Literal["client_answer"]
    citations: list[Citation] = Field(default_factory=list, max_length=0)
    question_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    answer: str
    source: str
    sensitivity: SensitivityAnswer | None = None


class ScopeDecisionAnnotation(Annotation):
    kind: Literal["scope_decision"]
    text: str
    explicit: bool
    auditor_quote: str | None = Field(default=None, exclude=True)


class DiscrepancyAnnotation(Annotation):
    kind: Literal["discrepancy"]
    target_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    auditor_statement: str
    evidence_statement: str


class Correction(Annotation):
    target_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    reason: str


class ItemReopened(Correction):
    kind: Literal["item_reopened"]


class Changes(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    text: str | None = None
    conclusion: str | None = None
    reason: str | None = None
    basis: NoteBasis | ItemBasis | None = None
    url: str | None = None
    citations: list[Citation] | None = None


class AmendmentAnnotation(Correction):
    kind: Literal["amendment"]
    changes: Changes | None = None
    retracted: bool = False


AnnotationValue = (
    NoteAnnotation
    | ItemAddressed
    | ProposedFinding
    | FindingDisposition
    | FindingRevalidation
    | ClientQuestion
    | ClientAnswer
    | ScopeDecisionAnnotation
    | DiscrepancyAnnotation
    | ItemReopened
    | AmendmentAnnotation
)
ANNOTATION = TypeAdapter(Annotated[AnnotationValue, Field(discriminator="kind")])


def _prose(value: str) -> str:
    result = safe_text(value).strip()
    if not result:
        raise ValueError("empty annotation text")
    return result


def _external_url(value: str | None) -> str:
    url = validate_external_reference_url(value)
    # An external URL intentionally contains a public host/path. Reject credentials rather
    # than applying the account-prose redactor, which would destroy the source URL.
    if mask_credentials(url)[1]:
        raise ValueError("unsafe annotation data")
    return url


def _live_source(citation: Citation) -> bool:
    return isinstance(citation, ArtefactCitation) and citation.path.startswith("live/")


def _allows_failed_read(annotation: AnnotationValue) -> bool:
    return (
        isinstance(annotation, NoteAnnotation) and annotation.kind == "evidence_limitation"
    ) or (isinstance(annotation, ItemAddressed) and annotation.basis == "limitation")


def _check_citations(
    project: Path,
    citations: list[Citation],
    allowed: frozenset[str] | None = None,
    *,
    live: Mapping[str, str] | None = None,
    allow_failed_live: bool = False,
    emitted: frozenset[str] | None = None,
    item: tuple[str, str] | None = None,
) -> tuple[list[Citation], bool]:
    checked = []
    evidence_checks = []
    for citation in citations:
        failed = False
        if isinstance(citation, SnapshotCitation):
            if alias := SNAPSHOT_ALIAS.fullmatch(citation.snapshot):
                matches = list((project / "snapshots").glob("[0-9]" * 12 + "-" + alias[1]))
                if len(matches) == 1:
                    # Local engine citations keep the actual snapshot directory name.
                    citation = citation.model_copy(update={"snapshot": matches[0].name})
            token = citation_token(citation)
            if emitted is not None and token not in emitted:
                raise ValueError("snapshot citation was not emitted in the current phase")
            if allowed is not None and token not in allowed:
                if emitted is not None:
                    raise ValueError("citation is from a replaced snapshot")
                raise ValueError("invalid citation")
            fields = [hide_snapshot_account(citation.snapshot), citation.key, citation.region]
        else:
            fields = [citation.path]
            if _live_source(citation):
                if live is None:
                    live = live_read_citations(read_logbook(project))
                token = live_citation_token(citation.path)
                if token is None or token not in live:
                    raise ValueError("invalid citation")
                failed = live[token] == "failed"
                if failed and not allow_failed_live:
                    raise ValueError("failed live reads only support a limitation")
        if any(safe_text(field) != field for field in fields):
            raise ValueError("unsafe citation")
        result = check_citation(project, citation)
        if not result.exists:
            raise ValueError("invalid citation")
        checked.append(citation)
        if not failed:
            evidence_checks.append((citation, result))
    checks = tuple(evidence_checks)
    return checked, has_item_evidence(*item, checks) if item else has_collected_evidence(checks)


def clean(
    project: Path,
    annotation: AnnotationValue,
    allowed: frozenset[str],
    live: Mapping[str, str],
    *,
    item_emitted: frozenset[str] = frozenset(),
) -> AnnotationValue:
    item = (
        (annotation.phase_id, annotation.item_id) if isinstance(annotation, ItemAddressed) else None
    )
    if item == ("phase-1", "1.3") and annotation.basis == "limitation":
        from drystone.mcp.reading import recorded_region_scope

        scope = recorded_region_scope(read_logbook(project))
        if scope is None:
            raise ValueError("ask the auditor to confirm the regions in scope")
        annotation = annotation.model_copy(
            update={
                "basis": "auditor_declaration",
                "conclusion": engine_text(
                    "region_scope.conclusion", audit_language(project), regions=", ".join(scope[1])
                ),
                "reason": None,
                "citations": (),
            }
        )
    citations, collected = _check_citations(
        project,
        annotation.citations,
        allowed,
        live=live,
        allow_failed_live=_allows_failed_read(annotation),
        emitted=item_emitted if item else None,
        item=item,
    )
    if isinstance(annotation, ProposedFinding) and not citations:
        raise ValueError("proposed finding requires a valid citation")
    changes = {"citations": citations}
    if annotation.phase_id is None:
        if annotation.item_id is not None:
            raise ValueError("item scope requires a phase")
    else:
        phase = get_phase(annotation.phase_id)
        if annotation.item_id is not None and annotation.item_id not in {
            item.id for item in phase.items
        }:
            raise ValueError("unknown catalog item")
    match annotation:
        case NoteAnnotation():
            basis = (
                (annotation.basis or ("verified" if collected else _NOTE_BASIS[annotation.kind]))
                if annotation.kind == "note"
                else _NOTE_BASIS[annotation.kind]
            )
            if basis == "verified" and not collected:
                basis = "pending_verification"
            if basis == "external_reference":
                changes["url"] = _external_url(annotation.url)
            elif annotation.url is not None:
                raise ValueError("URL requires an external reference note")
            changes.update(text=_prose(annotation.text), basis=basis)
        case ItemAddressed():
            if annotation.basis == "evidence":
                if not collected:
                    raise ValueError("reviewed item requires collected evidence")
                changes["conclusion"] = _prose(annotation.conclusion or "")
                changes["reason"] = None
            elif annotation.basis == "auditor_declaration":
                if not (annotation.conclusion or "").strip():
                    raise ValueError("auditor declaration requires a statement")
                changes.update(conclusion=_prose(annotation.conclusion or ""), reason=None)
            else:
                if not (annotation.reason or "").strip():
                    raise ValueError("item treatment requires a reason")
                changes.update(conclusion=None, reason=_prose(annotation.reason or ""))
        case ProposedFinding():
            changes.update(
                title=_prose(annotation.title), description=_prose(annotation.description)
            )
        case FindingDisposition():
            changes["reason"] = _prose(annotation.reason)
        case FindingRevalidation():
            if annotation.basis == "evidence":
                if not collected or annotation.statement is not None:
                    raise ValueError("revalidation requires collected evidence")
            elif citations or not (annotation.statement or "").strip():
                raise ValueError(
                    "revalidation by declaration requires a statement without citations"
                )
            else:
                changes["statement"] = _prose(annotation.statement or "")
        case ClientQuestion():
            changes.update(question=_prose(annotation.question), reason=_prose(annotation.reason))
        case ClientAnswer():
            changes.update(answer=_prose(annotation.answer), source=_prose(annotation.source))
            if annotation.sensitivity is not None:
                identifier = annotation.sensitivity.store.identifier
                if safe_text(identifier) != identifier:
                    raise ValueError("unsafe annotation data")
        case ScopeDecisionAnnotation():
            if not annotation.explicit:
                raise ValueError("scope decision must be explicit")
            changes["text"] = _prose(annotation.text)
        case DiscrepancyAnnotation():
            if not collected:
                raise ValueError("discrepancy requires collected evidence")
            changes.update(
                auditor_statement=_prose(annotation.auditor_statement),
                evidence_statement=_prose(annotation.evidence_statement),
            )
        case Correction():
            changes["reason"] = _prose(annotation.reason)
            if isinstance(annotation, AmendmentAnnotation) and annotation.changes is not None:
                fields = annotation.changes.model_dump(exclude_unset=True)
                for key in ("text", "conclusion", "reason"):
                    if key in fields:
                        if not isinstance(fields[key], str):
                            raise ValueError("invalid text correction")
                        fields[key] = _prose(fields[key])
                if fields.get("url") is not None:
                    fields["url"] = _external_url(fields["url"])
                if "citations" in fields:
                    checked, _ = _check_citations(
                        project, _CITATIONS.validate_python(fields["citations"]), allowed, live=live
                    )
                    fields["citations"] = checked
                changes["changes"] = Changes.model_validate(fields)
    return annotation.model_copy(update=changes)


def route_note_conflict(
    project: Path, annotation: AnnotationValue, language: str
) -> AnnotationValue:
    if not isinstance(annotation, NoteAnnotation):
        return annotation
    scope = annotation.phase_id, annotation.item_id
    target_id = annotation.contradicts_review_id
    # Guard the known 1.1 failure even if the extractor omitted the conflict marker.
    denies_recorded_identity = scope == ("phase-1", "1.1") and _MISSING_IDENTITY.fullmatch(
        " ".join(annotation.text.split())
    )
    if target_id is None and not denies_recorded_identity:
        return annotation
    view = read_logbook(project)
    review = (
        current_item_reviews(view).get((annotation.phase_id, annotation.item_id))
        if annotation.phase_id is not None and annotation.item_id is not None
        else None
    )
    if target_id is not None:
        if review is None or review.id != target_id or not review.conclusion:
            raise ValueError("discrepancy target must be the current review for this item")
    else:
        if review is None or not review.conclusion or review.basis != "evidence":
            return annotation
        saved = load_project(project.name, base=project.parent)
        identity = resolve_audit_identity(project, saved, logbook=view)
        if identity is None or not isinstance(identity.citation, SnapshotCitation):
            return annotation
    # The target's own citations can come from an older snapshot; they are attached
    # by the engine from the persisted review, not taken from the extractor's reply.
    citations, collected = _check_citations(
        project, list(dict.fromkeys((*review.citations, *annotation.citations)))
    )
    if not collected:
        raise ValueError("discrepancy requires collected evidence")
    return DiscrepancyAnnotation(
        kind="discrepancy",
        phase_id=review.phase_id,
        item_id=review.item_id,
        target_id=review.id,
        # The canonical record uses this field for the side sourced to the turn.
        auditor_statement=engine_text(
            "scribe.discrepancy.candidate_note", language, text=annotation.text
        ),
        evidence_statement=_prose(review.conclusion),
        citations=citations,
    )


class _AlreadyWritten(ValueError):
    pass


def _append_once(
    project: Path, entry_id: str, payload: dict | Callable[[LogbookView], dict], *, guard=None
) -> str:
    def check(view: LogbookView) -> None:
        if previous := next((entry for entry in view.entries if entry.id == entry_id), None):
            if (
                isinstance(payload, dict)
                and payload["type"] == "proposed_finding"
                and isinstance(previous, Note)
            ):
                # An older worker may have written a fallback note before checkpointing.
                raise LogbookError("citation does not exist or is invalid")
            raise _AlreadyWritten()
        if guard is not None:
            guard(view)

    try:
        return append(project, payload, id_generator=lambda: entry_id, guard=check).id
    except _AlreadyWritten:
        return entry_id


def write_annotation(
    project: Path,
    turn_id: str,
    index: int,
    annotation: AnnotationValue,
    *,
    phase_evidence: PhaseEvidence | None = None,
    answering_models: tuple[str, ...] = (),
) -> str:
    model_source = {"answering_models": answering_models} if answering_models else {}
    origin = {**_ORIGIN, **model_source}
    # A persisted plan can predate live citation validation or outlive its artefact.
    live = [citation for citation in annotation.citations if _live_source(citation)]
    if live:
        _check_citations(project, live, allow_failed_live=_allows_failed_read(annotation))
    citations = [citation.model_dump() for citation in annotation.citations]
    entry_id = uuid5(NAMESPACE_URL, f"drystone/scribe/{turn_id}/{index}").hex
    match annotation:
        case NoteAnnotation():
            return _append_once(
                project,
                entry_id,
                {
                    **origin,
                    "type": "note",
                    "text": annotation.text,
                    "basis": annotation.basis,
                    "url": annotation.url,
                    "turn_id": turn_id,
                    "citations": citations,
                },
            )
        case ItemAddressed():
            # Recover both deterministic IDs and the marker used by older prepared turns.
            legacy = f"{annotation.conclusion}\n<!-- drystone-scribe:{entry_id} -->"
            for entry in read_logbook(project).entries:
                if (
                    isinstance(entry, ItemReviewed)
                    and entry.origin == "agent_proposed"
                    and entry.phase_id == annotation.phase_id
                    and entry.item_id == annotation.item_id
                    and (entry.id == entry_id or entry.conclusion == legacy)
                ):
                    return entry.id
            snapshots = [c for c in annotation.citations if isinstance(c, SnapshotCitation)]
            if snapshots:
                # A prepared plan can be replayed after a phase or snapshot transition.
                opening = active_phase_opening(project)
                emitted = (
                    phase_evidence.for_phase(opening, annotation.phase_id)
                    if phase_evidence is not None
                    else frozenset()
                )
                _check_citations(
                    project, snapshots, current_snapshot_citations(project), emitted=emitted
                )
            if answering_models:
                # Use the canonical append with the progress writer's phase checks under lock.
                def guard(view: LogbookView) -> None:
                    phase = get_phase(annotation.phase_id)
                    if phase_status(phase.id, view, phases=(phase,)) is not PhaseStatus.in_progress:
                        raise ProgressError(f"phase {phase.id} is not in progress")
                    if annotation.item_id not in {item.id for item in phase.items}:
                        raise ProgressError(
                            f"unknown catalog item {phase.id}/{annotation.item_id}",
                            (annotation.item_id,),
                        )

                return _append_once(
                    project,
                    entry_id,
                    {
                        **origin,
                        "type": "item_reviewed",
                        "phase_id": annotation.phase_id,
                        "item_id": annotation.item_id,
                        "basis": annotation.basis,
                        "conclusion": annotation.conclusion,
                        "reason": annotation.reason,
                        "citations": citations,
                    },
                    guard=guard,
                )
            return record_resolution(
                project,
                annotation.phase_id,
                annotation.item_id,
                basis=annotation.basis,
                conclusion=annotation.conclusion,
                reason=annotation.reason,
                citations=citations,
                origin="agent_proposed",
                review_id=entry_id,
            ).id
        case ProposedFinding():
            return _append_once(
                project,
                entry_id,
                {
                    **annotation.model_dump(mode="json", exclude={"kind"}),
                    **model_source,
                    "type": "proposed_finding",
                    "source_turn_id": turn_id,
                },
            )
        case FindingDisposition():
            return _append_once(
                project,
                entry_id,
                {
                    **model_source,
                    "type": (
                        "finding_discarded"
                        if annotation.kind == "finding_discard"
                        else "finding_discard_undone"
                    ),
                    "finding_id": annotation.finding_id,
                    "reason": annotation.reason,
                    "source_turn_id": turn_id,
                },
            )
        case FindingRevalidation():
            return _append_once(
                project,
                entry_id,
                {
                    **model_source,
                    "type": "finding_revalidated",
                    "finding_id": annotation.finding_id,
                    "basis": annotation.basis,
                    "statement": annotation.statement,
                    "citations": citations,
                    "source_turn_id": turn_id,
                },
            )
        case ClientQuestion():
            question_key = " ".join(annotation.question.split()).casefold()
            question_id = uuid5(NAMESPACE_URL, f"drystone/scribe/{turn_id}/question/{question_key}")
            return _append_once(
                project,
                question_id.hex,
                {
                    **origin,
                    "type": "client_request",
                    "question": annotation.question,
                    "why": annotation.reason,
                    "priority": annotation.priority,
                    "topic_block": annotation.phase_id,
                    "origin_id": turn_id,
                    "unblocks": annotation.item_id,
                    "citations": citations,
                },
            )
        case ClientAnswer():
            answer_id = uuid5(
                NAMESPACE_URL, f"drystone/scribe/{turn_id}/answer/{annotation.question_id}"
            )
            return _append_once(
                project,
                answer_id.hex,
                {
                    **origin,
                    "type": "note",
                    "text": annotation.answer,
                    "basis": "auditor_declaration",
                    "turn_id": turn_id,
                    "client_request_id": annotation.question_id,
                    "client_answer_source": annotation.source,
                    "sensitivity": annotation.sensitivity,
                    "depends_on": [annotation.question_id],
                },
            )
        case ScopeDecisionAnnotation():
            decision_id = uuid5(NAMESPACE_URL, f"drystone/scribe/{turn_id}/scope/{annotation.text}")
            return _append_once(
                project,
                decision_id.hex,
                {
                    **origin,
                    "type": "scope_decision",
                    "text": annotation.text,
                    "turn_id": turn_id,
                    "citations": citations,
                },
            )
        case DiscrepancyAnnotation():
            return _append_once(
                project,
                entry_id,
                {
                    **model_source,
                    "type": "discrepancy",
                    "target_id": annotation.target_id,
                    "turn_id": turn_id,
                    "auditor_statement": annotation.auditor_statement,
                    "evidence_statement": annotation.evidence_statement,
                    "citations": citations,
                },
            )
        case Correction():
            reopened = isinstance(annotation, ItemReopened)
            if isinstance(annotation, AmendmentAnnotation) and annotation.changes is not None:
                live_changes = [
                    citation
                    for citation in (annotation.changes.citations or ())
                    if _live_source(citation)
                ]
                if live_changes:
                    _check_citations(project, live_changes)

            def amendment(view: LogbookView) -> dict:
                changes = (
                    None
                    if reopened or annotation.changes is None
                    else annotation.changes.model_dump(mode="json", exclude_unset=True)
                )
                target = view.by_id(annotation.target_id)
                if (
                    target is None
                    or target.retracted
                    or not isinstance(target.entry, (Note, ItemReviewed))
                ):
                    raise ValueError(CLARIFY_CORRECTION)
                if reopened and not isinstance(target.entry, ItemReviewed):
                    raise ValueError("reopening must target an item review")
                if changes is not None:
                    if isinstance(target.entry, ItemReviewed):
                        if not changes.keys() <= {"conclusion", "reason", "basis", "citations"}:
                            raise ValueError("invalid correction fields for target entry")
                        if "basis" in changes:
                            basis = changes["basis"]
                            if basis == target.entry.basis:
                                changes.pop("basis")
                            elif basis in {
                                "evidence",
                                "auditor_declaration",
                                "not_applicable",
                                "limitation",
                            }:
                                # Don't carry forward a justification from the superseded basis.
                                changes.setdefault("citations", [])
                                if basis in {"not_applicable", "limitation"}:
                                    changes.update(conclusion=None, reason=changes.get("reason"))
                                else:
                                    changes["reason"] = None
                            else:
                                raise ValueError("invalid correction fields for target entry")
                    elif not changes.keys() <= {"text", "basis", "citations", "url"}:
                        raise ValueError("invalid correction fields for target entry")
                    elif changes.get("basis", target.entry.basis) == "verified":
                        new = (
                            _CITATIONS.validate_python(changes["citations"])
                            if "citations" in changes
                            else list(target.entry.citations)
                        )
                        if not _check_citations(project, new)[1]:
                            raise ValueError("verified correction lacks collected evidence")

                return {
                    **origin,
                    "type": "amendment",
                    "target_id": annotation.target_id,
                    "reason": annotation.reason,
                    "turn_id": turn_id,
                    "citations": citations,
                    "changes": changes,
                    "retracted": reopened or annotation.retracted,
                }

            return _append_once(project, entry_id, amendment)
    raise AssertionError("unexpected annotation type")


def refusal(
    annotation: AnnotationValue | None,
    error: Exception,
    language: str,
    *,
    kind: str | None = None,
    detail: str | None = None,
    item_id: str | None = None,
) -> str:
    label = scribe_label(annotation.kind if annotation is not None else kind, language)
    if isinstance(annotation, ItemAddressed):
        item_id = annotation.item_id
    if item_id is not None:
        heading = engine_text("scribe.refusal.item", language, item_id=item_id)
    elif label is not None:
        heading = engine_text("scribe.refusal.kind", language, label=label)
    else:
        heading = engine_text("scribe.refusal.annotation", language)
    if isinstance(error, PrivacyLeakError):
        reason = "unsafe annotation data"
    elif isinstance(error, ValidationError):
        # Pydantic diagnostics can contain raw input values and multiple lines.
        reason = "invalid annotation data"
    else:
        reason = str(error) or "annotation refused"
    phase_id = annotation.phase_id if annotation is not None else None
    reason = scribe_reason(reason, language, phase_id=phase_id)
    if detail and label is not None:
        reason = f"{reason} ({detail})"
    try:
        return " ".join(safe_text(f"{heading}: {reason}").split())[:200]
    except PrivacyLeakError:
        heading = engine_text("scribe.refusal.annotation", language)
        reason = scribe_reason("unsafe annotation data", language)
        return f"{heading}: {reason}"


def summary(annotation: AnnotationValue, language: str) -> str:
    match annotation:
        case NoteAnnotation() | ScopeDecisionAnnotation():
            text = annotation.text
        case ItemAddressed():
            text = f"{annotation.item_id}: {annotation.conclusion or annotation.reason}"
        case ProposedFinding():
            text = annotation.title
        case FindingDisposition():
            text = f"{annotation.finding_id}: {annotation.reason}"
        case FindingRevalidation():
            text = annotation.finding_id
        case ClientQuestion():
            text = annotation.question
        case ClientAnswer():
            text = annotation.answer
        case DiscrepancyAnnotation():
            text = f"{annotation.auditor_statement} ↔ {annotation.evidence_statement}"
        case Correction():
            text = annotation.reason
    label = engine_text(f"scribe.label.{annotation.kind}", language)
    return safe_text(f"{label}: {' '.join(text.split())}")[:200]
