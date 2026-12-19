"""Strict immutable records for the append-only project logbook."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Literal, NamedTuple

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    JsonValue,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)

from drystone.audit.s3_destination_archive import bucket_name, bucket_region
from drystone.facts.attack_paths import PathLink

from .citations import Citation, SnapshotCitation


class LogbookError(ValueError):
    """A record could not be accepted or the log could not be accessed safely."""


class EntryType(StrEnum):
    project_created = "project_created"
    snapshot_collected = "snapshot_collected"
    phase_started = "phase_started"
    phase_closed = "phase_closed"
    phase_reopened = "phase_reopened"
    framework_reference_loaded = "framework_reference_loaded"
    live_read = "live_read"
    web_read = "web_read"
    auditor_input = "auditor_input"
    analysis_updated = "analysis_updated"
    format_preference = "format_preference"
    context_updated = "context_updated"
    project_updated = "project_updated"
    item_reviewed = "item_reviewed"
    item_proposed = "item_proposed"
    item_proposal_rejected = "item_proposal_rejected"
    review_question = "review_question"
    review_retry_authorized = "review_retry_authorized"
    review_run_started = "review_run_started"
    review_run_ended = "review_run_ended"
    review_relation_proposed = "review_relation_proposed"
    review_relation_accepted = "review_relation_accepted"
    review_relation_rejected = "review_relation_rejected"
    review_annex = "review_annex"
    proposed_finding = "proposed_finding"
    finding = "finding"
    finding_discarded = "finding_discarded"
    finding_discard_undone = "finding_discard_undone"
    finding_edited = "finding_edited"
    finding_to_revalidate = "finding_to_revalidate"
    finding_revalidated = "finding_revalidated"
    hypothesis = "hypothesis"
    lead = "lead"
    attack_path = "attack_path"
    scope_decision = "scope_decision"
    client_request = "client_request"
    executive_summary = "executive_summary"
    note = "note"
    discrepancy = "discrepancy"
    image_reading = "image_reading"
    amendment = "amendment"
    audit_restarted = "audit_restarted"
    diagram_created = "diagram_created"


class Entry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    schema_version: Literal[1] = 1
    seq: int = Field(ge=1)
    id: str = Field(pattern=r"^[0-9a-f]{32}$")
    ts: datetime

    @field_validator("ts")
    @classmethod
    def utc_only(cls, value: datetime) -> datetime:
        if (
            value.tzinfo is None
            or value.utcoffset() is None
            or value.utcoffset().total_seconds() != 0
        ):
            raise ValueError("timestamp must be timezone-aware UTC")
        return value.astimezone(UTC)


class ProjectCreated(Entry):
    type: Literal[EntryType.project_created]
    name: str = Field(min_length=1)
    account_id: str = Field(pattern=r"^[0-9]{12}$")
    regions: tuple[str, ...] = ()
    framework: str = Field(min_length=1)
    profile: str | None


class SnapshotCollected(Entry):
    type: Literal[EntryType.snapshot_collected]
    snapshot: str
    text: str = ""
    kind: Literal["full", "complement", "inventory"] = "full"
    parent: str | None = None
    inventory_snapshot: str | None = None
    regions: tuple[str, ...] = ()
    root_hash: str | None = None
    captured_at: datetime | None = None
    imported_at: datetime | None = None


class FrameworkReferenceLoaded(Entry):
    type: Literal[EntryType.framework_reference_loaded]
    phase_id: str
    framework: str
    version: str
    source_hash: str
    loaded_at: datetime


class PhaseStarted(Entry):
    type: Literal[EntryType.phase_started]
    phase_id: str
    text: str = ""


class PhaseClosed(Entry):
    type: Literal[EntryType.phase_closed]
    phase_id: str
    declared_limitations: tuple[str, ...] = ()
    untreated_optional: tuple[str, ...] = ()
    undecided_proposals: tuple[str, ...] = ()
    reason: str = ""  # Retained for legacy closure entries.

    @model_validator(mode="before")
    @classmethod
    def discard_legacy_verdict(cls, value: object) -> object:
        if isinstance(value, dict) and value.get("verdict") in (
            "achieved",
            "partial",
            "not_reached",
            "blocked",
        ):
            return {key: item for key, item in value.items() if key != "verdict"}
        return value


class PhaseReopened(Entry):
    type: Literal[EntryType.phase_reopened]
    phase_id: str
    reason: str = Field(min_length=1)


class LiveRead(Entry):
    type: Literal[EntryType.live_read]
    text: str = ""
    citations: tuple[Citation, ...] = ()
    command: str | None = None
    exit_code: int | None = None
    outcome: str | None = None
    flags: tuple[str, ...] = ()


class WebRead(Entry):
    type: Literal[EntryType.web_read]
    url: str
    final_url: str | None = None
    outcome: Literal["served", "refused"]
    reason: str | None = None
    citations: tuple[Citation, ...] = ()


class AuditorInput(Entry):
    type: Literal[EntryType.auditor_input]
    text: str = ""
    citations: tuple[Citation, ...] = ()
    phase_id: str | None = None
    item_id: str | None = None
    kind: Literal["text", "image"] | None = None


class AnalysisUpdated(Entry):
    type: Literal[EntryType.analysis_updated]
    text: str = ""
    citations: tuple[Citation, ...] = ()
    phase_id: str | None = None
    item_id: str | None = None
    version_id: str | None = None
    file_path: str | None = None
    source_entry_ids: tuple[str, ...] = ()
    findings_source_entry_ids: tuple[str, ...] | None = None
    prose_pending: bool = False


class FormatPreference(Entry):
    type: Literal[EntryType.format_preference]
    text: str = Field(min_length=1, max_length=500)
    origin: Literal["agent_proposed", "auditor"]
    confirmed_by_auditor: Literal[True]


class ContextUpdated(Entry):
    type: Literal[EntryType.context_updated]
    section: str
    field: str
    old_value: JsonValue
    new_value: JsonValue
    origin: Literal["auditor", "agent_confirmed", "document"]


class ProjectUpdated(Entry):
    type: Literal[EntryType.project_updated]
    field: Literal["framework", "style"]
    old_value: JsonValue
    new_value: JsonValue


class TurnAttributable(Entry):
    answering_models: tuple[str, ...] = Field(default=(), exclude_if=lambda models: not models)


class Judgement(TurnAttributable):
    origin: Literal["agent_proposed", "auditor"]
    confirmed_by_auditor: Literal[True]
    depends_on: tuple[str, ...] = ()


ItemBasis = Literal["evidence", "auditor_declaration", "not_applicable", "limitation"]
ItemResolution = Literal["reviewed", "not_applicable", "blocked"]
_LEGACY_BASES: dict[ItemResolution, ItemBasis] = {
    "reviewed": "evidence",
    "not_applicable": "not_applicable",
    "blocked": "limitation",
}
_BASIS_RESOLUTIONS: dict[ItemBasis, ItemResolution] = {
    "evidence": "reviewed",
    "auditor_declaration": "reviewed",
    "not_applicable": "not_applicable",
    "limitation": "blocked",
}


class ItemReviewed(Judgement):
    type: Literal[EntryType.item_reviewed]
    phase_id: str
    item_id: str
    resolution: ItemResolution
    basis: ItemBasis
    conclusion: str | None = None
    reason: str | None = None
    citations: tuple[Citation, ...] = ()
    client_request_id: str | None = None

    @model_validator(mode="before")
    @classmethod
    def read_legacy_resolution(cls, value: object) -> object:
        if not isinstance(value, dict):
            return value
        resolution, basis = value.get("resolution"), value.get("basis")
        if "basis" not in value and isinstance(resolution, str) and resolution in _LEGACY_BASES:
            return {**value, "basis": _LEGACY_BASES[resolution]}
        if "resolution" not in value and isinstance(basis, str) and basis in _BASIS_RESOLUTIONS:
            return {**value, "resolution": _BASIS_RESOLUTIONS[basis]}
        return value

    @model_validator(mode="after")
    def consistent_basis(self) -> ItemReviewed:
        if self.resolution != _BASIS_RESOLUTIONS[self.basis]:
            raise ValueError("item treatment basis does not match resolution")
        return self


class ItemProposed(Entry):
    type: Literal[EntryType.item_proposed]
    phase_id: str
    item_id: str
    basis: ItemBasis
    conclusion: str | None = None
    reason: str | None = None
    citations: tuple[Citation, ...] = ()
    origin: Literal["agent_proposed"] = "agent_proposed"

    @model_validator(mode="after")
    def complete(self) -> ItemProposed:
        if self.basis == "evidence" and not (self.conclusion or "").strip():
            raise ValueError("evidence proposal requires a conclusion")
        if self.basis in {"limitation", "not_applicable"} and not (self.reason or "").strip():
            raise ValueError("limitation or not applicable proposal requires a reason")
        if self.basis == "auditor_declaration" and not (self.reason or "").strip():
            raise ValueError("auditor declaration proposal requires a scope decision reason")
        return self


class ItemProposalRejected(Entry):
    type: Literal[EntryType.item_proposal_rejected]
    proposal_id: str
    phase_id: str
    item_id: str
    reason: str | None = None
    confirmed_by_auditor: Literal[True] = True


class ReviewRetryAuthorized(Entry):
    """Auditor permission to revisit one previously rejected item."""

    type: Literal[EntryType.review_retry_authorized]
    phase_id: str
    item_id: str
    confirmed_by_auditor: Literal[True] = True


class ReviewRunStarted(Entry):
    """Boundary for one phase review (including its optional reference)."""

    type: Literal[EntryType.review_run_started]
    phase_id: str
    source_hash: str | None = None
    framework: str | None = None
    version: str | None = None
    items_only_complete_at_start: bool = False
    # Whether the reference the run started with carried a review focus.
    focused: bool = False


class ReviewRunEnded(Entry):
    """Auditor closure of an open review run; undecided proposals stay pending."""

    type: Literal[EntryType.review_run_ended]
    phase_id: str
    run_id: str
    confirmed_by_auditor: Literal[True] = True


RelationState = Literal["supported", "contradicted", "not_determinable"]


class ReviewRelationProposed(Entry):
    type: Literal[EntryType.review_relation_proposed]
    run_id: str
    phase_id: str
    framework: str = Field(min_length=1)
    version: str = Field(min_length=1)
    requirement_id: str = Field(min_length=1)
    state: RelationState
    explanation: str = Field(min_length=1)
    item_ids: tuple[str, ...] = ()
    finding_ids: tuple[str, ...] = ()
    origin: Literal["agent_proposed"] = "agent_proposed"
    confirmed_by_auditor: Literal[False] = False

    @model_validator(mode="after")
    def citations_required(self) -> ReviewRelationProposed:
        if not self.item_ids and not self.finding_ids:
            raise ValueError("a relation needs item or finding ids")
        if self.state == "contradicted" and not self.finding_ids:
            raise ValueError("a contradicted relation requires a finding")
        return self


class ReviewRelationAccepted(Entry):
    type: Literal[EntryType.review_relation_accepted]
    proposal_id: str
    run_id: str
    confirmed_by_auditor: Literal[True] = True


class ReviewRelationRejected(Entry):
    type: Literal[EntryType.review_relation_rejected]
    proposal_id: str
    run_id: str
    confirmed_by_auditor: Literal[True] = True


class ReviewAnnex(Entry):
    type: Literal[EntryType.review_annex]
    run_id: str
    phase_id: str
    framework: str = Field(min_length=1)
    version: str = Field(min_length=1)
    requirement_ids: tuple[str, ...] = ()


class ReviewQuestion(Entry):
    """Evidence gap raised by the assistant, not an auditor-confirmed treatment."""

    type: Literal[EntryType.review_question]
    phase_id: str
    item_id: str
    question: str = Field(min_length=1)
    why: str = Field(min_length=1)
    priority: str = "normal"
    topic_block: str = "automatic_phase_review"
    origin_id: str = ""
    unblocks: str = ""
    answer: str = ""
    citations: tuple[Citation, ...] = ()
    origin: Literal["agent_proposed"] = "agent_proposed"
    confirmed_by_auditor: Literal[False] = False


FindingId = Annotated[str, Field(pattern=r"^H-[1-9][0-9]*$")]
FindingSeverity = Literal["critical", "high", "medium", "low", "info"]
FindingBasis = Literal["evidence", "auditor_declaration"]


class ProposedFinding(TurnAttributable):
    type: Literal[EntryType.proposed_finding]
    finding_id: FindingId
    phase_id: str
    item_id: str
    title: str = Field(min_length=1)
    description: str
    severity: FindingSeverity
    citations: tuple[Citation, ...] = ()
    source_turn_id: str = ""
    depends_on: tuple[str, ...] = ()
    origin: Literal["agent_proposed", "engine_proposed"] = "agent_proposed"
    category: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_]*$")

    @model_validator(mode="after")
    def validate_category(self) -> ProposedFinding:
        if (self.origin == "engine_proposed") != (self.category is not None):
            raise ValueError("only engine proposals have a predefined category")
        return self


class FindingDisposition(TurnAttributable):
    type: Literal[EntryType.finding_discarded, EntryType.finding_discard_undone]
    finding_id: FindingId
    reason: str = Field(min_length=1)
    source_turn_id: str

    @field_validator("reason")
    @classmethod
    def nonblank_reason(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("finding disposition requires a reason")
        return value.strip()


class FindingEdit(Entry):
    type: Literal[EntryType.finding_edited]
    finding_id: FindingId
    severity: FindingSeverity | None = None
    title: str | None = Field(default=None, min_length=1)
    description: str | None = None

    @model_validator(mode="after")
    def has_changes(self) -> FindingEdit:
        if self.title is not None and not self.title.strip():
            raise ValueError("finding title cannot be blank")
        if not self.changes():
            raise ValueError("finding edit requires a change")
        return self

    def changes(self) -> dict[str, str]:
        return {
            key: value
            for key in ("severity", "title", "description")
            if (value := getattr(self, key)) is not None
        }


class FindingToRevalidate(Entry):
    type: Literal[EntryType.finding_to_revalidate]
    finding_id: FindingId
    snapshot: str
    changes: tuple[str, ...] = Field(min_length=1)


class FindingRevalidated(TurnAttributable):
    type: Literal[EntryType.finding_revalidated]
    finding_id: FindingId
    basis: FindingBasis
    statement: str | None = None
    citations: tuple[Citation, ...] = ()
    source_turn_id: str

    @model_validator(mode="after")
    def validate_basis(self) -> FindingRevalidated:
        if self.basis == "auditor_declaration":
            if not (self.statement or "").strip() or self.citations:
                raise ValueError(
                    "revalidation by declaration requires a statement without citations"
                )
        elif self.statement is not None or not self.citations:
            raise ValueError("revalidation requires collected evidence")
        return self


class Finding(Judgement):
    type: Literal[EntryType.finding]
    finding_id: FindingId | None = None
    basis: FindingBasis = "evidence"
    statement: str | None = None
    title: str = Field(min_length=1)
    severity: FindingSeverity
    verification: Literal["potential", "verified", "withdrawn"]
    affected_resources: tuple[str, ...]
    description: str
    rationale: str
    citations: tuple[Citation, ...]
    raw_excerpt: str | None = None
    reproduction_steps: tuple[str, ...]
    recommendation: str
    status: Literal["open", "accepted_risk", "resolved"]
    phase_id: str
    item_id: str
    framework_refs: tuple[str, ...] = ()
    related_finding_ids: tuple[str, ...] = ()
    severity_change_condition: str
    confirmation_query: str | None = None
    # Optional auditor reason for accepting the finding; absent in older logbooks.
    reason: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def validate_statement(self) -> Finding:
        if self.basis == "auditor_declaration" and not (self.statement or "").strip():
            raise ValueError("auditor declaration requires a statement")
        if self.basis == "evidence" and self.statement is not None:
            raise ValueError("statement requires an auditor declaration basis")
        return self

    @model_validator(mode="after")
    def potential_needs_query(self) -> Finding:
        if self.verification == "potential" and not (self.confirmation_query or "").strip():
            raise ValueError("potential finding needs confirmation_query")
        return self


class HypothesisIndication(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    text: str = Field(min_length=1)
    citations: tuple[Citation, ...] = ()
    depends_on: tuple[str, ...] = ()


class Hypothesis(Judgement):
    type: Literal[EntryType.hypothesis]
    statement: str = Field(min_length=1)
    indications: tuple[HypothesisIndication, ...] = ()
    unconfirmed: str
    confirm_by: str
    finding_ids: tuple[str, ...]
    phase_id: str
    item_id: str
    status: Literal["open", "confirmed", "refuted"] = "open"


class Lead(Judgement):
    type: Literal[EntryType.lead]
    text: str
    citations: tuple[Citation, ...] = ()


class AttackPath(Judgement):
    type: Literal[EntryType.attack_path]
    validation_version: Literal[2] = 2
    text: str = Field(max_length=80, pattern=r"^[a-zA-Z ]*$")
    citations: tuple[Citation, ...] = ()
    path_id: str | None = Field(default=None, pattern=r"^(?:ap|am)-[0-9a-f]{16}$")
    state: Literal["considered", "confirmed", "discarded"] = "considered"
    reason: str = Field(default="", max_length=80, pattern=r"^[a-zA-Z ]*$")
    severity: FindingSeverity | None = None
    depends_on: tuple[str, ...] = ()
    evidence_fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    manual_links: tuple[PathLink, ...] = Field(default=(), max_length=6)

    @model_validator(mode="after")
    def validate_path_judgement(self) -> AttackPath:
        import re
        from itertools import pairwise

        safe_judgements = {
            "",
            "candidate",
            "reviewed",
            "auditor review",
            "confirmed",
            "discarded",
            "insufficient evidence",
            "false positive",
            "mitigated",
            "evidence changed",
            "not applicable",
            "unsupported",
        }
        if self.text.lower() not in safe_judgements or self.reason.lower() not in safe_judgements:
            raise ValueError("path judgement must use a closed reason vocabulary")
        if any(not re.fullmatch(r"[0-9a-f]{32}", value) for value in self.depends_on):
            raise ValueError("path dependencies must be logbook ids")
        if self.state != "considered" and (not self.path_id or not self.reason.strip()):
            raise ValueError("a path judgement needs a path id and reason")
        if self.state == "confirmed" and not self.evidence_fingerprint:
            raise ValueError("confirmation requires an evidence fingerprint")
        if self.manual_links:
            links = self.manual_links
            if any(a.target != b.source for a, b in pairwise(links)):
                raise ValueError("manual path links must form a chain")
            from drystone.facts.attack_paths import manual_path_id

            if self.path_id is not None and self.path_id != manual_path_id(
                links[0].source, links[-1].target, links
            ):
                raise ValueError("manual path id does not match the links")
            if self.state == "confirmed" and any(link.status != "verified" for link in links):
                raise ValueError("a deduced link cannot be confirmed")
        return self


class LegacyAttackPath(AttackPath):
    """Read-only pre-validation record; never evidence of a verified path."""

    validation_version: None = None
    text: str
    reason: str = ""
    severity: str | None = None
    path_id: str | None = Field(default=None, pattern=r"^ap-[0-9a-f]{16}$")

    @model_validator(mode="after")
    def validate_path_judgement(self) -> LegacyAttackPath:
        from itertools import pairwise

        if self.state != "considered" and (not self.path_id or not self.reason.strip()):
            raise ValueError("a path judgement needs a path id and reason")
        if self.state == "confirmed" and not self.evidence_fingerprint:
            raise ValueError("confirmation requires an evidence fingerprint")
        if self.manual_links and any(a.target != b.source for a, b in pairwise(self.manual_links)):
            raise ValueError("manual path links must form a chain")
        return self


class ScopeDecision(Judgement):
    type: Literal[EntryType.scope_decision]
    text: str
    citations: tuple[Citation, ...] = ()
    turn_id: str | None = None


class ClientRequest(Judgement):
    type: Literal[EntryType.client_request]
    question: str
    why: str
    priority: str
    topic_block: str
    origin_id: str
    unblocks: str
    answer: str = ""
    citations: tuple[Citation, ...] = ()


class ExecutiveSummary(Judgement):
    type: Literal[EntryType.executive_summary]
    text: str
    citations: tuple[Citation, ...] = ()


NoteBasis = Literal[
    "verified", "inferred", "auditor_declaration", "pending_verification", "external_reference"
]
StoreType = Literal[
    "s3_bucket",
    "rds_instance",
    "rds_cluster",
    "dynamodb_table",
    "sqs_queue",
    "sns_topic",
    "efs_file_system",
    "ebs_volume",
]
SensitivityValue = Literal["yes", "no", "unresolved"]


class StoreKey(NamedTuple):
    """The exact (type, region, identifier) triple used to join inventory rows."""

    type: StoreType
    region: str
    identifier: str


class StoreIdentity(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    type: StoreType
    region: str
    identifier: str = Field(min_length=1, max_length=1024)

    @model_validator(mode="after")
    def validate_inventory_identity(self) -> StoreIdentity:
        if not bucket_region(self.region) and not (
            self.type == "s3_bucket" and self.region == "unknown"
        ):
            raise ValueError("invalid store region")
        if (
            not self.identifier.isprintable()
            or any(char.isspace() or char == "|" for char in self.identifier)
            or (self.type == "s3_bucket" and not bucket_name(self.identifier))
        ):
            raise ValueError("invalid store identifier")
        return self

    @property
    def key(self) -> StoreKey:
        return StoreKey(self.type, self.region, self.identifier)


class SensitivityAnswer(BaseModel):
    """Typed assertion on a sourced, linked client answer; not snapshot evidence."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    store: StoreIdentity
    sensitive: SensitivityValue


_HTTP_URL = TypeAdapter(HttpUrl)


def validate_external_reference_url(value: str | None) -> str:
    message = "external reference requires an HTTP or HTTPS URL"
    if not value or not value.lower().startswith(("http://", "https://")):
        raise ValueError(message)
    try:
        _HTTP_URL.validate_python(value)
    except ValidationError:
        raise ValueError(message) from None
    return value


class Note(Judgement):
    type: Literal[EntryType.note]
    text: str
    citations: tuple[Citation, ...] = ()
    basis: NoteBasis | None = None
    url: str | None = None
    turn_id: str | None = None
    client_request_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    client_answer_source: str | None = None
    sensitivity: SensitivityAnswer | None = None

    @model_validator(mode="after")
    def validate_basis_source(self) -> Note:
        if self.client_request_id is not None:
            if not (self.client_answer_source or "").strip() or not self.text.strip():
                raise ValueError("client answer requires text and a source")
            if self.basis != "auditor_declaration" or self.citations:
                raise ValueError("client answer must be an auditor declaration without citations")
        elif self.client_answer_source is not None:
            raise ValueError("client answer source requires a linked question")
        if self.sensitivity is not None and self.client_request_id is None:
            raise ValueError("typed sensitivity requires a sourced client answer")
        if self.basis == "verified" and not self.citations:
            raise ValueError("verified notes require citations")
        if self.basis == "external_reference":
            validate_external_reference_url(self.url)
        elif self.url is not None:
            raise ValueError("URL requires an external reference note")
        return self


class Discrepancy(TurnAttributable):
    type: Literal[EntryType.discrepancy]
    target_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    turn_id: str = Field(min_length=1)
    auditor_statement: str = Field(min_length=1)
    evidence_statement: str = Field(min_length=1)
    citations: tuple[Citation, ...] = Field(min_length=1)

    @field_validator("turn_id", "auditor_statement", "evidence_statement")
    @classmethod
    def nonblank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("discrepancy requires both statements and an auditor turn")
        return value.strip()


class ImageReading(Judgement):
    type: Literal[EntryType.image_reading]
    text: str = Field(min_length=1)
    phase_id: str
    item_id: str
    citations: tuple[Citation, ...]


class Amendment(Judgement):
    type: Literal[EntryType.amendment]
    target_id: str
    reason: str = Field(min_length=1)
    turn_id: str | None = None
    citations: tuple[Citation, ...] = ()
    changes: dict[str, JsonValue] | None = None
    retracted: bool = False

    @model_validator(mode="after")
    def one_action(self) -> Amendment:
        if (self.changes is None) == (not self.retracted) or self.changes == {}:
            raise ValueError("amendment requires non-empty changes or retracted=True")
        return self


class AuditRestarted(Entry):
    """Marks an audit restart; the archived work sits in the named folder of the project."""

    type: Literal[EntryType.audit_restarted]
    archive: str = Field(pattern=r"^restart-[0-9]{8}T[0-9]{12}Z$")


class DiagramCreated(Entry):
    """Published diagram, not a finding or an item decision."""

    type: Literal[EntryType.diagram_created]
    subject: str = Field(min_length=1)
    diagram_type: str = Field(min_length=1)
    file_name: str = Field(pattern=r"^diagram-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.html$")
    citations: tuple[SnapshotCitation, ...]
    evidence_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")


LogEntry = Annotated[
    ProjectCreated
    | SnapshotCollected
    | AuditRestarted
    | DiagramCreated
    | PhaseStarted
    | PhaseClosed
    | PhaseReopened
    | FrameworkReferenceLoaded
    | LiveRead
    | WebRead
    | AuditorInput
    | AnalysisUpdated
    | FormatPreference
    | ContextUpdated
    | ProjectUpdated
    | ItemReviewed
    | ItemProposed
    | ItemProposalRejected
    | ProposedFinding
    | FindingDisposition
    | FindingEdit
    | FindingToRevalidate
    | FindingRevalidated
    | Finding
    | Hypothesis
    | Lead
    | AttackPath
    | ScopeDecision
    | ClientRequest
    | ReviewQuestion
    | ReviewRetryAuthorized
    | ReviewRunStarted
    | ReviewRunEnded
    | ReviewRelationProposed
    | ReviewRelationAccepted
    | ReviewRelationRejected
    | ReviewAnnex
    | ExecutiveSummary
    | Note
    | Discrepancy
    | ImageReading
    | Amendment,
    Field(discriminator="type"),
]
ENTRY_ADAPTER: TypeAdapter[LogEntry] = TypeAdapter(LogEntry)
