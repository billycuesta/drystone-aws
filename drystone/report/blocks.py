"""The closed set of blocks an on-demand report may contain.

Raw HTML is not a block: the model forbids unknown fields and unknown types, and every
text field is cleaned of terminal and bidi controls before it can reach the renderer.
"""

from collections.abc import Sequence
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from drystone.brand import ANSI_SEQUENCE, CONTROL_CHARACTERS, sanitize_text


class ReportError(ValueError):
    """A report could not be validated, rendered or stored safely."""


def _required(value: str) -> str:
    cleaned = sanitize_text(value).strip()
    if not cleaned:
        raise ValueError("text must not be empty")
    return cleaned


def _optional(value: str) -> str:
    return sanitize_text(value).strip()


ShortText = Annotated[str, StringConstraints(max_length=300), AfterValidator(_required)]
LongText = Annotated[str, StringConstraints(max_length=4000), AfterValidator(_required)]
CommentText = Annotated[str, StringConstraints(max_length=600), AfterValidator(_required)]
Cell = Annotated[str, StringConstraints(max_length=2000), AfterValidator(_optional)]


def _page_text(value: str) -> str:
    # Item pages are kept verbatim: only terminal controls are removed, nothing is trimmed.
    return CONTROL_CHARACTERS.sub("", ANSI_SEQUENCE.sub("", value))


PageText = Annotated[str, StringConstraints(max_length=20000), AfterValidator(_page_text)]


class _Block(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class TitleBlock(_Block):
    """Starts one item section and one index entry."""

    type: Literal["title"]
    text: ShortText


class ParagraphBlock(_Block):
    type: Literal["paragraph"]
    text: LongText


class TableBlock(_Block):
    type: Literal["table"]
    caption: ShortText | None = None
    headers: tuple[ShortText, ...] = Field(min_length=1, max_length=20)
    rows: tuple[tuple[Cell, ...], ...] = Field(max_length=5000)

    @model_validator(mode="after")
    def rows_match_headers(self) -> "TableBlock":
        width = len(self.headers)
        if any(len(row) != width for row in self.rows):
            raise ValueError("every row must have one cell per header")
        return self


class ItemDataBlock(_Block):
    """One page of an item, exactly as the item page states it (rendered preformatted)."""

    type: Literal["item_data"]
    item: ShortText
    page: int = Field(ge=1, le=10000)
    pages: int = Field(ge=1, le=10000)
    text: PageText

    @model_validator(mode="after")
    def page_in_range(self) -> "ItemDataBlock":
        if self.page > self.pages:
            raise ValueError("page must not exceed the page count")
        return self


class RowLimitBlock(_Block):
    """Drystone's own notice that an item shows only some of its rows; never agent text.

    It is built by the item data layer from counts, so it carries no free text.
    """

    type: Literal["row_limit"]
    item: ShortText
    shown: int = Field(ge=0, le=1_000_000)
    total: int = Field(ge=0, le=1_000_000)
    start: int = Field(ge=1, le=1_000_001)


class FindingItem(_Block):
    title: ShortText
    severity: ShortText
    status: ShortText
    text: LongText


class FindingsBlock(_Block):
    type: Literal["findings"]
    items: tuple[FindingItem, ...] = Field(max_length=500)


class SummaryFinding(_Block):
    """A finding listed in a phase summary: title, severity and review state, never its detail."""

    title: ShortText
    severity: ShortText
    status: ShortText


class SummaryFindingsBlock(_Block):
    type: Literal["summary_findings"]
    items: tuple[SummaryFinding, ...] = Field(max_length=500)


CounterKey = Literal["findings", "evidence_collected", "evidence_not_collected"]


class Counter(_Block):
    key: CounterKey
    count: int = Field(ge=0, le=1_000_000)


class CountersBlock(_Block):
    """Counts only, computed by Drystone; a phase summary never shows data rows."""

    type: Literal["counters"]
    items: tuple[Counter, ...] = Field(max_length=10)


NoteKey = Literal["agent_added", "more_relevant", "without_relevant", "not_collected"]


class NoteBlock(_Block):
    """One localized line of a phase summary, built from a key and a count; never agent text."""

    type: Literal["note"]
    key: NoteKey
    count: int = Field(ge=0, le=1_000_000)


class NoticeBlock(_Block):
    type: Literal["notice"]
    level: Literal["info", "warning", "limit"]
    text: LongText


class EvidenceBlock(_Block):
    type: Literal["evidence"]
    items: tuple[LongText, ...] = Field(max_length=500)


class LimitsBlock(_Block):
    type: Literal["limits"]
    items: tuple[LongText, ...] = Field(max_length=500)


class ItemCommentBlock(_Block):
    """Agent interpretation: short, labelled, citing evidence, never changing figures."""

    type: Literal["item_comment"]
    text: CommentText
    citations: tuple[ShortText, ...] = Field(default=(), max_length=20)


Tone = Literal["danger", "warning", "ok", "neutral"]


class ToneCell(_Block):
    """A readable-table cell shown as a pill. The text is plain; the tone only picks the colour."""

    text: Cell
    tone: Tone


class ReadableTableBlock(_Block):
    """A table Drystone builds from an item's saved facts. Not in ReportBlock: never requested."""

    type: Literal["readable_table"]
    item: ShortText
    caption: ShortText
    headers: tuple[ShortText, ...] = Field(min_length=1, max_length=500)
    rows: tuple[tuple[Cell | ToneCell, ...], ...] = Field(max_length=5000)
    total: int = Field(ge=0, le=1_000_000)

    @model_validator(mode="after")
    def rows_match_headers(self) -> "ReadableTableBlock":
        width = len(self.headers)
        if any(len(row) != width for row in self.rows):
            raise ValueError("every row must have one cell per header")
        if self.total < len(self.rows):
            raise ValueError("total must not be less than the rows shown")
        return self


class ReadableNoteBlock(_Block):
    """Drystone's note for an item with nothing to tabulate. Not in ReportBlock: never requested."""

    type: Literal["readable_note"]
    item: ShortText


ReadableBlock = ReadableTableBlock | ReadableNoteBlock


# The executive summary: four fixed parts the assistant writes as prose, checked here. Drystone
# sets the risk level from the scope; each main finding names the highlights it rests on.
SUMMARY_ASSESSMENT_CHARS = 400
SUMMARY_FINDINGS_MAX = 6
SUMMARY_FINDING_CHARS = 140
SUMMARY_RECOMMENDATIONS_CHARS = 400
SUMMARY_CLOSING_CHARS = 300
RiskLevel = Literal["high", "moderate", "low"]
ProseText = Annotated[str, AfterValidator(_required)]


def _within(text: str | None, limit: int, part: str) -> None:
    if text is not None and len(text) > limit:
        raise ValueError(f"the executive summary {part} is longer than {limit} characters")


class SummaryFindingRequest(_Block):
    """One main finding the assistant words: the highlight ids it rests on, and its text."""

    highlights: tuple[ShortText, ...] = Field(default=(), max_length=50)
    text: ProseText

    @model_validator(mode="after")
    def within_limits(self) -> "SummaryFindingRequest":
        if not self.highlights:
            raise ValueError("a main finding must name at least one highlight id")
        _within(self.text, SUMMARY_FINDING_CHARS, "finding")
        return self


class ExecutiveSummaryRequest(_Block):
    """The assistant's executive summary: assessment, main findings, recommendations, closing."""

    type: Literal["executive_summary"]
    assessment: ProseText | None = None
    findings: tuple[SummaryFindingRequest, ...] = Field(default=(), max_length=50)
    recommendations: ProseText | None = None
    closing: ProseText | None = None

    @model_validator(mode="after")
    def within_limits(self) -> "ExecutiveSummaryRequest":
        if len(self.findings) > SUMMARY_FINDINGS_MAX:
            raise ValueError(f"the executive summary has more than {SUMMARY_FINDINGS_MAX} findings")
        _within(self.assessment, SUMMARY_ASSESSMENT_CHARS, "assessment")
        _within(self.recommendations, SUMMARY_RECOMMENDATIONS_CHARS, "recommendations")
        _within(self.closing, SUMMARY_CLOSING_CHARS, "closing")
        return self


_SUMMARY_REQUEST = TypeAdapter(ExecutiveSummaryRequest)


def parse_summary_request(raw: object) -> ExecutiveSummaryRequest:
    """Validate the assistant's executive summary; a bad one rejects the whole report."""
    try:
        return _SUMMARY_REQUEST.validate_python(raw)
    except ValidationError as exc:
        reason = exc.errors()[0]["msg"]
        raise ReportError(f"invalid report block: {reason}") from exc


class SummaryFindingLine(_Block):
    """A main finding as shown. Its highlight ids are kept for the sidecar, never rendered."""

    text: ProseText
    highlights: tuple[ShortText, ...] = Field(min_length=1, max_length=50)


class ExecutiveSummaryBlock(_Block):
    """The executive summary of an on-demand report, built by Drystone from the request.

    Four parts in order: the assessment, the main findings under a fixed heading, the
    recommendations, then the closing after the risk level. With no highlights in the scope it
    has only the assessment and the closing; Drystone shows its own sentence instead of findings.
    """

    type: Literal["executive_summary"]
    assessment: ProseText
    findings: tuple[SummaryFindingLine, ...] = Field(default=(), max_length=SUMMARY_FINDINGS_MAX)
    recommendations: ProseText | None = None
    closing: ProseText
    risk: RiskLevel
    empty: bool = False

    @model_validator(mode="after")
    def parts_match_the_scope(self) -> "ExecutiveSummaryBlock":
        if self.empty:
            if self.findings or self.recommendations is not None:
                raise ValueError("an executive summary without highlights has no findings")
        elif not self.findings or self.recommendations is None:
            raise ValueError("the executive summary needs its main findings and recommendations")
        return self


ReportBlock = Annotated[
    TitleBlock
    | ParagraphBlock
    | TableBlock
    | ItemDataBlock
    | RowLimitBlock
    | FindingsBlock
    | SummaryFindingsBlock
    | CountersBlock
    | NoteBlock
    | NoticeBlock
    | EvidenceBlock
    | LimitsBlock
    | ItemCommentBlock
    | ExecutiveSummaryBlock,
    Field(discriminator="type"),
]

_BLOCK = TypeAdapter(ReportBlock)


def parse_blocks(raw: Sequence[object]) -> tuple[ReportBlock, ...]:
    """Validate every block of a request; one bad block rejects the whole report."""
    blocks = []
    for item in raw:
        try:
            blocks.append(_BLOCK.validate_python(item))
        except ValidationError as exc:
            reason = exc.errors()[0]["msg"]
            raise ReportError(f"invalid report block: {reason}") from exc
    return tuple(blocks)
