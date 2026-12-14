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
    | ItemCommentBlock,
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
