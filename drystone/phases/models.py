"""Phase catalog schema and package-resource loader."""

import re
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from drystone.core.patterns import EVIDENCE_KEY
from drystone.project.models import FIELD_LABELS


class CatalogError(ValueError):
    """A phase catalog is missing or invalid."""


_ITEM_ID = r"[1-9]\.([1-9][0-9]*)"


class CatalogReference(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    key: str = Field(pattern=EVIDENCE_KEY)
    facts: tuple[str, ...] = ()


class Condition(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    evidence_key: str = Field(pattern=EVIDENCE_KEY)
    predicate: str = Field(min_length=1)


class Item(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    id: str = Field(pattern=rf"^{_ITEM_ID}$")
    required: bool
    required_when_phase_closed: str | None = Field(default=None, pattern=r"^phase-[1-9]$")
    title: str = Field(min_length=1)
    question: str = Field(min_length=1)
    why_it_matters: str = Field(min_length=1)
    background: str = ""
    evidence: tuple[CatalogReference, ...] = ()
    commands: tuple[str, ...] = ()
    context_fields: tuple[str, ...] = ()
    not_applicable_when: tuple[Condition, ...] = ()
    references: tuple[str, ...] = ()
    feeds: tuple[str, ...] = ()

    @field_validator("context_fields")
    @classmethod
    def valid_context_fields(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for value in values:
            section, dot, field = value.partition(".")
            if not dot or field not in FIELD_LABELS.get(section, {}):
                raise ValueError(f"unknown client context field: {value}")
        return values

    @field_validator("commands")
    @classmethod
    def readonly_aws_commands(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for command in values:
            if not re.fullmatch(r"[A-Za-z0-9 _.,:=/@+-]+", command):
                raise ValueError(f"command contains unsupported characters: {command}")
            parts = command.split()
            if (
                len(parts) < 3
                or parts[0] != "aws"
                or not any(
                    parts[2] == verb or parts[2].startswith(verb + "-")
                    for verb in {"get", "list", "describe"}
                )
            ):
                raise ValueError(f"command must be a read-only aws command: {command}")
        return values

    @field_validator("feeds")
    @classmethod
    def valid_feeds(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for value in values:
            if not re.fullmatch(rf"phase-[1-9]|{_ITEM_ID}", value):
                raise ValueError(f"invalid feed target: {value}")
        return values


class Phase(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    schema_version: int = 1
    id: str = Field(pattern=r"^phase-[1-9]$")
    number: int = Field(ge=1, le=9)
    title: str = Field(min_length=1)
    objective: str = Field(min_length=1)
    milestone: str = Field(min_length=1)
    evidence: tuple[CatalogReference, ...] = ()
    commands: tuple[str, ...] = ()
    items: tuple[Item, ...] = Field(min_length=1)

    @field_validator("commands")
    @classmethod
    def readonly_aws_commands(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return Item.readonly_aws_commands(values)

    @model_validator(mode="after")
    def consistent_items(self) -> "Phase":
        if self.id != f"phase-{self.number}":
            raise ValueError("phase id and number must agree")
        ids = [item.id for item in self.items]
        if len(ids) != len(set(ids)):
            raise ValueError("item ids must be unique")
        if any(not re.fullmatch(rf"{self.number}\.[1-9][0-9]*", item.id) for item in self.items):
            raise ValueError("item id must start with its phase number")
        return self


_TranslatedTitle = Annotated[str, Field(min_length=1)]


class PhaseTranslation(BaseModel):
    """Display titles for one phase in a per-language translation file."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    title: _TranslatedTitle | None = None
    items: dict[str, _TranslatedTitle] = Field(default_factory=dict)
