"""Index GetAccountAuthorizationDetails entries without letting one entry sink a check.

A GAAD snapshot is a container of independent entities: users, groups, roles and
policies each get their own result. When a check raised on the first unreadable
entry, the runner reported a single account-level NOT_EVALUATED and every other
entity in the account stopped being judged; when a check skipped such an entry
instead, the entity quietly disappeared and the check looked cleaner than the
account is. Both are wrong in the same direction, so the libraries collect the
unusable entries and let the caller report them.

The container keeps its strictness: evidence that is not an object, or a required
section that is missing or not a list, cannot name any entity at all and stays a
check-level error.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

MALFORMED_ENTITY_NOTE = "the {kind} entry is malformed"


@dataclass(frozen=True, slots=True)
class EntityEntries:
    """Readable entities keyed by name, plus the entries that could not be read."""

    named: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    malformed: tuple[str, ...] = ()


def unidentified_entity_id(kind: str, position: int) -> str:
    """Position-qualified id for an entry with no readable name.

    The position is part of the id on purpose: two unreadable entries that share one
    id make the runner reject the duplicate, which collapses the whole check.
    """
    return f"unidentified-{kind}-{position}"


def malformed_entity_note(kind: str) -> str:
    return MALFORMED_ENTITY_NOTE.format(kind=kind)


def gaad_section(data: Any, section: str) -> tuple[Any, ...]:
    """The entries of one GAAD section, strict about the container only."""
    if not isinstance(data, Mapping):
        raise TypeError("iam/authorization_details must be an object")
    items = data.get(section)
    if not isinstance(items, (list, tuple)):
        raise TypeError(f"iam/authorization_details must contain {section}")
    return tuple(items)


def index_entities(data: Any, section: str, name_key: str, kind: str) -> EntityEntries:
    """Index one GAAD section by its name field, collecting what cannot be indexed.

    An entry that is not an object, or has no usable name, is returned as a
    position-qualified id. A check whose result is keyed on something else - a policy
    Arn, say - verifies that itself and reports the entry the same way.
    """
    named: dict[str, Mapping[str, Any]] = {}
    malformed: list[str] = []
    for position, item in enumerate(gaad_section(data, section)):
        name = _name_of(item, name_key)
        if name is None:
            malformed.append(unidentified_entity_id(kind, position))
            continue
        named[name] = item
    return EntityEntries(named=named, malformed=tuple(malformed))


@dataclass(frozen=True, slots=True)
class EntityRow:
    """One GAAD entry of one section, readable or not.

    A row carries its position so an unreadable entry can still be named: the id has to
    be unique, because the runner rejects a check that reports the same resource twice,
    and two nameless entries sharing one id would collapse the check again.
    """

    kind: str
    position: int
    name: str | None = None
    entity: Mapping[str, Any] | None = None

    @property
    def readable(self) -> bool:
        return self.entity is not None and isinstance(self.name, str) and bool(self.name)

    @property
    def resource_id(self) -> str:
        """The entity's own id: scoped by name when readable, by position when not."""
        if self.readable and self.name is not None:
            return f"{self.kind}/{self.name}"
        return unidentified_entity_id(self.kind, self.position)


def iter_entities(data: Any, sections: Iterable[tuple[str, str, str]]) -> tuple[EntityRow, ...]:
    """Walk several GAAD sections in order, keeping unreadable entries as rows.

    ``sections`` holds ``(section, name_key, kind)`` triples, the shape every IAM check
    already uses. The container stays strict; a broken entry becomes a row with no name
    for the caller to report as MANUAL.
    """
    rows: list[EntityRow] = []
    for section, name_key, kind in sections:
        for position, item in enumerate(gaad_section(data, section)):
            name = item.get(name_key) if isinstance(item, Mapping) else None
            if isinstance(name, str) and name:
                rows.append(EntityRow(kind=kind, position=position, name=name, entity=item))
            else:
                rows.append(EntityRow(kind=kind, position=position))
    return tuple(rows)


def entity_list(entity: Mapping[str, Any], field_name: str) -> tuple[Any, ...] | None:
    """One entity's own list field, or None when that entry cannot be read.

    An attachment list that is not a list belongs to exactly one entity: that entity
    can no longer be evaluated, but its neighbours still can.
    """
    items = entity.get(field_name, ())
    if not isinstance(items, (list, tuple)):
        return None
    return tuple(items)


def _name_of(item: Any, name_key: str) -> str | None:
    if not isinstance(item, Mapping):
        return None
    value = item.get(name_key)
    return value if isinstance(value, str) and value else None
