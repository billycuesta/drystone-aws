"""Tri-state IAM analysis outcomes with explicit reasons for unknowns."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

ConditionGate = tuple[str, str, Any]


class DecisionStatus(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    NOT_ALLOWED = "not_allowed"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Decision:
    """A policy outcome; UNKNOWN always carries a reason."""

    status: DecisionStatus
    reason: str | None = None
    gated_by: tuple[ConditionGate, ...] = ()

    def __post_init__(self) -> None:
        if self.status is DecisionStatus.UNKNOWN and not self.reason:
            raise ValueError("UNKNOWN decisions must include a reason")
        if self.status is not DecisionStatus.UNKNOWN and self.reason:
            raise ValueError("only UNKNOWN decisions may include a reason")

    @property
    def is_unknown(self) -> bool:
        return self.status is DecisionStatus.UNKNOWN


ALLOW = Decision(DecisionStatus.ALLOW)
DENY = Decision(DecisionStatus.DENY)
NOT_ALLOWED = Decision(DecisionStatus.NOT_ALLOWED)


def unknown(reason: str) -> Decision:
    return Decision(DecisionStatus.UNKNOWN, reason)
