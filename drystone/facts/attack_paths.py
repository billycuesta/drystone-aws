"""Attack path engine: candidate chains of saved-fact links, bounded and deterministic.

Public interface for the phase 8 tickets:

- `PathLink`: one validated link with a closed shape: type, source, target, mechanism,
  cited evidence keys, verified or deduced status, IAM action names and region. It has no
  free-text or value field. `attached_role` records an observed workload-role binding,
  distinct from actually assuming a role. A credential appears only as the `plaintext_credential`
  mechanism. Endpoints are inventory identifiers, `internet`, or an external account
  as `ext-account:<12-digit id>`; names, emails and addresses are rejected.
- `AttackPath`: an ordered chain of 1 to `MAX_LINKS` contiguous links from a start to an
  objective. A hypothetical `assumed_compromise` start is distinct from an observed
  `exposed_component`. `path_id` depends only on start, objective and the type sequence.
  `confirmable` is True only when every link is verified. Confirming, discarding or rating
  a path is the auditor's judgement and is never computed here.
- `search_paths(links, starts=..., objectives=..., max_links=..., per_pair_limit=...)`
  returns a `PathSearch`. Paths are deduplicated by (start, objective, type sequence),
  keeping the verified route when one exists, and capped at `per_pair_limit` for each
  start and objective. `truncated` counts every candidate left out: `capped` (dropped by the
  per-pair cap) plus `limit_cut` (routes stopped at the link limit that still had onward
  links). `exhausted` is True when the expansion budget ran out. Any of these means the
  list is not complete and must say so.

This module reads no account data, calls no AWS API and executes no path.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from itertools import pairwise
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from drystone.core.patterns import AWS_REGION, EVIDENCE_KEY, IAM_ACTION

MAX_LINKS = 6
PER_PAIR_LIMIT = 3
EXPANSION_BUDGET = 200_000

_NODE = re.compile(
    r"internet|ext-account:[0-9]{12}|(?!ext-account:)[a-z0-9-]{1,32}:[A-Za-z0-9_./:*-]{1,256}"
)
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


class LinkType(StrEnum):
    entry = "entry"
    network = "network"
    identity = "identity"
    indirect = "indirect"
    data = "data"
    credential = "credential"


class LinkStatus(StrEnum):
    verified = "verified"
    deduced = "deduced"


class Mechanism(StrEnum):
    public_entry = "public_entry"
    network_reach = "network_reach"
    role_assumption = "role_assumption"
    attached_role = "attached_role"
    policy_escalation = "policy_escalation"
    code_change_role = "code_change_role"
    store_read = "store_read"
    plaintext_credential = "plaintext_credential"


MECHANISMS: Mapping[LinkType, frozenset[Mechanism]] = {
    LinkType.entry: frozenset({Mechanism.public_entry}),
    LinkType.network: frozenset({Mechanism.network_reach}),
    LinkType.identity: frozenset(
        {Mechanism.role_assumption, Mechanism.attached_role, Mechanism.policy_escalation}
    ),
    LinkType.indirect: frozenset({Mechanism.code_change_role}),
    LinkType.data: frozenset({Mechanism.store_read}),
    LinkType.credential: frozenset({Mechanism.plaintext_credential}),
}


class StartKind(StrEnum):
    public_entry = "public_entry"
    identity = "identity"
    external_account = "external_account"
    exposed_component = "exposed_component"
    assumed_compromise = "assumed_compromise"


class ObjectiveKind(StrEnum):
    data_store = "data_store"
    administration = "administration"
    security_control = "security_control"
    trace_erasure = "trace_erasure"
    persistence = "persistence"


def _check_node(value: str) -> str:
    if not isinstance(value, str) or not _NODE.fullmatch(value) or _IPV4.search(value):
        raise ValueError("node must be an identifier, internet, or ext-account:<12-digit id>")
    return value


def _check_evidence(value: str) -> str:
    if not isinstance(value, str) or not EVIDENCE_KEY.fullmatch(value):
        raise ValueError("evidence must be a saved evidence key")
    return value


def _check_action(value: str) -> str:
    if not isinstance(value, str) or not IAM_ACTION.fullmatch(value):
        raise ValueError("api action must be an IAM action name")
    return value


def _check_region(value: str) -> str:
    if value != "global" and not (isinstance(value, str) and AWS_REGION.fullmatch(value)):
        raise ValueError("region must be an AWS region or global")
    return value


Node = Annotated[str, AfterValidator(_check_node)]
Evidence = Annotated[str, AfterValidator(_check_evidence)]
Action = Annotated[str, AfterValidator(_check_action)]
Region = Annotated[str, AfterValidator(_check_region)]


class PathLink(BaseModel):
    """One step of a candidate path. Closed shape: no free text, no value fields."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    type: LinkType
    source: Node
    target: Node
    mechanism: Mechanism
    evidence: tuple[Evidence, ...] = Field(min_length=1)
    status: LinkStatus
    api_actions: tuple[Action, ...] = ()
    region: Region

    @model_validator(mode="after")
    def mechanism_fits_type(self) -> PathLink:
        if self.mechanism not in MECHANISMS[self.type]:
            raise ValueError("mechanism does not belong to the link type")
        return self


def opaque_node(account_id: str, node: str) -> str:
    """Account-bound reference to an inventory node, without its original name."""
    if node == "internet" or node.startswith("ext-account:"):
        return node
    return "inv:" + hashlib.sha256(f"{account_id}:{node}".encode()).hexdigest()[:20]


def manual_path_id(start: str, objective: str, links: Iterable[PathLink]) -> str:
    """Disjoint ID for the complete, evidence-bound manual chain."""
    route = [link.model_dump(mode="json") for link in links]
    digest = hashlib.sha256(
        json.dumps([start, objective, route], sort_keys=True).encode()
    ).hexdigest()
    return f"am-{digest[:16]}"


def path_id(start: str, objective: str, links: Iterable[PathLink]) -> str:
    """Stable id from start, objective and the sequence of link types."""
    sequence = [item.type.value for item in links]
    digest = hashlib.sha256(json.dumps([start, objective, sequence]).encode()).hexdigest()
    return f"ap-{digest[:16]}"


class AttackPath(BaseModel):
    """A contiguous chain of links from a start to an objective. Never executed."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    start: Node
    start_kind: StartKind
    objective: Node
    objective_kind: ObjectiveKind
    links: tuple[PathLink, ...] = Field(min_length=1, max_length=MAX_LINKS)

    @model_validator(mode="after")
    def links_form_a_chain(self) -> AttackPath:
        if self.start == self.objective:
            raise ValueError("start and objective must differ")
        if self.links[0].source != self.start or self.links[-1].target != self.objective:
            raise ValueError("links must run from start to objective")
        for before, after in pairwise(self.links):
            if before.target != after.source:
                raise ValueError("links must be contiguous")
        return self

    @property
    def path_id(self) -> str:
        return path_id(self.start, self.objective, self.links)

    @property
    def status(self) -> LinkStatus:
        if any(item.status is LinkStatus.deduced for item in self.links):
            return LinkStatus.deduced
        return LinkStatus.verified

    @property
    def confirmable(self) -> bool:
        return self.status is LinkStatus.verified


@dataclass(frozen=True)
class PathSearch:
    """Result of one bounded search. Any truncation means the list is incomplete."""

    paths: tuple[AttackPath, ...]
    capped: int
    limit_cut: int
    exhausted: bool

    @property
    def truncated(self) -> int:
        return self.capped + self.limit_cut


def _link_key(item: PathLink) -> str:
    return item.model_dump_json()


def search_paths(
    links: Iterable[PathLink],
    *,
    starts: Mapping[str, str],
    objectives: Mapping[str, str],
    max_links: int = MAX_LINKS,
    per_pair_limit: int = PER_PAIR_LIMIT,
) -> PathSearch:
    """Find simple paths from starts to objectives, deterministically and within bounds."""
    if not 1 <= max_links <= MAX_LINKS:
        raise ValueError(f"max_links must be between 1 and {MAX_LINKS}")
    if per_pair_limit < 1:
        raise ValueError("per_pair_limit must be at least 1")
    start_kinds = {_check_node(node): StartKind(kind) for node, kind in starts.items()}
    objective_kinds = {_check_node(node): ObjectiveKind(kind) for node, kind in objectives.items()}

    adjacency: dict[str, list[PathLink]] = defaultdict(list)
    for item in sorted(set(links), key=_link_key):
        adjacency[item.source].append(item)

    best: dict[tuple[str, str, tuple[str, ...]], tuple[tuple, tuple[PathLink, ...]]] = {}
    counts = {"limit_cut": 0, "expansions": 0, "exhausted": False}

    def record(start: str, objective: str, route: tuple[PathLink, ...]) -> None:
        key = (start, objective, tuple(item.type.value for item in route))
        rank = (
            any(item.status is LinkStatus.deduced for item in route),
            tuple((item.source, item.target, item.mechanism.value) for item in route),
        )
        if key not in best or rank < best[key][0]:
            best[key] = (rank, route)

    def visit(start: str, node: str, route: tuple[PathLink, ...], seen: frozenset[str]) -> None:
        if counts["exhausted"]:
            return
        if route and node in objective_kinds:
            record(start, node, route)
            return
        if len(route) >= max_links:
            if any(item.target not in seen for item in adjacency.get(node, ())):
                counts["limit_cut"] += 1
            return
        for item in adjacency.get(node, ()):
            counts["expansions"] += 1
            if counts["expansions"] > EXPANSION_BUDGET:
                counts["exhausted"] = True
                return
            if item.target in seen:
                continue
            visit(start, item.target, (*route, item), seen | {item.target})

    for start in sorted(start_kinds):
        visit(start, start, (), frozenset({start}))
        if counts["exhausted"]:
            break

    grouped: dict[tuple[str, str], list[tuple[bool, int, str, tuple[PathLink, ...]]]] = defaultdict(
        list
    )
    for (start, objective, _types), (rank, route) in best.items():
        identifier = path_id(start, objective, route)
        grouped[(start, objective)].append((rank[0], len(route), identifier, route))

    paths: list[AttackPath] = []
    capped = 0
    for start, objective in sorted(grouped):
        ordered = sorted(grouped[(start, objective)], key=lambda entry: entry[:3])
        for _deduced, _length, _identifier, route in ordered[:per_pair_limit]:
            paths.append(
                AttackPath(
                    start=start,
                    start_kind=start_kinds[start],
                    objective=objective,
                    objective_kind=objective_kinds[objective],
                    links=route,
                )
            )
        capped += max(0, len(ordered) - per_pair_limit)

    return PathSearch(
        paths=tuple(paths),
        capped=capped,
        limit_cut=counts["limit_cut"],
        exhausted=counts["exhausted"],
    )
