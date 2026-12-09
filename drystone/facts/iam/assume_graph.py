"""Build and search IAM assume-role graphs.

IAM-029 asks whether an ordinary principal can climb to a privileged role. That
is a graph question, so this module keeps the graph facts separate from the
policy facts:

* :func:`analyze_trust` reads one role's trust policy and says which principals
  it admits and how: an exact principal ARN is a resource-based grant, while an
  account-wide or account-pattern grant only names the account and still needs
  the principal's own identity policy to allow ``sts:AssumeRole`` on the role.
* :func:`identity_assume_state` answers that second question for one principal,
  with the rule M6 uses: only an unconditional Deny covering the action and the
  resource cancels a grant.
* :func:`build_edges` joins them, marking edges that depend on something
  undecidable as unconfirmed instead of silently dropping them, because a
  partially resolved snapshot must not look like an unreachable role.
* :func:`search` is a breadth-first walk that is cycle-safe, depth-limited, and
  prefers a path made of confirmed edges over one that needs luck.

Conditions are judged with the library's posture semantics, never as a concrete
request: an effective restricting condition keeps the edge and is annotated, an
operator the library cannot evaluate makes the edge unknown.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from drystone.facts.iam.actions import action_matches
from drystone.facts.iam.conditions import ConditionMode, evaluate_condition, has_condition
from drystone.facts.iam.decision import DecisionStatus
from drystone.facts.iam.iam_glob import iam_glob_match
from drystone.facts.iam.policy import PolicyError, exclusion_deny_note, parse_policy

ASSUME_ACTION = "sts:AssumeRole"


class IdentityState(StrEnum):
    """Whether a principal's own policies let it assume one role ARN."""

    ALLOWED = "allowed"
    CANCELLED = "cancelled"
    ABSENT = "absent"
    UNKNOWN = "unknown"


class EdgeBasis(StrEnum):
    """Why an edge exists: a named trust, or a trust plus an identity grant."""

    TRUST_NAMED = "trust-named"
    IDENTITY = "identity"


@dataclass(frozen=True, slots=True)
class AssumeNode:
    """One IAM principal of the audited account: a user or a non-service-linked role."""

    node_id: str
    arn: str
    documents: tuple[Any, ...] = ()
    missing_documents: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class IdentityAssessment:
    state: IdentityState
    notes: tuple[str, ...] = ()
    reason: str | None = None
    #: Conditional Denys that do not cancel the grant but narrow when it holds.
    conditional_denies: tuple[str, ...] = ()
    #: A policy document that could not be parsed at all.
    unreadable_documents: str | None = None
    #: A Deny that could cover this action but whose Condition cannot be read.
    #: Only this may leave an edge undetermined: an unresolved Allow, or a
    #: document that is not even about sts:AssumeRole, must not.
    deny_unresolved: str | None = None


@dataclass(frozen=True, slots=True)
class AssumeEdge:
    source: str
    target: str
    basis: EdgeBasis
    confirmed: bool = True
    notes: tuple[str, ...] = ()
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class TrustGrant:
    """One Allow/sts:AssumeRole trust statement, split by how precisely it names principals."""

    exact_arns: tuple[str, ...] = ()
    account_wide: bool = False
    account_patterns: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    unknown: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class TrustAnalysis:
    grants: tuple[TrustGrant, ...] = ()
    out_of_scope: tuple[str, ...] = ()
    problem: str | None = None


@dataclass(frozen=True, slots=True)
class PathResult:
    """What the graph says about one target role."""

    path: tuple[str, ...] | None = None
    tentative_path: tuple[str, ...] | None = None
    start_count: int = 0
    truncated: bool = False

    @property
    def found(self) -> bool:
        return self.path is not None


def _parse(document: Any) -> tuple[dict[str, Any] | None, str | None]:
    try:
        return parse_policy(document), None
    except PolicyError as exc:
        return None, str(exc)


def _parse_cached(
    document: Any, cache: dict[int, tuple[dict[str, Any] | None, str | None]] | None
) -> tuple[dict[str, Any] | None, str | None]:
    if cache is None:
        return _parse(document)
    key = id(document)
    if key not in cache:
        cache[key] = _parse(document)
    return cache[key]


def _has_wildcard(value: str) -> bool:
    return "*" in value or "?" in value


def _statement_grants_assume(statement: Mapping[str, Any]) -> bool:
    if "Action" in statement:
        return any(action_matches(pattern, ASSUME_ACTION) for pattern in statement["Action"])
    return not any(action_matches(pattern, ASSUME_ACTION) for pattern in statement["NotAction"])


def _condition_state(statement: Mapping[str, Any]) -> tuple[str, tuple[str, ...]]:
    """Return ("applicable"|"unknown"|"unsatisfiable", notes) for a Condition.

    Posture semantics decide most cases: an unfixed request key is satisfiable,
    so it is reported as an annotation instead of dropping the statement. A few
    supported operators have IAM-domain contradictions the generic posture mode
    deliberately leaves as gates; handle those as unsatisfiable trust grants.
    """
    condition = statement.get("Condition")
    result = evaluate_condition(condition, {}, mode=ConditionMode.POSTURE)
    if result.status is DecisionStatus.UNKNOWN:
        return "unknown", (f"condition cannot be evaluated: {result.reason}",)
    if result.status is DecisionStatus.NOT_ALLOWED or _statically_unsatisfiable_condition(
        condition
    ):
        return "unsatisfiable", ()
    notes = tuple(_gate_note(operator, key, value) for operator, key, value in result.gated_by)
    return "applicable", tuple(dict.fromkeys(note for note in notes if note))


def _statically_unsatisfiable_condition(condition: Any) -> bool:
    if not isinstance(condition, Mapping):
        return False
    for operator, key_values in condition.items():
        if not isinstance(operator, str) or not isinstance(key_values, Mapping):
            continue
        for key, value in key_values.items():
            values = value if isinstance(value, (list, tuple, set, frozenset)) else [value]
            normalized_key = str(key).casefold()
            # Several values for one key are ORed by IAM, so a multi-valued Bool or
            # StringEquals is satisfiable and never counts here: only a bound no request
            # can meet (MFA age below zero) makes the grant impossible.
            if (
                operator == "NumericLessThan"
                and normalized_key == "aws:multifactorauthage"
                and all(_numeric_at_most(item, 0) for item in values)
            ):
                return True
    return False


def _numeric_at_most(value: Any, maximum: float) -> bool:
    try:
        return float(value) <= maximum
    except (TypeError, ValueError):
        return False


def _gate_note(operator: str, key: str, value: Any) -> str:
    values = value if isinstance(value, (list, tuple)) else [value]
    listed = " or ".join(repr(str(item)) for item in values)
    return f"{key} {listed} via {operator}"


def _principal_out_of_scope(reason: str, value: str) -> str:
    return f"{reason}: {value}"


def _account_of(value: str, account_id: str, partition: str) -> str | None | bool:
    """Classify the account segment of one AWS principal value.

    Returns True for the audited account, False for a foreign or wildcard
    account, and None when the value is not an account reference at all.
    """
    if value == account_id:
        return True
    if not value.startswith("arn:"):
        return None
    parts = value.split(":", 5)
    if len(parts) != 6 or parts[2].casefold() != "iam":
        return None
    account = parts[4]
    if account == account_id:
        return True
    return False


def analyze_trust(document: Any, *, account_id: str, partition: str) -> TrustAnalysis:
    """Read one role's trust policy into grants plus out-of-scope annotations."""
    policy, error = _parse(document)
    if policy is None:
        return TrustAnalysis(problem=error or "trust policy could not be parsed")

    grants: list[TrustGrant] = []
    out_of_scope: list[str] = []
    for statement in policy["Statement"]:
        if statement.get("Effect") != "Allow" or not _statement_grants_assume(statement):
            continue
        principals = statement.get("Principal", {})
        for kind, values in principals.items():
            if kind.casefold() != "aws":
                out_of_scope.extend(
                    _principal_out_of_scope(f"{kind.lower()} principal", value) for value in values
                )
        applicability, notes = _condition_state(statement)
        if applicability == "unsatisfiable":
            continue
        exact: list[str] = []
        patterns: list[str] = []
        account_wide = False
        for value in principals.get("AWS", ()):
            if value == "*":
                out_of_scope.append(_principal_out_of_scope("public principal", value))
                continue
            account = _account_of(value, account_id, partition)
            if account is None:
                out_of_scope.append(_principal_out_of_scope("unrecognized AWS principal", value))
                continue
            if account is False:
                out_of_scope.append(_principal_out_of_scope("principal of another account", value))
                continue
            if value == account_id or value == f"arn:{partition}:iam::{account_id}:root":
                account_wide = True
            elif _has_wildcard(value):
                patterns.append(value)
            else:
                exact.append(value)
        if not (exact or patterns or account_wide):
            continue
        grants.append(
            TrustGrant(
                exact_arns=tuple(exact),
                account_wide=account_wide,
                account_patterns=tuple(patterns),
                notes=notes,
                unknown=notes if applicability == "unknown" else (),
            )
        )
    return TrustAnalysis(
        grants=tuple(grants), out_of_scope=tuple(dict.fromkeys(out_of_scope)), problem=None
    )


def _resource_covers(statement: Mapping[str, Any], role_arn: str) -> str:
    """Return "covers"|"excludes"|"unknown" for one statement and one role ARN."""
    if "Resource" in statement:
        return (
            "covers"
            if any(iam_glob_match(pattern, role_arn) for pattern in statement["Resource"])
            else "excludes"
        )
    if "NotResource" in statement:
        covered = any(iam_glob_match(pattern, role_arn) for pattern in statement["NotResource"])
        return "excludes" if covered else "covers"
    return "unknown"


def identity_assume_state(
    documents: Iterable[Any],
    role_arn: str,
    *,
    _parse_cache: dict[int, tuple[dict[str, Any] | None, str | None]] | None = None,
) -> IdentityAssessment:
    """Decide whether a principal's own policies let it assume one role ARN."""
    allows = 0
    allow_notes: list[str] = []
    unknowns: list[str] = []
    unparseable: list[str] = []
    conditional_denies: list[str] = []
    deny_unknowns: list[str] = []
    cancelled = False
    for raw in documents:
        policy, error = _parse_cached(raw, _parse_cache)
        if policy is None:
            reason = error or "policy document could not be parsed"
            # Undetermined for an identity-based hop, but recorded separately:
            # an unreadable document is not a denial, so it must not hold back a
            # trust that names the principal.
            unknowns.append(reason)
            unparseable.append(reason)
            continue
        for statement in policy["Statement"]:
            if not _statement_grants_assume(statement):
                continue
            exclusion = exclusion_deny_note(statement)
            if exclusion is not None:
                # REV-IAM-6: an exclusion-list Deny is reported, never applied.
                conditional_denies.append(exclusion)
                continue
            coverage = _resource_covers(statement, role_arn)
            if coverage != "covers":
                if coverage == "unknown":
                    unknowns.append("statement has no Resource or NotResource")
                continue
            applicability, notes = _condition_state(statement)
            if applicability == "unsatisfiable":
                continue
            if statement["Effect"] == "Deny":
                # Only an unconditional Deny cancels: any Condition means the
                # request can avoid that Deny in posture analysis. A Deny whose
                # condition cannot be evaluated is not known to be avoidable, so
                # it leaves the grant undetermined rather than being ignored.
                if not has_condition(statement) and applicability != "unknown" and not notes:
                    cancelled = True
                elif applicability == "unknown":
                    deny_unknowns.extend(notes)
                elif notes:
                    conditional_denies.extend(
                        f"an explicit Deny applies when {note}" for note in notes
                    )
                continue
            if applicability == "unknown":
                unknowns.extend(notes)
                continue
            allows += 1
            allow_notes.extend(notes)

    denies = tuple(dict.fromkeys(conditional_denies))
    unresolved_deny = "; ".join(dict.fromkeys(deny_unknowns)) or None
    unreadable = "; ".join(dict.fromkeys(unparseable)) or None
    if cancelled:
        return IdentityAssessment(
            IdentityState.CANCELLED,
            conditional_denies=denies,
            deny_unresolved=unresolved_deny,
            unreadable_documents=unreadable,
        )
    if allows:
        return IdentityAssessment(
            IdentityState.ALLOWED,
            notes=tuple(dict.fromkeys(allow_notes)),
            conditional_denies=denies,
            deny_unresolved=unresolved_deny,
            unreadable_documents=unreadable,
        )
    if unknowns or deny_unknowns:
        reasons = dict.fromkeys(unknowns + deny_unknowns)
        return IdentityAssessment(
            IdentityState.UNKNOWN,
            reason="; ".join(reasons),
            conditional_denies=denies,
            deny_unresolved=unresolved_deny,
            unreadable_documents=unreadable,
        )
    return IdentityAssessment(
        IdentityState.ABSENT,
        conditional_denies=denies,
        deny_unresolved=unresolved_deny,
        unreadable_documents=unreadable,
    )


def _matches_grant(grant: TrustGrant, node: AssumeNode) -> EdgeBasis | None:
    """Return the basis for an edge from one node under one trust grant."""
    if node.arn in grant.exact_arns:
        return EdgeBasis.TRUST_NAMED
    if grant.account_wide:
        return EdgeBasis.IDENTITY
    if any(iam_glob_match(pattern, node.arn) for pattern in grant.account_patterns):
        return EdgeBasis.IDENTITY
    return None


def build_edges(
    *,
    target: str,
    target_arn: str,
    analysis: TrustAnalysis,
    nodes: Sequence[AssumeNode],
) -> tuple[AssumeEdge, ...]:
    """Turn one role's trust analysis into edges from the account's principals."""
    edges: list[AssumeEdge] = []
    parse_cache: dict[int, tuple[dict[str, Any] | None, str | None]] = {}
    for grant in analysis.grants:
        for node in nodes:
            basis = _matches_grant(grant, node)
            if basis is None:
                continue
            if basis is EdgeBasis.TRUST_NAMED:
                # The trust grants this hop on its own. Only a Deny can take it
                # back: an unconditional one removes the edge, and one whose
                # Condition cannot be read leaves it undetermined. An unresolved
                # Allow, or a document that cannot be parsed, is not a denial and
                # must not downgrade a grant the trust already gives.
                named = identity_assume_state(node.documents, target_arn, _parse_cache=parse_cache)
                if named.state is IdentityState.CANCELLED:
                    continue
                unknowns = list(grant.unknown)
                if named.deny_unresolved:
                    unknowns.append(named.deny_unresolved)
                edges.append(
                    AssumeEdge(
                        source=node.node_id,
                        target=target,
                        basis=basis,
                        confirmed=not unknowns,
                        notes=tuple(
                            dict.fromkeys(grant.notes + named.notes + named.conditional_denies)
                        ),
                        reason="; ".join(dict.fromkeys(unknowns)) or None,
                    )
                )
                continue
            assessment = identity_assume_state(node.documents, target_arn, _parse_cache=parse_cache)
            if assessment.state is IdentityState.ABSENT and node.missing_documents:
                # An unresolved document may hold the very grant being looked for.
                edges.append(
                    AssumeEdge(
                        source=node.node_id,
                        target=target,
                        basis=basis,
                        confirmed=False,
                        notes=grant.notes,
                        reason="policy document is missing for "
                        + ", ".join(node.missing_documents),
                    )
                )
                continue
            if assessment.state is IdentityState.ALLOWED:
                edges.append(
                    AssumeEdge(
                        source=node.node_id,
                        target=target,
                        basis=basis,
                        confirmed=not assessment.deny_unresolved,
                        notes=tuple(
                            dict.fromkeys(
                                grant.notes + assessment.notes + assessment.conditional_denies
                            )
                        ),
                        reason=assessment.deny_unresolved,
                    )
                )
            elif assessment.state is IdentityState.UNKNOWN:
                edges.append(
                    AssumeEdge(
                        source=node.node_id,
                        target=target,
                        basis=basis,
                        confirmed=False,
                        notes=grant.notes,
                        reason=assessment.reason,
                    )
                )
    return tuple(edges)


def _bfs(
    adjacency: Mapping[str, tuple[str, ...]],
    sources: Sequence[str],
    target: str,
    max_depth: int,
) -> tuple[tuple[str, ...] | None, int, bool]:
    """Shortest path from any source, how many sources reach it, and truncation.

    Search once from the target over the reversed graph. That gives the distance
    and next hop to the target for every possible source, instead of repeating a
    forward BFS for each source principal.
    """
    reverse: dict[str, list[str]] = {}
    for source, targets in adjacency.items():
        for neighbour in targets:
            reverse.setdefault(neighbour, []).append(source)

    distance = {target: 0}
    next_hop: dict[str, str] = {}
    frontier = [target]
    truncated = False
    for depth in range(1, max_depth + 1):
        following: list[str] = []
        for node in frontier:
            for predecessor in reverse.get(node, ()):
                if predecessor in distance:
                    continue
                distance[predecessor] = depth
                next_hop[predecessor] = node
                following.append(predecessor)
        if not following:
            break
        frontier = following
    else:
        truncated = any(
            predecessor not in distance
            for node in frontier
            for predecessor in reverse.get(node, ())
        )

    reached_sources = [source for source in sources if source != target and source in distance]
    if not reached_sources:
        return None, 0, truncated

    best_source = min(reached_sources, key=lambda source: (distance[source], sources.index(source)))
    path = [best_source]
    while path[-1] != target:
        path.append(next_hop[path[-1]])
    return tuple(path), len(reached_sources), truncated


def search(
    edges: Iterable[AssumeEdge],
    *,
    sources: Sequence[str],
    target: str,
    max_depth: int = 10,
) -> PathResult:
    """Find the shortest confirmed path to a target, then a tentative one."""
    if max_depth < 1:
        raise ValueError("max_depth must be at least 1")
    confirmed: dict[str, set[str]] = {}
    every: dict[str, set[str]] = {}
    for edge in edges:
        every.setdefault(edge.source, set()).add(edge.target)
        if edge.confirmed:
            confirmed.setdefault(edge.source, set()).add(edge.target)
    frozen_confirmed = {key: tuple(sorted(values)) for key, values in confirmed.items()}
    frozen_every = {key: tuple(sorted(values)) for key, values in every.items()}

    path, start_count, truncated = _bfs(frozen_confirmed, sources, target, max_depth)
    if path is not None:
        return PathResult(path=path, start_count=start_count, truncated=truncated)
    tentative, tentative_starts, tentative_truncated = _bfs(
        frozen_every, sources, target, max_depth
    )
    return PathResult(
        tentative_path=tentative,
        start_count=tentative_starts,
        truncated=truncated or tentative_truncated,
    )
