"""IAM full-administrator detection."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from drystone.facts.iam.conditions import (
    MFA_CONTEXT_KEYS,
    ConditionMode,
    evaluate_condition,
    has_condition,
    is_mfa_only_condition,
)
from drystone.facts.iam.decision import (
    NOT_ALLOWED,
    ConditionGate,
    Decision,
    DecisionStatus,
)
from drystone.facts.iam.policy import PolicyError, exclusion_deny_note, parse_policy


def _patterns(statement: Mapping[str, Any], field: str) -> list[str]:
    value = statement.get(field, [])
    return value if isinstance(value, list) else [value]


@dataclass(frozen=True, slots=True)
class AdminReport:
    """Admin reachability under both MFA states, with non-fixed gates."""

    without_mfa: Decision
    with_mfa: Decision

    @property
    def admin_without_mfa(self) -> bool:
        return self.without_mfa.status is DecisionStatus.ALLOW

    @property
    def admin_only_with_mfa(self) -> bool:
        return (
            self.with_mfa.status is DecisionStatus.ALLOW
            and self.without_mfa.status is not DecisionStatus.ALLOW
        )

    @property
    def gated_by(self) -> tuple[ConditionGate, ...]:
        return tuple(dict.fromkeys(self.without_mfa.gated_by + self.with_mfa.gated_by))

    @property
    def status(self) -> DecisionStatus:
        if self.admin_without_mfa or self.admin_only_with_mfa:
            return DecisionStatus.ALLOW
        if self.without_mfa.is_unknown or self.with_mfa.is_unknown:
            return DecisionStatus.UNKNOWN
        if (
            self.without_mfa.status is DecisionStatus.DENY
            or self.with_mfa.status is DecisionStatus.DENY
        ):
            return DecisionStatus.DENY
        return DecisionStatus.NOT_ALLOWED

    @property
    def reason(self) -> str | None:
        return self.without_mfa.reason or self.with_mfa.reason


def _full_admin_for_context(
    documents: list[dict[str, Any]],
    context: Mapping[str, Any],
    fixed_absent: Iterable[str] = (),
) -> Decision:
    broad_allow = False
    gates: list[ConditionGate] = []
    unresolved: list[str] = []
    for policy in documents:
        for statement in policy["Statement"]:
            action_values = _patterns(statement, "Action")
            is_all_actions = "Action" in statement and any(
                value in {"*", "*:*"} for value in action_values
            )
            if statement["Effect"] == "Allow" and is_all_actions:
                resources = statement.get("Resource", [])
                if "*" not in resources:
                    continue
                result = evaluate_condition(
                    statement.get("Condition"),
                    context,
                    mode=ConditionMode.POSTURE,
                    fixed_absent=fixed_absent,
                )
                if result.status is DecisionStatus.ALLOW:
                    broad_allow = True
                    gates.extend(result.gated_by)
                elif result.is_unknown:
                    unresolved.append(result.reason or "unknown Allow condition")

    if not broad_allow:
        if unresolved:
            return Decision(DecisionStatus.UNKNOWN, "; ".join(unresolved))
        return NOT_ALLOWED

    for policy in documents:
        for statement in policy["Statement"]:
            if statement["Effect"] != "Deny":
                continue
            cancels, exclusion_note = _deny_reach_of_full_admin(statement)
            if exclusion_note is not None:
                # User decision (REV-IAM-6): a Deny written with NotAction or
                # NotResource never removes full administration. It is reported,
                # so the finding can over-report but cannot turn into a false PASS.
                gates.append(("Deny", "exclusion", exclusion_note))
                continue
            if not cancels:
                continue
            if not has_condition(statement):
                # Not the shared DENY constant: gates collected so far still have
                # to reach the caller. An empty Condition block is no condition in
                # AWS terms, so this Deny cancels exactly like an absent one.
                return Decision(DecisionStatus.DENY, gated_by=tuple(dict.fromkeys(gates)))
            condition = statement.get("Condition")
            verdict = evaluate_condition(
                condition, context, mode=ConditionMode.POSTURE, fixed_absent=fixed_absent
            )
            if verdict.is_unknown:
                # M6a kept an unreadable Deny from cancelling admin; it may not
                # quietly confirm it either.
                unresolved.append(verdict.reason or "unknown Deny Condition")
                continue
            if is_mfa_only_condition(condition):
                # The "enforce MFA" Deny is decided by the scenario being asked
                # about, so admin becomes only_with_mfa instead of without_mfa.
                if verdict.status is DecisionStatus.NOT_ALLOWED:
                    continue
                gates.extend(verdict.gated_by)
                return Decision(DecisionStatus.DENY, gated_by=tuple(dict.fromkeys(gates)))
            # M6a: a Deny behind any other Condition cannot cancel reachability
            # for every request; it is annotated instead.
            gates.append(("Condition", "Deny", repr(condition)))
    if unresolved:
        return Decision(DecisionStatus.UNKNOWN, "; ".join(unresolved))
    return Decision(DecisionStatus.ALLOW, gated_by=tuple(dict.fromkeys(gates)))


def _unresolved_note(*decisions: Decision) -> str | None:
    """Collect what a without-MFA scenario could not decide, for annotation."""
    notes = [decision.reason for decision in decisions if decision.is_unknown and decision.reason]
    return "; ".join(dict.fromkeys(notes)) or None


def _deny_reach_of_full_admin(statement: Mapping[str, Any]) -> tuple[bool, str | None]:
    """Return (removes full admin, exclusion annotation) for one Deny.

    Only a Deny of Action ``*``/``*:*`` on Resource ``*`` can remove full
    administration. A Deny built from ``NotAction`` or ``NotResource`` is reported
    instead of applied: an exclusion list can leave the very permissions that let a
    principal delete the Deny (``NotAction iam:*`` keeps all of IAM), and judging
    what such a list spares is the inference that produced a false PASS.
    Over-reporting is the safe direction.
    """
    actions = _patterns(statement, "Action")
    resources = _patterns(statement, "Resource")
    exclusion = exclusion_deny_note(statement)
    if exclusion is not None:
        return False, exclusion
    return any(value in {"*", "*:*"} for value in actions) and "*" in resources, None


def _merge_without_mfa(absent: Decision, explicit_false: Decision) -> Decision:
    if absent.status is DecisionStatus.ALLOW or explicit_false.status is DecisionStatus.ALLOW:
        # One scenario proves the grant is reachable without MFA. The other may
        # still hold something undetermined: report it, never drop it.
        gates = list(absent.gated_by) + list(explicit_false.gated_by)
        note = _unresolved_note(absent, explicit_false)
        if note:
            gates.append(("Unresolved", "no-MFA scenario", note))
        return Decision(DecisionStatus.ALLOW, gated_by=tuple(dict.fromkeys(gates)))
    if absent.is_unknown:
        return absent
    if explicit_false.is_unknown:
        return explicit_false
    if absent.status is DecisionStatus.DENY and explicit_false.status is DecisionStatus.DENY:
        # Keep the surviving-grant annotation from either scenario.
        return Decision(
            DecisionStatus.DENY,
            gated_by=tuple(dict.fromkeys(absent.gated_by + explicit_false.gated_by)),
        )
    return NOT_ALLOWED


def is_full_admin(
    policies: Iterable[dict[str, Any] | str],
    context: Mapping[str, Any] | None = None,
) -> AdminReport:
    """Report full-admin reachability with and without MFA.

    Unlike Prowler's check_admin_access in
    prowler/providers/aws/services/iam/lib/policy.py, this helper evaluates
    Conditions and explicit Deny statements. Prowler's helper treats an
    Allow containing '*' as admin without checking either; Drystone will
    accounts for Conditions using posture semantics: unfixed request keys are
    satisfiable and reported in ``gated_by``. Drystone also
    requires an explicit Action '*'/'*:*' and Resource '*' grant; Prowler's
    heuristic additionally promotes some NotAction-only statements and accepts
    nonstandard wildcard Resource spellings.
    """
    documents = []
    try:
        for raw in policies:
            documents.append(parse_policy(raw))
    except PolicyError as exc:
        error = Decision(DecisionStatus.UNKNOWN, f"malformed policy: {exc}")
        return AdminReport(error, error)
    base = dict(context or {})
    # Neither no-MFA request carries an MFA key at all: AWS reports
    # aws:MultiFactorAuthPresent / aws:MultiFactorAuthAge only for sessions that
    # used MFA, so both are fixed absent rather than left open (an invented age
    # made a stale-age Deny bite a keyless grant) or dropped as unfixed.
    no_mfa_absent = {
        key: value for key, value in base.items() if key.casefold() not in MFA_CONTEXT_KEYS
    }
    absent_keys = ("aws:MultiFactorAuthPresent", "aws:MultiFactorAuthAge")
    no_mfa_false = dict(no_mfa_absent)
    no_mfa_false["aws:MultiFactorAuthPresent"] = "false"
    with_mfa = dict(base)
    with_mfa["aws:MultiFactorAuthPresent"] = "true"
    with_mfa["aws:MultiFactorAuthAge"] = "0"
    return AdminReport(
        _merge_without_mfa(
            _full_admin_for_context(documents, no_mfa_absent, absent_keys),
            _full_admin_for_context(documents, no_mfa_false, absent_keys),
        ),
        _full_admin_for_context(documents, with_mfa),
    )
