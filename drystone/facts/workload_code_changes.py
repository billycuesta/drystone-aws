"""Item 6.4: evaluate saved policy layers on concrete, observed workload targets."""

import json
import re
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from drystone.facts.iam.administrative_permissions import (
    _assignment_statements,
    _compatible_policy_arn,
    _identity_context,
    _SavedDocuments,
)
from drystone.facts.iam.decision import DecisionStatus, unknown
from drystone.facts.iam.evaluate import ConditionMode, evaluate
from drystone.facts.iam.permissions_limits import EVIDENCE_KEYS as IAM_KEYS
from drystone.facts.iam.permissions_limits import ORG, SCPS, permissions_limits
from drystone.facts.iam.policy import PolicyError, parse_policy
from drystone.facts.iam.policy_assignments import AUTH, policy_assignments
from drystone.facts.workload_role_sharing import _selected_task_role, workload_role_sharing

FACT = "drystone.facts.workload_code_changes:workload_code_changes"
REPOS = "ecr/repositories"
REPO_POLICIES = "ecr/repository_policies"
_CATALOG = Path(__file__).resolve().parents[1] / "phases/catalog/workload-change-actions.json"
_LAYER = re.compile(r"(arn:[\w-]+:lambda:[\w-]+:[0-9]{12}:layer:[A-Za-z0-9_-]+):[0-9]+")
_REPO = re.compile(r"[a-z0-9]+(?:[._/-][a-z0-9]+)*")
_OK = {"collected", "collected_empty"}


@cache
def action_groups():
    return json.loads(_CATALOG.read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Limit:
    kind: str
    action: str = ""
    reason: str = ""


@dataclass
class Workload:
    kind: str
    region: str
    name: str
    targets: dict[str, tuple[str, ...]]
    sources: tuple[dict, ...]
    roles: tuple[str, ...] = ()
    roles_known: bool = True
    context: dict = field(default_factory=dict)
    policy: dict | None = None  # None = unread; {} = verified absence
    limits: tuple[Limit, ...] = ()

    @property
    def identifiers(self):
        primary = {"lambda": "function", "ec2": "instance", "task": "task", "ecr": "repository"}
        return (self.name, *self.targets.get(primary[self.kind], ()))


@dataclass
class ChangeRow:
    identity: str
    workload: Workload
    sources: tuple[dict, ...]
    allowed: list[tuple[str, str, bool]] = field(default_factory=list)
    limits: list[Limit] = field(default_factory=list)


@dataclass
class ChangeReview:
    workloads: int = 0
    rows: list[ChangeRow] = field(default_factory=list)
    coverage: list[tuple[str, str, str, tuple[dict, ...]]] = field(default_factory=list)
    limits: Counter = field(default_factory=Counter)
    iam_sources: tuple[dict, ...] = ()


def _origin(capture):
    if capture is not None and capture.snapshot is not None and capture.entry is not None:
        return {"snapshot": capture.snapshot, "region": capture.region, "key": capture.entry.key}
    return {}


def _capture_rows(capture):
    if capture is None:
        return (), "not_collected"
    if capture.status != "collected" or capture.entry is None:
        return (), capture.status
    data = capture.entry.data
    return (data, "collected") if isinstance(data, (tuple, list)) else ((), "malformed")


def _layer_targets(inventory, scope):
    targets, gaps = {}, set()
    for regional in inventory.regions:
        if regional.status != "collected" or regional.entry is None:
            continue
        data = regional.entry.data
        rows = data.get("resources") if isinstance(data, Mapping) else None
        if not isinstance(rows, (tuple, list)):
            continue
        prefix = f"arn:{scope['partition']}:lambda:{regional.region}:{scope['account_id']}:layer:"
        for row in rows:
            if not isinstance(row, Mapping) or not isinstance(row.get("FunctionArn"), str):
                continue
            arn = row["FunctionArn"]
            layers = row.get("Layers", ())
            if not isinstance(layers, (list, tuple)):
                gaps.add(arn)
                continue
            selected = set()
            for layer in layers:
                value = layer.get("Arn") if isinstance(layer, Mapping) else None
                match = _LAYER.fullmatch(value) if isinstance(value, str) else None
                if match and value.startswith(prefix):
                    selected.add(match[1])
                else:
                    gaps.add(arn)
            if targets.setdefault(arn, tuple(sorted(selected))) != tuple(sorted(selected)):
                gaps.add(arn)
                targets[arn] = ()
    return targets, gaps


def _compute_workloads(assignments, ec2_inventory, inventory, scope, region, review):
    sharing = workload_role_sharing(assignments, ec2_inventory, region=region)
    for kind, row in sharing.coverage:
        if row["status"] not in _OK:
            review.coverage.append((kind, row["region"], row["status"], (row,)))
    ecs_rows = {
        (row["region"], row["task_arn"], row.get("role_type")): row
        for row in assignments["ecs_records"]
        if row["observation"] in {"ecs_task", "ecs_role"}
    }
    layers, layer_gaps = _layer_targets(inventory, scope)
    for use in (*sharing.unassigned, *(use for group in sharing.groups for use in group.uses)):
        row = use.observation
        if "snapshot" not in row:
            continue
        selected_region = row["region"]
        roles = (use.role,) if use.role else ()
        known = use.role is not None and row.get("sharing_eligible", True)
        context, sources, limits = {}, (row,), ()
        if use.kind == "lambda":
            arn = row.get("function_arn") if row["assignment"] != "conflicting_records" else None
            targets = {"function": (arn,), "layer": layers.get(arn, ())} if arn else {}
            if not targets.get("layer") or arn in layer_gaps:
                limits = (Limit("layer_scope"),)
        elif use.kind == "ec2":
            prefix = f"arn:{scope['partition']}:ec2:{selected_region}:{scope['account_id']}"
            targets = {"instance": (f"{prefix}:instance/{use.resource}",)}
        else:
            task_key = selected_region, use.resource
            task = ecs_rows[*task_key, None]
            execution = ecs_rows[*task_key, "execution_role"]
            if execution_role := _selected_task_role(execution):
                roles = tuple(dict.fromkeys((*roles, execution_role)))
            known = (known or row["status"] == "no_role_configured") and execution["status"] in {
                "configured",
                "no_role_configured",
            }
            targets = {"task": (use.resource,), "cluster": (task["cluster_arn"],)}
            if definition := task.get("task_definition_arn"):
                targets["definition"] = (definition,)
            else:
                limits = (Limit("definition_unverified"),)
            context = {"ecs:cluster": task["cluster_arn"]}
            sources += (execution,)
        yield Workload(
            use.kind,
            selected_region,
            use.resource,
            targets,
            sources,
            roles,
            known,
            context,
            limits=limits,
        )


def _repo_workloads(repositories, repo_policies, scope, region, review):
    for capture in repositories:
        if region not in (None, capture.region):
            continue
        rows, status = _capture_rows(capture)
        source = (_origin(capture),)
        if status != "collected":
            review.coverage.append(("ecr", capture.region, status, source))
            continue
        policy_capture = repo_policies.get(capture.region)
        saved_policies, _ = _capture_rows(policy_capture)
        policy_rows = defaultdict(list)
        for saved in saved_policies:
            if isinstance(saved, Mapping) and isinstance(saved.get("RepositoryName"), str):
                policy_rows[saved["RepositoryName"]].append(saved)
        prefix = f"arn:{scope['partition']}:ecr:{capture.region}:{scope['account_id']}:repository/"
        seen = Counter(
            row.get("RepositoryName")
            for row in rows
            if isinstance(row, Mapping) and isinstance(row.get("RepositoryName"), str)
        )
        malformed = False
        for row in rows:
            name = row.get("RepositoryName") if isinstance(row, Mapping) else None
            if (
                not isinstance(name, str)
                or not _REPO.fullmatch(name)
                or seen[name] != 1
                or row.get("RepositoryArn") != prefix + name
            ):
                malformed = True
                continue
            policy = None
            candidates = policy_rows[name]
            if len(candidates) == 1:
                saved = candidates[0]
                if saved.get("Status") == "not_found":
                    policy = {}
                elif saved.get("Status") == "collected":
                    try:
                        policy = parse_policy(saved.get("Document"))
                    except PolicyError:
                        pass
            sources = (*source, _origin(policy_capture))
            limits = (Limit("repository_policy"),) if policy is None else ()
            yield Workload(
                "ecr",
                capture.region,
                name,
                {"repository": (prefix + name,)},
                sources,
                policy=policy,
                limits=limits,
            )
        if malformed:
            review.coverage.append(("ecr", capture.region, "partial", source))


def _document(statements):
    return ({"Statement": statements},) if statements else ()


def _decide(documents, action, resource, context, **options):
    decision = evaluate(
        documents, action, resource, context, condition_mode=ConditionMode.POSTURE, **options
    )
    if decision.status is not DecisionStatus.ALLOW:
        return decision
    # Some posture-only conditions (e.g. IfExists) produce no gate. An observed
    # allowance must have support from an Allow with fully established context.
    known = {key.casefold() for key in context}
    fixed = [
        statement
        for document in documents
        for statement in document["Statement"]
        if statement["Effect"] == "Deny"
        or all(
            isinstance(keys, Mapping) and all(key.casefold() in known for key in keys)
            for keys in statement.get("Condition", {}).values()
        )
    ]
    total = sum(len(document["Statement"]) for document in documents)
    if decision.gated_by or (
        len(fixed) != total
        and evaluate(
            _document(fixed),
            action,
            resource,
            context,
            condition_mode=ConditionMode.POSTURE,
            **options,
        ).status
        is not DecisionStatus.ALLOW
    ):
        return unknown("request condition context is not established")
    return decision


def _principals(captures, scope, identity, review):
    entries = {key: capture.entry for key, capture in captures.items() if capture.entry is not None}
    review.iam_sources = tuple(_origin(captures[key]) for key in IAM_KEYS if key in captures)
    unverified = {key for key, capture in captures.items() if capture.status == "unverified_source"}
    assignments = policy_assignments(entries)
    limits = permissions_limits(
        entries, account_id=scope["account_id"], unverified_sources=unverified
    )
    if assignments["assignment_coverage"] == "unavailable":
        review.limits["iam_unavailable"] += 1
        return
    partial = assignments["assignment_coverage"] != "complete"
    if partial:
        review.limits["iam_partial"] += 1
    scps = limits["service_control_policies"]
    scp_complete = scps["coverage"] == "complete"
    if not scp_complete and scps["applicability"] != "not applicable":
        review.limits["scp_unverified"] += 1
    docs = _SavedDocuments(entries, complete_scp_chain=scp_complete)
    scp_documents = defaultdict(list)
    for (target, _), statements in docs.scps.items():
        scp_documents[target].extend(statements)
    boundaries = {
        (row["identity_kind"], row["identity"]): row
        for row in limits["permissions_boundaries"]["identities"]
    }
    grouped = defaultdict(list)
    for assignment in assignments["assignments"]:
        kind, name = assignment["identity_kind"], assignment["identity"]
        if identity in (None, name, f"{kind}/{name}", assignment.get("identity_arn")):
            grouped[kind, name].append(assignment)
    for (kind, name), assigned in sorted(grouped.items()):
        context, principal = _identity_context(assigned[0], scope["account_id"])
        if not principal or principal[1] != scope["partition"]:
            review.limits["identity_unverified"] += 1
            continue
        context["aws:SecureTransport"] = True
        own, evidence = [], {AUTH}
        incomplete = partial
        for assignment in assigned:
            if key := assignment["document"].get("evidence_key"):
                evidence.add(key)
            if assignment["policy_kind"] == "managed" and not _compatible_policy_arn(
                assignment["policy"], principal
            ):
                incomplete = True
                continue
            statements = _assignment_statements(dict(assignment), docs, unverified)
            if statements is None:
                incomplete = True
            else:
                own.extend(statements)
        boundary = boundaries.get((kind, name), {})
        boundary_doc, boundary_gap = (), boundary.get("attachment", "unknown") == "unknown"
        if boundary.get("attachment") == "attached":
            document, arn = boundary["document"], boundary["policy_arn"]
            if key := document.get("evidence_key"):
                evidence.add(key)
            attachment = docs.entities[kind][name]["PermissionsBoundary"]
            boundary_gap = (
                document["status"] != "readable"
                or not _compatible_policy_arn(arn, principal)
                or attachment.get("PermissionsBoundaryType", "PermissionsBoundaryPolicy")
                != "PermissionsBoundaryPolicy"
            )
            if not boundary_gap:
                boundary_doc = _document(docs.managed_statements(arn, document["evidence_key"]))
        if incomplete:
            review.limits["iam_partial"] += 1
        if boundary_gap:
            review.limits["boundary_unverified"] += 1
        evidence.update({ORG, SCPS} & entries.keys())
        scp_applies = scps["applicability"] != "not applicable" and not (
            kind == "role" and principal[4].startswith("aws-service-role/")
        )
        yield (
            f"{kind}/{name}",
            context,
            _document(own),
            incomplete,
            boundary_doc,
            boundary_gap,
            tuple(map(_document, scp_documents.values())) if scp_applies else (),
            scp_applies and not scp_complete,
            tuple(_origin(captures[key]) for key in sorted(evidence) if key in captures),
        )


def _restrictions(
    action, resource, context, boundary, boundary_gap, scps, scp_gap, *, paired_resources=()
):
    for source, documents in (("boundary", (boundary,) if boundary else ()), ("scp", scps)):
        for layer in documents:
            decision = _decide(layer, action, resource, context)
            if decision.is_unknown:
                return Limit(f"{source}_unverified", action, decision.reason)
            if decision.status is not DecisionStatus.ALLOW or any(
                _decide(layer, action, paired, context).status is DecisionStatus.DENY
                for paired in paired_resources
                if paired != resource
            ):
                return Limit(f"{source}_restricted", action)
    if boundary_gap:
        return Limit("boundary_unverified", action)
    if scp_gap:
        return Limit("scp_unverified", action)
    return None


def _repository_restriction(workload, action, resource, context, *, has_boundary):
    if workload.policy is None:
        return Limit("repository_policy", action)
    if not workload.policy:
        return None
    # IAM has a special rule for a resource-policy NotPrincipal Deny on a
    # bounded principal. The shared evaluator has no boundary context here.
    if has_boundary and any(
        statement["Effect"] == "Deny" and "NotPrincipal" in statement
        for statement in workload.policy["Statement"]
    ):
        return Limit("repository_boundary", action)
    # Evaluate whether the saved repository policy can veto the already observed
    # identity-side Allow. An Allow projected onto this exact request makes the
    # existing evaluator report even a possibly applicable resource-policy Deny.
    principal = context["aws:PrincipalArn"]
    observed = {"Effect": "Allow", "Action": action, "Resource": resource, "Principal": principal}
    decision = _decide(
        (workload.policy, {"Statement": [observed]}),
        action,
        resource,
        context,
        principal=principal,
        implicit_resource=True,
    )
    if decision.status is DecisionStatus.DENY:
        return Limit("repository_restricted", action)
    if decision.is_unknown:
        return Limit("repository_policy", action, decision.reason)
    return None


def _review_workload(workload, principal, review):
    name, fixed, own, incomplete, boundary, boundary_gap, scps, scp_gap, sources = principal
    row = ChangeRow(name, workload, (*sources, *workload.sources))
    context = {**fixed, **workload.context, "aws:RequestedRegion": workload.region}
    for entry in action_groups()[workload.kind]:
        target_types = entry.get("targets", (entry.get("target"),))
        resources = tuple(
            arn for target in target_types for arn in workload.targets.get(target, ())
        )
        action = entry["action"]
        request = {**context, **entry.get("context", {})}
        decisions = [(resource, _decide(own, action, resource, request)) for resource in resources]
        # ExecuteCommand can have an observed grant on either ARN. Do not let an
        # Allow on one scope hide an explicit Deny on the other scope of the task.
        paired = resources if "targets" in entry else ()
        if paired and any(decision.status is DecisionStatus.DENY for _, decision in decisions):
            review.limits["identity_denied"] += 1
            row.limits.append(Limit("identity_denied", action))
            continue
        for resource, decision in decisions:
            limit = None
            if decision.status is DecisionStatus.NOT_ALLOWED:
                continue
            if decision.status is DecisionStatus.DENY:
                limit = Limit("identity_denied", action)
            elif decision.is_unknown:
                limit = Limit("unknown_action", action, decision.reason)
            elif incomplete:
                limit = Limit("iam_partial", action)
            else:
                limit = _restrictions(
                    action,
                    resource,
                    request,
                    boundary,
                    boundary_gap,
                    scps,
                    scp_gap,
                    paired_resources=paired,
                )
            required = False
            if limit is None and (service := entry.get("pass_to")):
                required = bool(workload.roles)
                if not workload.roles_known:
                    limit = Limit("role_unverified", action)
                else:
                    pass_context = {**fixed, "iam:PassedToService": service}
                    for role in workload.roles:
                        if role.split(":", 5)[4] != fixed["aws:PrincipalAccount"]:
                            limit = Limit("role_unverified", action)
                            break
                        pass_decision = _decide(own, "iam:PassRole", role, pass_context)
                        if pass_decision.is_unknown:
                            limit = Limit("pass_unverified", action, pass_decision.reason)
                        elif pass_decision.status is not DecisionStatus.ALLOW:
                            limit = Limit("pass_missing", action)
                        elif restricted := _restrictions(
                            "iam:PassRole",
                            role,
                            pass_context,
                            boundary,
                            boundary_gap,
                            scps,
                            scp_gap,
                        ):
                            if restricted.kind.endswith("_restricted"):
                                review.limits[restricted.kind] += 1
                                limit = Limit("pass_missing", action)
                            else:
                                limit = Limit(
                                    restricted.kind, f"{action} / iam:PassRole", restricted.reason
                                )
                        if limit is not None:
                            break
            if limit is None and workload.kind == "ecr":
                limit = _repository_restriction(
                    workload, action, resource, request, has_boundary=bool(boundary)
                )
            if limit is not None:
                review.limits[limit.kind] += 1
                if limit.kind != "pass_missing":
                    row.limits.append(limit)
                continue
            row.allowed.append((action, resource, required))
            if note := entry.get("note"):
                review.limits[note] += 1
                row.limits.append(Limit(note, action))
    if row.allowed or row.limits:
        review.rows.append(row)


def workload_code_changes(
    assignments,
    inventory,
    ec2_inventory,
    iam,
    repositories,
    repo_policies,
    *,
    account_id,
    partition,
    region=None,
    identity=None,
    resources=None,
):
    """Return page-independent, evidence-linked observations, not access simulation."""
    review = ChangeReview()
    scope = {"account_id": account_id, "partition": partition}
    workloads = [
        *_compute_workloads(assignments, ec2_inventory, inventory, scope, region, review),
        *_repo_workloads(repositories, repo_policies, scope, region, review),
    ]
    if resources is not None:
        selected = frozenset(resources)
        workloads = [
            workload for workload in workloads if selected.intersection(workload.identifiers)
        ]
    principals = tuple(_principals(iam, scope, identity, review))
    for workload in sorted(workloads, key=lambda row: (row.region, row.kind, row.name)):
        review.workloads += 1
        for limit in workload.limits:
            review.limits[limit.kind] += 1
            review.coverage.append((workload.kind, workload.region, limit.kind, workload.sources))
        if workload.kind == "task":
            review.limits["service_association"] += 1
        if not workload.targets:
            review.limits["target_unverified"] += 1
            review.coverage.append(
                (workload.kind, workload.region, "target_unverified", workload.sources)
            )
        for principal in principals:
            _review_workload(workload, principal, review)
    return review
