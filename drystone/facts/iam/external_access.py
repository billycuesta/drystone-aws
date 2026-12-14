"""Inventory external principals named in saved IAM role trust configuration."""

import json
import re
from collections import defaultdict
from collections.abc import Mapping
from urllib.parse import unquote

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.iam.actions import action_matches
from drystone.facts.iam.iam_entities import iter_entities
from drystone.facts.iam.policy import PolicyError, parse_policy
from drystone.facts.iam.trust import ASSUME_ACTIONS

FACT = "drystone.facts.iam.external_access:external_access"
AUTH = "iam/authorization_details"
PROVIDERS = "iam/identity_providers"
EVIDENCE_KEYS = (AUTH, PROVIDERS)

_ACCOUNT = re.compile(r"[0-9]{12}")
_ROLE = re.compile(r"arn:([\w-]+):iam::([0-9]{12}):role/([^\s*?]+)")
_AWS_ARN = re.compile(r"arn:([\w-]+):(iam|sts)::([0-9]{12}):([^\s*?]+)")
_AWS_RESOURCES = {
    "iam": re.compile(r"root|(?:user|role)/[^/]+(?:/[^/]+)*"),
    "sts": re.compile(r"assumed-role/[^/]+/[^/]+|federated-user/[^/]+"),
}
_OIDC = re.compile(r"arn:[\w-]+:iam::[0-9]{12}:oidc-provider/[^\s*?]+")
_SAML = re.compile(r"arn:[\w-]+:iam::[0-9]{12}:saml-provider/[^\s*?]+")
_BUILT_IN_WEB_PROVIDERS = frozenset(
    {
        "accounts.google.com",
        "graph.facebook.com",
        "www.amazon.com",
        "cognito-identity.amazonaws.com",
    }
)


def _entry_data(entries, key, gaps):
    entry = entries.get(key)
    if entry is None:
        gaps[key].append("Evidence not collected.")
    elif entry.status is not CollectionStatus.collected:
        gaps[key].append(f"Evidence unavailable: {entry.status.value}.")
    elif entry.data is None:
        gaps[key].append("Malformed evidence: collected payload is null.")
    else:
        return entry.data
    return None


def _oidc_inventory(data, gaps):
    """Return recorded ARNs and whether a non-match is meaningful."""
    if data is None:
        return set(), False
    rows = data.get("oidc") if isinstance(data, Mapping) else None
    if not isinstance(rows, (list, tuple)):
        gaps.append("Missing or malformed oidc provider list.")
        return set(), False
    known = set()
    complete = True
    for index, row in enumerate(rows):
        arn = row.get("Arn") if isinstance(row, Mapping) else None
        if isinstance(arn, str) and _OIDC.fullmatch(arn):
            known.add(arn)
        else:
            gaps.append(f"Malformed oidc provider ARN at position {index} (zero-based).")
            complete = False
    return known, complete


def _raw_statements(document):
    # Decode once before normalization, so a broken statement doesn't hide its siblings.
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except json.JSONDecodeError:
            document = json.loads(unquote(document))
    rows = document.get("Statement") if isinstance(document, Mapping) else None
    if isinstance(rows, Mapping):
        return (rows,)
    if isinstance(rows, (list, tuple)) and rows:
        return rows
    raise PolicyError("missing or malformed Statement")


def _external_id_status(condition, actions):
    """Recognize only simple presence requirements, not condition satisfaction."""
    if not isinstance(condition, Mapping):
        return "malformed"
    matches = []
    for operator, tests in condition.items():
        if not operator.strip() or not isinstance(tests, Mapping) or not tests:
            return "malformed"
        for key, value in tests.items():
            values = value if isinstance(value, (tuple, list)) else (value,)
            if (
                not key.strip()
                or not values
                or any(not isinstance(item, (str, bool, int, float)) for item in values)
            ):
                return "malformed"
            if key.casefold() == "sts:externalid":
                if operator == "Null":
                    if any(str(item).casefold() not in {"true", "false"} for item in values):
                        return "malformed"
                elif any(not isinstance(item, str) or not item.strip() for item in values):
                    return "malformed"
                matches.append((operator, values))
    if not matches:
        return "absent"
    if len(matches) == 1 and actions == ["sts:AssumeRole"]:
        operator, values = matches[0]
        if operator in {"StringEquals", "StringLike"} and all("${" not in v for v in values):
            return "required"
    return "uncertain"


def _account_scope(value: str, role_partition: str) -> tuple[str, str] | None:
    if _ACCOUNT.fullmatch(value):
        return role_partition, value
    if arn := _AWS_ARN.fullmatch(value):
        partition, service, account, resource = arn.groups()
        if _AWS_RESOURCES[service].fullmatch(resource):
            return partition, account
    return None


def _principal_rows(principals, owner, inventory, location, gaps):
    known, complete = inventory
    seen = set()
    for kind, values in principals.items():
        if kind not in {"AWS", "Federated", "Service", "CanonicalUser"} or not values:
            gaps[AUTH].append(f"{location}: unsupported or empty Principal entry.")
            continue
        for value in values:
            if (kind, value) in seen:
                continue
            seen.add((kind, value))
            if value == "*":
                yield {"kind": "wildcard", "value": value}
            elif kind == "AWS":
                scope = _account_scope(value, owner[0])
                if scope is None:
                    gaps[AUTH].append(
                        f"{location}: cannot determine the account of an AWS principal."
                    )
                elif scope != owner:
                    yield {"kind": "account", "value": value, "account_id": scope[1]}
            elif kind == "Federated":
                if _OIDC.fullmatch(value):
                    recorded = True if value in known else False if complete else None
                    if recorded is False:
                        gaps[PROVIDERS].append(
                            f"{location}: OIDC principal is not in the saved OIDC list."
                        )
                    yield {
                        "kind": "oidc",
                        "value": value,
                        "recorded_in_provider_inventory": recorded,
                    }
                elif value in _BUILT_IN_WEB_PROVIDERS:
                    # Built-in web identity providers need no IAM provider registration.
                    yield {"kind": "oidc", "value": value, "recorded_in_provider_inventory": None}
                elif not _SAML.fullmatch(value):
                    gaps[AUTH].append(f"{location}: unrecognized Federated principal format.")
            elif not value.strip():
                gaps[AUTH].append(f"{location}: empty Principal value.")


def _external_statements(document, owner, name, inventory, gaps):
    try:
        rows = _raw_statements(document)
    except (ValueError, RecursionError):
        gaps[AUTH].append(f"{name}: missing or malformed AssumeRolePolicyDocument.")
        return
    for index, raw in enumerate(rows):
        location = f"{name} Statement[{index}]"
        try:
            # Inspect Condition separately; its shape can be bad while principals are readable.
            if not isinstance(raw, Mapping):
                raise PolicyError("expected an object")
            statement = parse_policy(
                {"Statement": {k: v for k, v in raw.items() if k != "Condition"}}
            )["Statement"][0]
        except PolicyError:
            gaps[AUTH].append(f"{location}: malformed trust statement.")
            continue
        if statement["Effect"] != "Allow":
            continue
        if "NotAction" in statement:
            gaps[AUTH].append(f"{location}: NotAction scope is not inventoried.")
            continue
        patterns = statement["Action"]
        if not patterns or any(not p.strip() for p in patterns):
            gaps[AUTH].append(f"{location}: empty Action pattern or list.")
            continue
        actions = [a for a in ASSUME_ACTIONS if any(action_matches(p, a) for p in patterns)]
        if not actions:
            continue
        if "NotPrincipal" in statement:
            gaps[AUTH].append(f"{location}: NotPrincipal scope is not inventoried.")
            continue
        if not statement.get("Principal"):
            gaps[AUTH].append(f"{location}: missing or empty Principal.")
            continue
        principals = list(_principal_rows(statement["Principal"], owner, inventory, location, gaps))
        status = _external_id_status(raw.get("Condition", {}), actions)
        if status == "malformed":
            gaps[AUTH].append(f"{location}: malformed Condition; cannot determine ExternalId.")
        elif status == "uncertain" and principals:
            gaps[AUTH].append(
                f"{location}: ExternalId applicability is uncertain for the condition or action."
            )
        if principals:
            sid = statement.get("Sid")
            yield {
                "statement_index": index,
                "sid": sid if isinstance(sid, str) else None,
                "assume_actions": actions,
                "principals": principals,
                "external_id": {"status": status},
            }


def external_access(
    entries: Mapping[str, EvidenceEntry],
    *,
    audit_identity: Mapping[str, str] | None = None,
    management_account_id: str | None = None,
    management_evidence_keys: tuple[str, ...] = (),
) -> dict:
    """Describe saved trust statements; copy an already-resolved B04 context if supplied."""
    gaps = defaultdict(list)
    inventory = _oidc_inventory(_entry_data(entries, PROVIDERS, gaps), gaps[PROVIDERS])
    data = _entry_data(entries, AUTH, gaps)
    roles = []
    if data is not None:
        try:
            rows = iter_entities(data, [("RoleDetailList", "RoleName", "role")])
        except TypeError:
            gaps[AUTH].append("Missing or malformed RoleDetailList: expected a list.")
            rows = ()
        for row in rows:
            if not row.readable:
                gaps[AUTH].append(
                    f"Malformed RoleDetailList entry at position {row.position} (zero-based)."
                )
                continue
            arn = row.entity.get("Arn")
            identity = _ROLE.fullmatch(arn) if isinstance(arn, str) else None
            if identity is None or identity[3].rsplit("/", 1)[-1] != row.name:
                gaps[AUTH].append(
                    f"{row.name}: missing or malformed role ARN; owner account is unknown."
                )
                continue
            statements = list(
                _external_statements(
                    row.entity.get("AssumeRolePolicyDocument"),
                    identity.group(1, 2),
                    row.name,
                    inventory,
                    gaps,
                )
            )
            for statement in statements:
                for principal in statement["principals"]:
                    if (
                        principal["kind"] == "account"
                        and principal["account_id"] == management_account_id
                    ):
                        principal["classification"] = "within organization"
                        principal["classification_evidence_keys"] = [
                            AUTH,
                            *management_evidence_keys,
                        ]
            if statements:
                roles.append(
                    {
                        "role_name": row.name,
                        "role_arn": arn,
                        "statements": statements,
                        "evidence_key": AUTH,
                    }
                )

    if audit_identity is None:
        gaps["audit_identity"].append(
            "No resolved evidence-backed identity for this audit was supplied."
        )
    accounts = {
        principal["account_id"]: principal.get("classification", "membership unverified")
        for role in roles
        for statement in role["statements"]
        for principal in statement["principals"]
        if principal["kind"] == "account"
    }
    return {
        "roles": roles,
        "account_counts": {
            "cross_account_total_including_management": len(accounts),
            "within_organization": sum(
                value == "within organization" for value in accounts.values()
            ),
            "outside_organization": 0,
            "membership_unverified": sum(
                value == "membership unverified" for value in accounts.values()
            ),
            "scope": (
                "Distinct accounts named in saved Allow role trust; the verified management "
                "account is included in the total, not counted as a third party. Other "
                "accounts require relationship confirmation."
            ),
        },
        "audit_identity": (
            {**audit_identity, "proposed_class": "third party", "label": "third party (this audit)"}
            if audit_identity is not None
            else None
        ),
        "trust_caveat": (
            "This is saved Allow statement configuration, not proof of effective or successful "
            "access. Principals and ExternalId status are statement-local; other conditions, "
            "denials, caller permissions and identity provider behavior are not evaluated."
        ),
        "evidence_keys": [key for key in EVIDENCE_KEYS if key in entries]
        + list(management_evidence_keys),
        "gaps": {key: reasons for key, reasons in gaps.items() if reasons},
    }
