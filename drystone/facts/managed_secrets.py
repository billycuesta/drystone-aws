"""Item 7.6: project saved metadata and policy declarations, never secret values."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime

from drystone.audit.kms_aliases_archive import KMS_ARN, alias_name, key_id
from drystone.audit.s3_destination_archive import bucket_region
from drystone.facts.data_store_inventory import REGIONS, enabled_region_coverage
from drystone.facts.iam.ecr_policy import (
    IdentityRestriction,
    classify_identity_restriction,
    parse_resource_policy,
)
from drystone.facts.iam.evaluate import ConditionMode, DecisionStatus, evaluate
from drystone.facts.iam.policy import PolicyError
from drystone.facts.iam.secretsmanager_policy import ACTION_PROBES
from drystone.facts.iam.secretsmanager_rotation.common import date as parse_date
from drystone.facts.iam.secretsmanager_rotation.common import schedule_days
from drystone.project.snapshots import RegionalCaptureEvidence

ITEM = "7.6"
SECRETS = "secretsmanager/secrets"
DETAILS = "secretsmanager/secret_details"
POLICIES = "secretsmanager/resource_policies"
PARAMETERS = "ssm/parameters"
ORGANIZATION = "organizations/organization"
ACTIONS = {
    SECRETS: "secretsmanager:ListSecrets",
    DETAILS: "secretsmanager:DescribeSecret",
    POLICIES: "secretsmanager:GetResourcePolicy",
    PARAMETERS: "ssm:DescribeParameters",
    ORGANIZATION: "organizations:DescribeOrganization",
}
UNUSED_DAYS = 90
_SEQUENCE = (list, tuple)
_SECRET_NAME = re.compile(r"[A-Za-z0-9/_+=.@-]{1,512}")
_SECRET_IDENTIFIER = re.compile(r"[A-Za-z0-9/_+=.@-]{1,519}")
_PARAM_NAME = re.compile(r"[A-Za-z0-9/_.-]{1,1011}")
_ACCOUNT = re.compile(r"[0-9]{12}")
_ORG = re.compile(r"o-[a-z0-9]{10,32}")
_PARTITION = r"aws(?:-[a-z0-9-]{1,32})?"
_FUNCTION = re.compile(
    rf"arn:{_PARTITION}:lambda:[a-z0-9-]{{1,32}}:[0-9]{{12}}:"
    r"function:[A-Za-z0-9_-]{1,64}(?::[A-Za-z0-9_$-]{1,128})?"
)
_AWS_PRINCIPAL = re.compile(
    rf"arn:{_PARTITION}:(?:iam|sts)::([0-9]{{12}}):[A-Za-z0-9/_+=.@,:-]{{1,1024}}"
)
_SERVICE_PRINCIPAL = re.compile(r"[a-z0-9.-]{1,128}\.amazonaws\.com(?:\.cn)?")
_PRINCIPAL_PATTERNS = {
    "Service": _SERVICE_PRINCIPAL,
    "Federated": _AWS_PRINCIPAL,
    "CanonicalUser": re.compile(r"[a-fA-F0-9]{64}"),
}
_ACTION = re.compile(r"\*|[A-Za-z0-9*?]{1,64}:[A-Za-z0-9*?]{1,128}")
_RATE = re.compile(r"rate\(\s*[0-9]{1,4}\s+(?:days?|hours?)\s*\)", re.I)
# Only calculate calendar intervals when the grammar is a single fixed time and day.
_CRON = re.compile(
    r"cron\(\s*(?:[0-5]?[0-9])\s+(?:[01]?[0-9]|2[0-3])\s+[0-9]{1,2}"
    r"\s+(?:\*|\*/[0-9]{1,2})\s+\?\s+\*\s*\)",
    re.I,
)
_CLOSED_STATES = frozenset({"access_denied", "service_disabled", "error"})


@dataclass(frozen=True)
class Coverage:
    key: str
    source: RegionalCaptureEvidence
    status: str


@dataclass(frozen=True)
class Declaration:
    statement: int
    effect: str
    field: str
    value: str
    principal_type: str = ""


@dataclass(frozen=True)
class Policy:
    status: str
    declarations: tuple[Declaration, ...] = ()
    public: bool = False
    external: tuple[str, ...] = ()
    uncertain: bool = False


@dataclass(frozen=True)
class Rotation:
    state: str
    age_state: str
    interval: float | None
    last: datetime | None
    function: str | None
    function_missing: bool


@dataclass(frozen=True)
class Secret:
    arn: str
    name: str | None
    identifier: str
    rotation: Rotation
    key: str | None
    key_status: str
    key_account: str | None
    last_access: datetime | None
    unused: bool
    policy: Policy
    source: RegionalCaptureEvidence
    detail: Coverage
    policy_source: RegionalCaptureEvidence


@dataclass(frozen=True)
class Parameter:
    name: str
    kind: str
    key: str | None
    source: RegionalCaptureEvidence


@dataclass(frozen=True)
class Review:
    secrets: tuple[Secret, ...]
    parameters: tuple[Parameter, ...]
    coverage: tuple[Coverage, ...]
    scope: Coverage
    organization: Coverage | None

    @property
    def not_applicable(self):
        return (
            self.scope.status == "collected"
            and bool(self.coverage)
            and all(row.status == "collected_empty" for row in self.coverage)
        )


def _valid(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _key(value):
    return value if key_id(value) or alias_name(value) or _valid(KMS_ARN, value) else None


def _load(source, key, shape):
    if source.status != "collected":
        return None, source.status
    entry = source.entry
    if entry.api_calls != (ACTIONS[key],) or not isinstance(entry.data, shape):
        return None, "malformed"
    return entry.data, "collected"


def _index(rows, field, validate, status):
    if rows is None:
        return {}, status
    indexed = {}
    for row in rows:
        value = row.get(field) if isinstance(row, Mapping) else None
        if not validate(value) or value in indexed:
            return {}, "malformed"
        indexed[value] = row
    return indexed, "collected" if indexed else "collected_empty"


def _subrecord(rows, arn, status):
    if rows is None:
        return {}, status
    if arn not in rows:
        return {}, "not_collected"
    record = rows[arn]
    if not isinstance(record, Mapping):
        return {}, "malformed"
    state = record.get("Status")
    if state in ("absent", "not_found", "pending_deletion", "parse_error", "collected"):
        return record, state
    return {}, state if isinstance(state, str) and state in _CLOSED_STATES else "malformed"


def _account(principal):
    match = _AWS_PRINCIPAL.fullmatch(principal)
    return principal if _valid(_ACCOUNT, principal) else match[1] if match else None


def _declarations(policy):
    """Keep only validated principal/action selectors, never Sids, conditions or resources."""
    for index, row in enumerate(policy["Statement"], 1):
        effect = row["Effect"]
        selectors = [field for field in ("Principal", "NotPrincipal") if field in row]
        if len(selectors) != 1:
            raise PolicyError("invalid principal selector")
        (field,) = selectors
        if not row[field]:
            raise PolicyError("empty principal selector")
        for kind, principals in row[field].items():
            if not principals:
                raise PolicyError("empty principal list")
            pattern = _PRINCIPAL_PATTERNS.get(kind)
            for value in principals:
                valid = (
                    (value == "*" or _account(value) is not None)
                    if kind == "AWS"
                    else (pattern is not None and _valid(pattern, value))
                )
                if not valid:
                    raise PolicyError("unrecognized principal")
                yield Declaration(index, effect, field, value, kind)
        action_field = "Action" if "Action" in row else "NotAction"
        if not row[action_field]:
            raise PolicyError("empty action list")
        for action in row[action_field]:
            if not _valid(_ACTION, action):
                raise PolicyError("invalid action selector")
            yield Declaration(index, effect, action_field, action)


def _is_broad_condition(condition):
    if not condition:
        return True
    # The posture evaluator treats negated and IfExists forms as satisfiable,
    # which is not the same as proving that they allow every principal.
    tls = condition.get("Bool")
    return (
        len(condition) == 1
        and isinstance(tls, Mapping)
        and len(tls) == 1
        and any(
            key.casefold() == "aws:securetransport"
            and (value is True or isinstance(value, str) and value.casefold() == "true")
            for key, value in tls.items()
        )
    )


def _grant_status(allow, denies, probes, arn, principal, org):
    uncertain = False
    broad = _is_broad_condition(allow.get("Condition"))
    for action in probes:
        decision = evaluate(
            ({"Statement": [allow, *denies]},),
            action,
            arn,
            principal=principal,
            condition_mode=ConditionMode.POSTURE,
        )
        if decision.status is DecisionStatus.UNKNOWN:
            uncertain = True
        elif decision.status is DecisionStatus.ALLOW:
            restriction = classify_identity_restriction(
                decision,
                wildcard_principal=principal == "*",
                own_org_id=org,
            )
            if broad and restriction is IdentityRestriction.UNRESTRICTED:
                return "declared"
            if restriction is not IdentityRestriction.VERIFIED:
                uncertain = True
    return "uncertain" if uncertain else "not_shown"


def _policy(record, status, arn, account_id, org, manager):
    if status != "collected":
        return Policy(status)
    try:
        document = record.get("Document")
        if not isinstance(document, Mapping):
            raise PolicyError("missing parsed policy")
        policy = parse_resource_policy(document)
        declarations = tuple(_declarations(policy))
    except PolicyError:
        return Policy("malformed")
    statements = policy["Statement"]
    denies = [row for row in statements if row["Effect"] == "Deny"]
    probes = sorted(
        set(ACTION_PROBES)
        | {
            decl.value
            for decl in declarations
            if decl.field == "Action"
            and decl.value.lower().startswith("secretsmanager:")
            and not any(marker in decl.value for marker in "*?")
        }
    )
    public, uncertain, foreign = False, False, set()
    for allow in (row for row in statements if row["Effect"] == "Allow"):
        if "NotPrincipal" in allow:
            uncertain = True
            continue
        for principal in allow["Principal"].get("AWS", ()):
            owner = _account(principal)
            if principal != "*" and owner in (None, account_id, manager):
                continue
            if (principal == "*" and public) or owner in foreign:
                continue
            result = _grant_status(allow, denies, probes, arn, principal, org)
            uncertain |= result == "uncertain"
            if result == "declared":
                if principal == "*":
                    public = True
                else:
                    foreign.add(owner)
    return Policy("collected", declarations, public, tuple(sorted(foreign)), uncertain)


def _interval(rules):
    if not isinstance(rules, Mapping):
        return None
    if "ScheduleExpression" in rules:
        schedule = rules["ScheduleExpression"]
        if _valid(_RATE, schedule) or _valid(_CRON, schedule):
            days = schedule_days(schedule)
            if days is not None and 1 / 6 <= days <= 999:
                return days
        return None
    days = rules.get("AutomaticallyAfterDays")
    return days if type(days) is int and 1 <= days <= 999 else None


def _date(value):
    try:
        return parse_date(value)
    except OverflowError:
        return None


def _rotation(data, detail, observed_at, region):
    state = "unknown"
    created = _date(data.get("CreatedDate"))
    last = _date(data.get("LastRotatedDate"))
    if last and (last > observed_at or (created and last < created)):
        last = None
    interval = _interval(data.get("RotationRules"))
    function = data.get("RotationLambdaARN")
    function = function if _valid(_FUNCTION, function) else None
    flag = data.get("RotationEnabled")
    if flag is True:
        state = "on"
    elif flag is False or (
        flag is None
        and detail is not None
        and "RotationEnabled" in detail
        and detail["RotationEnabled"] is None
    ):
        # DescribeSecret documents null for never configured. A missing field in
        # old or partial evidence isn't equivalent to that explicit response.
        state = "off"
    deleted = _date(data.get("DeletedDate"))
    owner = data.get("OwningService")
    primary = bucket_region(data.get("PrimaryRegion"))
    if deleted or (isinstance(owner, str) and owner) or (primary and primary != region):
        age_state = "not_checked"
    elif (
        (data.get("DeletedDate") is not None and not deleted)
        or (owner is not None and not isinstance(owner, str))
        or (data.get("PrimaryRegion") is not None and not primary)
    ):
        age_state = "unknown"
    elif state == "on" and interval is not None:
        anchor = last
        if (
            "LastRotatedDate" in data
            and data["LastRotatedDate"] is None
            and created
            and created <= observed_at
        ):
            anchor = created
        age_state = (
            "unknown"
            if anchor is None
            else (
                "overdue"
                if (observed_at - anchor).total_seconds() > interval * 86400
                else "current"
            )
        )
    elif state == "off":
        age_state = "off"
    else:
        age_state = "unknown"
    return Rotation(
        state,
        age_state,
        interval,
        last,
        function,
        detail is not None and "RotationLambdaARN" not in data,
    )


def _secret(arn, listed, source, details, policy, account_id, org, manager):
    detail_source, record, detail_status = details
    policy_source, policy_record, policy_status = policy
    detail = record.get("Data")
    confirmed = detail_status == "collected" and isinstance(detail, Mapping)
    if detail_status == "collected" and not confirmed:
        detail_status = "malformed"
    combined = {**(detail if confirmed else {}), **listed}
    observed_at = source.entry.collected_at
    rotation = _rotation(combined, detail if confirmed else None, observed_at, source.region)
    key = _key(combined.get("KmsKeyId"))
    key_match = KMS_ARN.fullmatch(key) if key else None
    key_account = key_match[3] if key_match and key_match[3] != account_id else None
    key_status = "reference" if key else "unknown"
    if (confirmed and "KmsKeyId" not in combined) or (
        key and (key == "alias/aws/secretsmanager" or key.endswith(":alias/aws/secretsmanager"))
    ):
        key_status = "default_key"
    last_access = _date(combined.get("LastAccessedDate"))
    if last_access and last_access > observed_at:
        last_access = None
    name = listed.get("Name")
    return Secret(
        arn,
        name if _valid(_SECRET_NAME, name) else None,
        arn.split(":secret:", 1)[1],
        rotation,
        key,
        key_status,
        key_account,
        last_access,
        bool(last_access and (observed_at - last_access).days >= UNUSED_DAYS),
        _policy(policy_record, policy_status, arn, account_id, org, manager),
        source,
        Coverage(DETAILS, detail_source, detail_status),
        policy_source,
    )


def managed_secrets(regions, sources, region_source, account_id, partition):
    def get(key, region):
        return sources.get((key, region), RegionalCaptureEvidence(region, "not_collected"))

    enabled, scope_status = enabled_region_coverage(region_source, regions)
    org_source = get(ORGANIZATION, "global")
    org_data, org_status = _load(org_source, ORGANIZATION, Mapping)
    org = manager = None
    if org_data is not None:
        org, manager = org_data.get("organization_id"), org_data.get("management_account_id")
        if not _valid(_ORG, org):
            if org is not None or manager is not None or "organization_id" not in org_data:
                org_status = "malformed"
            org = manager = None
        elif not _valid(_ACCOUNT, manager):
            manager = None
            org_status = "partial"
    secrets, parameters, coverage = [], [], []
    for region in sorted(set(regions) | enabled):
        prefix = f"arn:{partition}:secretsmanager:{region}:{account_id}:secret:"
        secret_source, param_source = get(SECRETS, region), get(PARAMETERS, region)
        secret_list, secret_status = _load(secret_source, SECRETS, _SEQUENCE)
        secret_rows, secret_status = _index(
            secret_list,
            "ARN",
            lambda value, prefix=prefix: (
                isinstance(value, str)
                and value.startswith(prefix)
                and _valid(_SECRET_IDENTIFIER, value[len(prefix) :])
            ),
            secret_status,
        )
        params, param_status = _load(param_source, PARAMETERS, _SEQUENCE)
        param_rows, param_status = _index(
            params,
            "Name",
            lambda value: (
                _valid(_PARAM_NAME, value) and not value.endswith("/") and "//" not in value
            ),
            param_status,
        )
        if any(
            row.get("Type") not in ("String", "StringList", "SecureString")
            for row in param_rows.values()
        ):
            param_status = "partial"
        coverage.extend(
            (
                Coverage(SECRETS, secret_source, secret_status),
                Coverage(PARAMETERS, param_source, param_status),
            )
        )
        parameters.extend(
            Parameter(
                name,
                row["Type"]
                if row.get("Type") in ("String", "StringList", "SecureString")
                else "unknown",
                _key(row.get("KeyId")),
                param_source,
            )
            for name, row in sorted(param_rows.items())
        )
        if secret_rows:
            detail_source, policy_source = get(DETAILS, region), get(POLICIES, region)
            details, detail_status = _load(detail_source, DETAILS, Mapping)
            policies, policy_status = _load(policy_source, POLICIES, Mapping)
            for arn, row in sorted(secret_rows.items()):
                secrets.append(
                    _secret(
                        arn,
                        row,
                        secret_source,
                        (detail_source, *_subrecord(details, arn, detail_status)),
                        (policy_source, *_subrecord(policies, arn, policy_status)),
                        account_id,
                        org,
                        manager,
                    )
                )
    return Review(
        tuple(secrets),
        tuple(parameters),
        tuple(coverage),
        Coverage(REGIONS, region_source, scope_status),
        Coverage(ORGANIZATION, org_source, org_status) if secrets else None,
    )
