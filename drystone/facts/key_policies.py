"""Project legacy KMS evidence into closed, cited declarations (item 7.4)."""

import re
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from functools import lru_cache

from drystone.audit.kms_aliases_archive import key_id
from drystone.facts.data_store_inventory import REGIONS, enabled_region_coverage
from drystone.facts.iam.iam_glob import iam_glob_match
from drystone.facts.key_inventory import ACTIONS as INVENTORY_ACTIONS
from drystone.facts.key_inventory import KEYS, _get, _index

FACT = "drystone.facts.key_policies:key_policies"
POLICIES = "kms/key_policies"
GRANTS = "kms/grants"
AUTH = "iam/authorization_details"
ORG = "organizations/organization"
ACTIONS = {
    KEYS: INVENTORY_ACTIONS[KEYS],
    POLICIES: ("kms:ListKeyPolicies", "kms:GetKeyPolicy"),
    GRANTS: ("kms:ListGrants",),
    AUTH: ("iam:GetAccountAuthorizationDetails",),
    ORG: ("organizations:DescribeOrganization",),
}
_SEQUENCE = (list, tuple)
_READABLE = {"collected", "collected_empty"}
_ERRORS = ("access_denied", "service_disabled", "error", "not_found", "parse_error")
_ACCOUNT = re.compile(r"[0-9]{12}")
_UNIQUE_ID = re.compile(r"(?:AIDA|AROA)[A-Z0-9]{17}")
_IAM = re.compile(
    r"arn:(aws(?:-[a-z0-9-]{1,32})?):iam::([0-9]{12}):"
    r"(root|(?:user|role|saml-provider|oidc-provider)/[A-Za-z0-9_+=,.@/-]{1,512})"
)
_STS = re.compile(
    r"arn:(aws(?:-[a-z0-9-]{1,32})?):sts::([0-9]{12}):"
    r"(?:assumed-role/[A-Za-z0-9_+=,.@-]{1,64}/|federated-user/)[A-Za-z0-9_+=,.@-]{1,64}"
)
_SERVICE = re.compile(r"[a-z0-9.-]{1,96}\.amazonaws\.com(?:\.cn)?")
_GRANT_ID = re.compile(r"[0-9a-fA-F]{1,128}")
_ACTION = re.compile(r"kms:[a-z0-9*?]{1,64}")
_ORG_ID = re.compile(r"o-[a-z0-9]{10,32}")
_STATES = (
    "Creating",
    "Enabled",
    "Disabled",
    "PendingImport",
    "PendingDeletion",
    "PendingReplicaDeletion",
    "Unavailable",
    "Updating",
)
_CONSTRAINTS = ("EncryptionContextEquals", "EncryptionContextSubset", "SourceArn")
_USE = frozenset(
    """Decrypt Encrypt ReEncryptFrom ReEncryptTo GenerateDataKey GenerateDataKeyWithoutPlaintext
    GenerateDataKeyPair GenerateDataKeyPairWithoutPlaintext GenerateMac VerifyMac Sign Verify
    GetPublicKey DeriveSharedSecret""".split()
)
_DESTRUCTIVE = frozenset(
    "DisableKey ScheduleKeyDeletion DeleteImportedKeyMaterial DeleteAlias UpdateAlias".split()
)
_ADMIN = _DESTRUCTIVE | frozenset(
    """PutKeyPolicy CreateGrant RevokeGrant RetireGrant EnableKey CancelKeyDeletion
    UpdateKeyDescription CreateAlias EnableKeyRotation DisableKeyRotation RotateKeyOnDemand
    ImportKeyMaterial TagResource UntagResource ReplicateKey UpdatePrimaryRegion""".split()
)
_OPERATIONS = (
    _USE
    | _ADMIN
    | frozenset(
        """ConnectCustomKeyStore CreateCustomKeyStore CreateKey DeleteCustomKeyStore
        DescribeCustomKeyStores DescribeKey DisconnectCustomKeyStore GenerateRandom GetKeyPolicy
        GetKeyLastUsage GetKeyRotationStatus GetParametersForImport ListAliases ListGrants
        ListKeyPolicies
        ListKeyRotations ListKeys ListResourceTags ListRetirableGrants SynchronizeMultiRegionKey
        UpdateCustomKeyStore""".split()
    )
)


# Account-wide and custom-store operations cannot share a particular key via a key policy.
_KEY_ACTIONS = _OPERATIONS - frozenset(
    """ConnectCustomKeyStore CreateCustomKeyStore CreateKey DeleteCustomKeyStore
    DescribeCustomKeyStores DisconnectCustomKeyStore GenerateRandom ListAliases ListKeys
    ListRetirableGrants UpdateCustomKeyStore""".split()
)
_GRANT_OPERATIONS = _USE | {"CreateGrant", "RetireGrant", "DescribeKey"}


@dataclass(frozen=True)
class Source:
    key: str
    region: str
    snapshot: str | None


@dataclass(frozen=True)
class Coverage:
    source: Source
    status: str

    @property
    def gap(self):
        return self.status not in _READABLE


@dataclass(frozen=True)
class Key:
    arn: str
    id: str
    state: str | None
    imported: bool
    inventory: Coverage
    policies: Coverage
    grants: Coverage

    @property
    def region(self):
        return self.inventory.source.region


@dataclass(frozen=True)
class Declaration:
    arn: str
    source: Source
    principal: str
    actions: tuple[str, ...]
    flags: tuple[str, ...]
    effect: str = "Allow"
    action_selector: str = "Action"
    principal_selector: str = "Principal"
    policy: int = 0
    statement: int = 0
    grant: str = ""
    retiring: str = ""
    issuing: str = ""
    constraints: tuple[str, ...] = ()
    date: str = ""
    identity_source: Source | None = None
    external_account: str | None = None

    @property
    def kind(self):
        return "grant" if self.grant else "policy"

    @property
    def sources(self):
        return (self.source, self.identity_source) if self.identity_source else (self.source,)

    @property
    def account(self):
        if _valid(_ACCOUNT, self.principal):
            return self.principal
        match = _valid(_IAM, self.principal) or _valid(_STS, self.principal)
        return match[2] if match else None


@dataclass(frozen=True)
class Review:
    keys: tuple[Key, ...]
    declarations: tuple[Declaration, ...]
    scope: Coverage
    coverage: tuple[Coverage, ...]

    @property
    def not_applicable(self):
        return (
            not self.keys
            and not self.scope.gap
            and all(
                row.status == "collected_empty"
                for row in self.coverage
                if row.source.key in (KEYS, POLICIES, GRANTS)
            )
        )


def _valid(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value)


def _source(key, capture):
    return Source(key, capture.region, capture.snapshot)


def _status(record):
    value = record.get("Status") if isinstance(record, Mapping) else None
    return value if value in ("collected", *_ERRORS) else "malformed"


def _reason(statuses):
    if not statuses:
        return "collected"
    return next(iter(statuses)) if len(statuses) == 1 else "partial"


def _items(value):
    if isinstance(value, _SEQUENCE):
        return tuple(value)
    return (value,) if isinstance(value, str) else ()


def _principal(kind, value):
    if kind == "AWS" and (
        value == "*" or any(_valid(p, value) for p in (_ACCOUNT, _UNIQUE_ID, _IAM, _STS))
    ):
        return value
    if kind == "Service" and _valid(_SERVICE, value):
        return value
    if (
        kind == "Federated"
        and (match := _valid(_IAM, value))
        and match[3].startswith(("saml-provider/", "oidc-provider/"))
    ):
        return value
    return None


def _grant_principal(value):
    if value != "*":
        return _principal("AWS", value) or _principal("Service", value)
    return None


def _principals(value):
    if not isinstance(value, Mapping):
        return ((_principal("AWS", value) if value == "*" else None),)
    return tuple(
        item
        for kind, members in value.items()
        for item in (
            tuple(_principal(kind, identifier) for identifier in _items(members)) or (None,)
        )
    )


@lru_cache(maxsize=256)
def _matches(value):
    if value == "*":
        return _OPERATIONS
    if not _ACTION.fullmatch(value):
        return frozenset()
    return frozenset(op for op in _OPERATIONS if iam_glob_match(value[4:], op.casefold()))


def _actions(value):
    parts = tuple(_matches(v.casefold()) if isinstance(v, str) else () for v in _items(value))
    return tuple(sorted({op for part in parts for op in part})), bool(parts) and all(parts)


def _selector(row, positive):
    negated = f"Not{positive}"
    fields = [key for key in (positive, negated) if key in row]
    return fields[0] if len(fields) == 1 else None


def _condition(row):
    """Only absent/empty conditions or a literal TLS requirement do not bound identity."""
    if "Condition" not in row:
        return "none"
    value = row["Condition"]
    if not isinstance(value, Mapping):
        return "malformed"
    if not value:
        return "none"
    tls = value.get("Bool")
    if (
        len(value) == 1
        and isinstance(tls, Mapping)
        and len(tls) == 1
        and any(
            isinstance(key, str)
            and key.casefold() == "aws:securetransport"
            and (flag is True or flag == "true")
            for key, flag in tls.items()
        )
    ):
        return "transport_only"
    if any(not isinstance(clauses, Mapping) or not clauses for clauses in value.values()):
        return "malformed"
    return "conditional"


@dataclass(frozen=True)
class _IdentityContext:
    partition: str
    account: str
    local_ids: frozenset[str]
    iam: Coverage
    management_account: str | None
    org: Coverage

    def classify(self, principal):
        match = _valid(_IAM, principal) or _valid(_STS, principal)
        account = principal if _valid(_ACCOUNT, principal) else match[2] if match else None
        if match and match[1] != self.partition:
            return "different_partition", None, None
        if account and account != self.account:
            if account == self.management_account:
                return "management_account", self.org.source, None
            return "external_account", None, account
        local_root = principal in (self.account, f"arn:{self.partition}:iam::{self.account}:root")
        if local_root:
            return "account_delegation", None, None
        if _valid(_UNIQUE_ID, principal) or (
            match and match.re is _IAM and match[3].startswith(("user/", "role/"))
        ):
            if self.iam.gap:
                return "identity_unknown", self.iam.source, None
            if principal in self.local_ids:
                return "identity_saved", self.iam.source, None
            return "possibly_stale", self.iam.source, None
        return None, None, None


def _global_data(sources, key):
    capture = _get(sources, key, "global")
    status = capture.status
    if status == "collected":
        if capture.entry.api_calls == ACTIONS[key] and isinstance(capture.entry.data, Mapping):
            return _source(key, capture), status, capture.entry.data
        status = "malformed"
    return _source(key, capture), status, {}


def _identity_context(sources, partition, account):
    iam, iam_status, auth = _global_data(sources, AUTH)
    ids = set()
    if iam_status == "collected":
        for kind, id_kind in (("Role", "AROA"), ("User", "AIDA")):
            members = auth.get(f"{kind}DetailList")
            if not isinstance(members, _SEQUENCE):
                iam_status = "malformed"
                continue
            for row in members:
                arn = _valid(_IAM, row.get("Arn")) if isinstance(row, Mapping) else None
                if not arn or not (
                    (arn[1], arn[2]) == (partition, account)
                    and arn[3].startswith(kind.lower() + "/")
                ):
                    iam_status = "malformed"
                    continue
                identity = row.get(f"{kind}Id")
                if not (
                    _valid(_UNIQUE_ID, identity) and identity.startswith(id_kind)
                ) or ids.intersection((identity, arn[0])):
                    iam_status = "malformed"
                    continue
                ids.update((identity, arn[0]))
    org, org_status, organization = _global_data(sources, ORG)
    manager = None
    if org_status == "collected":
        org_id = organization.get("organization_id")
        management = organization.get("management_account_id")
        if _valid(_ORG_ID, org_id) and _valid(_ACCOUNT, management):
            manager = management
        elif (
            organization.get("organization_id", "missing") is not None
            or organization.get("management_account_id", "missing") is not None
        ):
            org_status = "malformed"
    return _IdentityContext(
        partition,
        account,
        frozenset(ids),
        Coverage(iam, iam_status),
        manager,
        Coverage(org, org_status),
    )


def _duties(actions, key, identity, *, unrestricted=False):
    result = []
    if identity in ("account_delegation", "different_partition"):
        return result
    if _ADMIN.intersection(actions):
        result.append("admin")
    if _USE.intersection(actions):
        result.append("use")
    if _DESTRUCTIVE.intersection(actions):
        result.append("destructive")
    if key.imported and "DeleteImportedKeyMaterial" in actions:
        result.append("imported_delete")
    if unrestricted and {"PutKeyPolicy", "CreateGrant"}.intersection(actions):
        result.append("unrestricted_admin")
    return result


def _policy_rows(record, key, context):
    """Review each statement in isolation; a gap never certifies wildcard access."""
    status = _status(record)
    if status != "collected":
        return (), status
    policies = record.get("Policies")
    if not isinstance(policies, _SEQUENCE):
        return (), "malformed"
    if not policies:
        return (), "collected_empty"
    prepared, gaps, denies = [], set(), set()
    for number, policy in enumerate(policies, 1):
        status = _status(policy)
        if status != "collected":
            gaps.add(status)
            continue
        doc = policy.get("Document")
        statements = doc.get("Statement") if isinstance(doc, Mapping) else None
        if isinstance(statements, Mapping):
            statements = (statements,)
        if not isinstance(statements, _SEQUENCE) or not statements:
            gaps.add("malformed")
            continue
        for index, row in enumerate(statements, 1):
            if not isinstance(row, Mapping) or row.get("Effect") not in ("Allow", "Deny"):
                gaps.add("malformed")
                continue
            effect = row["Effect"]
            ac, pr, rs = (
                _selector(row, selector) for selector in ("Action", "Principal", "Resource")
            )
            actions, action_ok = _actions(row.get(ac))
            principals = _principals(row.get(pr))
            condition = _condition(row)
            resources = _items(row.get(rs))
            resource_ok = (
                rs == "Resource"
                and bool(resources)
                and all(item in ("*", key.arn) for item in resources)
            )
            complete = (
                action_ok
                and bool(principals)
                and all(principals)
                and resource_ok
                and condition != "malformed"
                and ac == "Action"
                and pr == "Principal"
            )
            if not complete:
                gaps.add("partial")
            if effect == "Deny":
                # Conservative conflict check, not an IAM evaluator. A potentially
                # overlapping Deny never turns a wildcard declaration into a clean result.
                denies.update(actions if complete else _OPERATIONS)
            if actions and pr and ac:
                prepared.append(
                    (number, index, effect, ac, pr, actions, principals, condition, complete)
                )
    result = []
    for number, index, effect, ac, pr, actions, principals, condition, complete in prepared:
        for principal in dict.fromkeys(p for p in principals if p):
            flags = [condition] if condition != "none" else []
            identity, source, external = context.classify(principal)
            allow = complete and effect == "Allow" and _KEY_ACTIONS.intersection(actions)
            if identity and (allow or identity not in ("external_account", "management_account")):
                flags.append(identity)
            if not complete:
                flags.append("selector_gap")
            if allow:
                unbounded = condition in ("none", "transport_only")
                flags.extend(_duties(actions, key, identity, unrestricted=unbounded))
                if principal == "*":
                    flags.append(
                        "open"
                        if unbounded and not gaps and _KEY_ACTIONS.intersection(actions) - denies
                        else "wildcard_review"
                    )
            result.append(
                Declaration(
                    key.arn,
                    key.policies.source,
                    principal,
                    actions,
                    tuple(flags),
                    effect,
                    ac,
                    pr,
                    number,
                    index,
                    identity_source=source,
                    external_account=external if allow else None,
                )
            )
    return result, "partial" if result and gaps else _reason(gaps)


def _grant_date(value):
    if isinstance(value, str) and len(value) <= 35:
        try:
            return datetime.fromisoformat(value).isoformat()
        except ValueError:
            pass
    return ""


def _grant_rows(record, key, context):
    status = _status(record)
    if status != "collected":
        return (), status
    rows = record.get("Grants")
    if not isinstance(rows, _SEQUENCE):
        return (), "malformed"
    if not rows:
        return (), "collected_empty"
    ids = Counter(
        row["GrantId"]
        for row in rows
        if isinstance(row, Mapping) and _valid(_GRANT_ID, row.get("GrantId"))
    )
    result, gap = [], False
    for row in rows:
        if (
            not isinstance(row, Mapping)
            or not _valid(_GRANT_ID, grant := row.get("GrantId"))
            or ids[grant] != 1
            or row.get("KeyId", key.id) != key.id
        ):
            gap = True
            continue
        principal = _grant_principal(row.get("GranteePrincipal"))
        ops = row.get("Operations")
        actions = (
            tuple(sorted({op for op in ops if isinstance(op, str) and op in _GRANT_OPERATIONS}))
            if isinstance(ops, _SEQUENCE)
            else ()
        )
        if not principal or not actions:
            gap = True
            continue
        complete = all(isinstance(op, str) and op in _GRANT_OPERATIONS for op in ops)
        date = _grant_date(row.get("CreationDate"))
        retiring = _grant_principal(row.get("RetiringPrincipal"))
        issuing = _grant_principal(row.get("IssuingAccount"))
        bounds = row.get("Constraints", {})
        supported = isinstance(bounds, Mapping) and all(
            (
                kind in _CONSTRAINTS[:2]
                and isinstance(value, Mapping)
                and bool(value)
                and all(isinstance(v, str) for v in value.values())
            )
            or (kind == "SourceArn" and isinstance(value, str) and bool(value))
            for kind, value in bounds.items()
        )
        constraints = tuple(
            kind for kind in _CONSTRAINTS if isinstance(bounds, Mapping) and kind in bounds
        )
        gap |= not (complete and supported) or any(
            field in row and not value
            for field, value in (
                ("CreationDate", date),
                ("RetiringPrincipal", retiring),
                ("IssuingAccount", issuing),
            )
        )
        identity, source, external = context.classify(principal)
        flags = _duties(actions, key, identity)
        if identity:
            flags.append(identity)
        if "Constraints" in row and (bounds or not supported):
            flags.append("constraints_present")
        if not (complete and supported):
            flags.append("selector_gap")
        if any(op == "Decrypt" or op.startswith("GenerateDataKey") for op in actions):
            flags.append("sensitive")
        if "CreateGrant" in actions:
            flags.append("unconstrained" if supported and not bounds else "check_delegation")
        result.append(
            Declaration(
                key.arn,
                key.grants.source,
                principal,
                actions,
                tuple(flags),
                grant=grant,
                date=date,
                retiring=retiring or "",
                issuing=issuing or "",
                constraints=constraints,
                identity_source=source,
                external_account=external,
            )
        )
    return result, "partial" if gap and result else "malformed" if gap else "collected"


def key_policies(full_regions, full, scope_capture, *, account_id, partition):
    enabled, scope_status = enabled_region_coverage(scope_capture, full_regions)
    scope = Coverage(_source(REGIONS, scope_capture), scope_status)
    identity = _identity_context(full, partition, account_id)
    keys, declarations = [], []
    coverage = [identity.iam, identity.org]
    for region in sorted(enabled | set(full_regions)):
        sources = {key: _get(full, key, region) for key in (KEYS, POLICIES, GRANTS)}
        indices = {key: _index(src, ACTIONS[key], "KeyId", key_id) for key, src in sources.items()}
        local, _ = indices[KEYS]
        regional = defaultdict(list)
        for id, row in sorted(local.items()):
            arn = f"arn:{partition}:kms:{region}:{account_id}:key/{id}"
            if arn != row.get("Arn"):
                regional[KEYS].append("malformed")
                continue
            metadata_ok = _status(row) == "collected"
            state = row.get("KeyState") if metadata_ok and row.get("KeyState") in _STATES else None
            origin = row.get("Origin") if metadata_ok else None
            origin_known = origin in ("AWS_KMS", "EXTERNAL", "AWS_CLOUDHSM", "EXTERNAL_KEY_STORE")
            key_status = (
                _status(row)
                if not metadata_ok
                else "collected"
                if state and origin_known
                else "partial"
            )
            key = Key(
                arn,
                id,
                state,
                origin == "EXTERNAL",
                Coverage(_source(KEYS, sources[KEYS]), key_status),
                Coverage(_source(POLICIES, sources[POLICIES]), "not_collected"),
                Coverage(_source(GRANTS, sources[GRANTS]), "not_collected"),
            )
            reviews = []
            for name, project in ((POLICIES, _policy_rows), (GRANTS, _grant_rows)):
                rows, entry_status = indices[name]
                if id in rows:
                    emitted, status = project(rows[id], key, identity)
                    declarations.extend(emitted)
                else:
                    status = "not_collected" if entry_status in _READABLE else entry_status
                reviews.append(Coverage(_source(name, sources[name]), status))
                regional[name].append(status)
            regional[KEYS].append(key_status)
            keys.append(replace(key, policies=reviews[0], grants=reviews[1]))
        for name, (rows, entry_status) in indices.items():
            states = set(regional[name])
            if name != KEYS and (rows.keys() - local.keys()):
                states.add("partial")
            status = _reason(states) if states - _READABLE else entry_status
            coverage.append(Coverage(_source(name, sources[name]), status))
    return Review(tuple(keys), tuple(declarations), scope, tuple(coverage))
