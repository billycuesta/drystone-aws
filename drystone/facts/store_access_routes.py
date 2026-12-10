"""Item 7.5: correlate saved declarations, not authorization decisions."""

import json
import re
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from drystone.audit.kms_aliases_archive import ACTION, ALIASES, KMS_ARN, alias_name, key_id
from drystone.facts import key_inventory
from drystone.facts.iam import data_access_permissions as access
from drystone.facts.iam.iam_glob import iam_glob_match
from drystone.facts.iam.policy_assignments import AUTH
from drystone.facts.iam.privilege_change import review_assigned_allows
from drystone.facts.iam.statement_index import matches_actions, statement_classifier
from drystone.facts.store_encryption import SETTINGS, _at_rest, _index
from drystone.facts.tables import Origin
from drystone.facts.workload_role_sharing import _selected_task_role
from drystone.project.snapshots import RegionalCaptureEvidence

FACT = "drystone.facts.store_access_routes:store_access_routes"
ADMIN_CATALOG = "drystone/phases/catalog/data-access-administration.json"
ROUTES = ("direct", "administrative", "indirect")
_OK = {"collected", "collected_empty", "readable", "complete", "verified absence"}
_SERVICE = {"s3_bucket": "s3", "dynamodb_table": "dynamodb", "rds_cluster": "rds-data"}
_GROUPS = {"s3_bucket": "s3_bucket_policies", "dynamodb_table": "dynamodb_resource_policies"}
_RESOURCE_KEYS = {
    "s3_bucket_policies": access.BUCKET_POLICIES_KEY,
    "dynamodb_resource_policies": access.TABLE_POLICIES_KEY,
    "kms_key_policies": access.KEY_POLICIES,
    "kms_grants": access.GRANTS,
}
_PRINCIPAL_FIELDS = ("AWS", "Service", "Federated", "CanonicalUser")
_IAM = re.compile(r"arn:[a-z0-9-]+:iam::[0-9]{12}:(user|role)/[\w/+=,.@-]+")
_ACCOUNT_ROOT = re.compile(r"arn:[a-z0-9-]+:iam::[0-9]{12}:root")
_IDENTIFIER = re.compile(r"[A-Za-z0-9_.-]+")


@cache
def administration_actions():
    return json.loads((Path(__file__).resolve().parents[2] / ADMIN_CATALOG).read_text("utf-8"))


@dataclass(frozen=True)
class Signal:
    route: str
    identity: str
    action: str
    target: str
    origins: tuple[Origin, ...]
    declaration: str
    statement: int | None = None
    guarded: bool = False
    reference: str = ""
    workload: str = ""
    role: str = ""
    via: str = ""
    selector_scope: str = ""

    @property
    def kms_account_delegation(self):
        return (
            self.declaration == "resource_policy"
            and self.action.startswith("kms:")
            and _ACCOUNT_ROOT.fullmatch(self.identity) is not None
        )


@dataclass(frozen=True)
class Gap:
    key: str
    region: str
    status: str
    origins: tuple[Origin, ...] = ()


@dataclass
class Review:
    routes: dict
    gaps: tuple[Gap, ...]
    identities: dict


def capture_origins(*sources):
    return tuple(
        Origin(source.snapshot, source.entry.key, source.region)
        for source in sources
        if source and source.snapshot and source.entry
    )


def change_origins(records):
    return tuple(
        Origin(source["snapshot"], source["key"], source["region"])
        for record in records
        for source in (
            record,
            record.get("role_resolution", {}),
            *record.get("sources", {}).values(),
        )
        if "snapshot" in source
    )


def _one_or_many(value):
    return (value,) if isinstance(value, str) else value if isinstance(value, (tuple, list)) else ()


def _selector_scope(pattern, target, action):
    # Match to the named store, not an IAM request. Return only a fixed scope
    # label so object paths and prefixes never enter the rendered report.
    if not isinstance(pattern, str) or "${" in pattern:
        return None
    objects = action.startswith("s3:GetObject")
    if pattern == "*":
        return "objects" if objects else "resource"
    if not pattern.startswith("arn:") or len(pattern.split(":", 5)) != 6:
        return None
    if objects:
        bucket, separator, suffix = pattern.partition("/")
        if separator and suffix and iam_glob_match(bucket, target):
            return "objects" if suffix == "*" else "object_subset"
        if not separator and bucket.endswith("*") and iam_glob_match(bucket, f"{target}/"):
            return "objects"
        return None
    if action in ("dynamodb:Scan", "dynamodb:Query") and "/index/" in pattern:
        table, suffix = pattern.split("/index/", 1)
        return "index_subset" if suffix and iam_glob_match(table, target) else None
    return "resource" if iam_glob_match(pattern, target) else None


def _store_arn(store, account, partition):
    kind, region, resource = store.kind, store.region, store.resource
    if kind == "s3_bucket":
        return f"arn:{partition}:s3:::{resource}"
    if kind == "sns_topic":
        prefix = f"arn:{partition}:sns:{region}:{account}:"
        return (
            resource
            if resource.startswith(prefix) and _IDENTIFIER.fullmatch(resource[len(prefix) :])
            else None
        )
    if kind == "sqs_queue":
        suffix = "amazonaws.com.cn" if partition == "aws-cn" else "amazonaws.com"
        prefix = f"https://sqs.{region}.{suffix}/{account}/"
        if resource.startswith(prefix) and _IDENTIFIER.fullmatch(name := resource[len(prefix) :]):
            return f"arn:{partition}:sqs:{region}:{account}:{name}"
        return None
    if not _IDENTIFIER.fullmatch(resource):
        return None
    if kind == "dynamodb_table":
        return f"arn:{partition}:dynamodb:{region}:{account}:table/{resource}"
    if kind == "rds_cluster":
        return f"arn:{partition}:rds:{region}:{account}:cluster:{resource}"
    return None


def _get(sources, key, region):
    return sources.get((key, region), RegionalCaptureEvidence(region, "not_collected"))


def _key_arn(reference, region, account, partition, settings):
    match = KMS_ARN.fullmatch(reference)
    if match:
        if (match[1], match[3]) != (partition, account):
            return None, (), "external_key"
        region, name = match[2], match[4]
    elif region == "unknown":
        return None, (), "unknown"
    elif key_id(reference):
        name = f"key/{reference}"
    elif alias_name(reference):
        name = reference
    else:
        return None, (), "malformed"
    prefix = f"arn:{partition}:kms:{region}:{account}:"
    if name.startswith("key/"):
        return prefix + name, (), None
    source = _get(settings, ALIASES, region)
    rows, status = key_inventory._index(source, (ACTION,), "AliasName", alias_name)
    origins = capture_origins(source)
    target = rows.get(name, {}).get("TargetKeyId")
    if key_id(target):
        return f"{prefix}key/{target}", origins, None
    return None, origins, "unknown" if status in _OK else status


def _key_links(stores, settings, account, partition, gaps):
    listings = {}
    links = {}
    for store in stores:
        key, field = SETTINGS[store.kind]
        region = "global" if store.kind == "s3_bucket" else store.region
        if (key, region) not in listings:
            source = _get(settings, key, region)
            rows, status = _index(source, field, key)
            listings[key, region] = source, rows, status
        source, rows, status = listings[key, region]
        origins = capture_origins(source)
        record = rows.get(store.resource)
        # A bucket settings row may have the only verified location. Do not
        # trust it when two independently saved locations disagree.
        location = store.region
        if record and store.kind == "s3_bucket":
            saved_region = access.bucket_region(record.get("Region"))
            if saved_region and location not in ("unknown", saved_region):
                record = None
            else:
                location = saved_region or location
        if record is None:
            gaps.add(Gap(key, region, "partial" if status in _OK else status, origins))
            continue
        enabled, reference, ownership = _at_rest(store.kind, record)
        if reference is None:
            if enabled is not False and ownership != "owned":
                gaps.add(Gap(key, region, "unknown", origins))
            continue
        arn, extra, problem = _key_arn(reference, location, account, partition, settings)
        if arn is not None:
            links[store_key(store)] = arn, (*origins, *extra)
        else:
            gaps.add(
                Gap(
                    ALIASES if extra or "alias/" in reference else key,
                    location,
                    problem,
                    (*origins, *extra),
                )
            )
    return links


def _identity_signals(fact, iam_origins):
    for policy in fact["matching_statements"]:
        origins = tuple(
            iam_origins[key]
            for key in dict.fromkeys((AUTH, policy["evidence_key"]))
            if key in iam_origins
        )
        for declaration in policy["statements"]:
            scope = declaration["resource_scope"]
            if scope["field"] != "Resource":
                continue
            for assignee in declaration["assignees"]:
                yield (
                    f"{assignee['identity_kind']}/{assignee['identity']}",
                    declaration["matched_actions"],
                    scope["values"],
                    origins,
                    "assigned",
                    declaration["statement"],
                    "condition" in declaration,
                    f"{policy['owner']}:{policy['policy']}"
                    if "owner" in policy
                    else policy["policy"],
                )


def _principals(value):
    if value == "*":
        yield value
    elif isinstance(value, Mapping):
        for field in _PRINCIPAL_FIELDS:
            yield from (
                name
                for name in _one_or_many(value.get(field))
                if isinstance(name, str)
                and name
                and len(name) <= 1024
                and all(33 <= ord(c) <= 126 and c != "|" for c in name)
            )


def _policy_signals(record, origins):
    for statement in record.get("declarations", ()):
        raw = statement["declaration"]
        if "NotResource" in raw or "NotPrincipal" in raw:
            continue
        for principal in _principals(raw.get("Principal")):
            yield (
                principal,
                _one_or_many(raw.get("Action")),
                _one_or_many(raw.get("Resource")),
                origins,
                "resource_policy",
                statement["statement"],
                "Condition" in raw,
                record.get("policy", ""),
            )


def _signals(route, targets, declarations):
    for target, actions, links in targets:
        for who, patterns, selectors, origins, kind, number, guarded, reference in declarations:
            if not origins:
                continue
            for action in actions:
                if not matches_actions(patterns, (action,)):
                    continue
                scopes = {_selector_scope(pattern, target, action) for pattern in selectors} - {
                    None
                }
                # A broad match in this statement takes precedence over a narrower selector.
                for scope in ("resource", "objects", "object_subset", "index_subset"):
                    if scope in scopes:
                        yield Signal(
                            route,
                            who,
                            action,
                            target,
                            (*links, *origins),
                            kind,
                            number,
                            guarded,
                            reference,
                            selector_scope=scope,
                        )
                        break


def _resource_signals(store, arn, key, resource, source_index, gaps, *, administrative=False):
    groups = []
    if key:
        match = KMS_ARN.fullmatch(key)
        assert match is not None
        region, identifier = match[2], match[4].removeprefix("key/")
        groups.append(("kms_key_policies", region, identifier))
        if not administrative:
            groups.append(("kms_grants", region, identifier))
    elif arn and (group := _GROUPS.get(store.kind)):
        if store.kind == "s3_bucket":
            groups.append((group, "global", store.resource))
        else:
            groups.append((group, store.region, arn))
    for group, region, identifier in groups:
        status, origins = source_index.get((group, region), ("not_collected", ()))
        rows = resource.get((group, region, identifier), ())
        if not rows:
            gaps.add(
                Gap(_RESOURCE_KEYS[group], region, "partial" if status in _OK else status, origins)
            )
        for row in rows:
            result = row["status"]
            if group == "s3_bucket_policies" and store.region not in ("unknown", row.get("region")):
                gaps.add(Gap(_RESOURCE_KEYS[group], region, "partial", origins))
                continue
            if result not in _OK:
                gaps.add(Gap(_RESOURCE_KEYS[group], region, result, origins))
            if group == "kms_key_policies":
                for policy in row.get("policies", ()):
                    yield from _policy_signals(policy, origins)
            elif group == "kms_grants":
                for grant in row.get("declarations", ()):
                    for principal in _principals({"AWS": grant.get("GranteePrincipal")}):
                        grant_id = grant.get("GrantId")
                        yield (
                            principal,
                            tuple(f"kms:{op}" for op in grant["Operations"]),
                            (key,),
                            origins,
                            "grant",
                            None,
                            "Constraints" in grant,
                            grant_id if isinstance(grant_id, str) else "",
                        )
            else:
                yield from _policy_signals(row, origins)


def _resource_index(declarations):
    indexed = defaultdict(list)
    for group, rows in declarations.items():
        for row in rows:
            region = "global" if group == "s3_bucket_policies" else row.get("region")
            indexed[group, region, row["resource"]].append(row)
    return indexed


def _workload_index(changes):
    by_role = defaultdict(list)
    for change in changes.rows:
        workload = change.workload
        if not change.allowed or not workload.roles_known or workload.kind == "ecr":
            continue
        # The ECS execution role is used by the agent, not by the application's code.
        role = (
            _selected_task_role(workload.sources[0])
            if workload.kind == "task"
            else next(iter(workload.roles), None)
        )
        if role and _IAM.fullmatch(role):
            by_role[role].append(change)
    return by_role


def _indirect(direct, identities, by_role):
    for signal in direct:
        role = (
            signal.identity
            if _IAM.fullmatch(signal.identity)
            else identities.get(signal.identity, "")
        )
        for change in by_role.get(role, ()):
            origins = (*signal.origins, *change_origins(change.sources))
            for action, _, _ in change.allowed:
                yield Signal(
                    "indirect",
                    change.identity,
                    action,
                    signal.target,
                    origins,
                    "workload",
                    statement=signal.statement,
                    guarded=signal.guarded,
                    reference=signal.reference,
                    workload=change.workload.name,
                    role=role,
                    via=signal.action,
                    selector_scope=signal.selector_scope,
                )


def iam_identity(value):
    return bool(_IAM.fullmatch(value))


def identity_matches(identity, who, identities):
    if identity is None or identity == who:
        return True
    arn = identities.get(who, who)
    if match := _IAM.fullmatch(arn):
        kind, name = match[1], arn.rsplit("/", 1)[-1]
        return identity in (arn, name, f"{kind}/{name}")
    return who.startswith(("user/", "role/")) and identity == who.partition("/")[2]


def workload_limit_groups(limits):
    def group(kind):
        if kind.startswith("boundary_"):
            return "boundaries"
        if kind.startswith("scp_"):
            return "scps"
        if kind.startswith("iam_") or kind.startswith("identity_"):
            return "identity"
        if kind.startswith("pass_") or kind == "role_unverified":
            return "passrole"
        if kind.startswith("repository_"):
            return "repositories"
        if kind == "unknown_action":
            return "request"
        return "workload"

    return sorted({group(kind) for kind in limits})


def store_key(store):
    return store.kind, store.region, store.resource


def store_access_routes(stores, iam, sources, settings, changes, *, account_id, partition):
    """Accept already scoped Store records; sensitivity policy belongs to the caller."""
    entries = {key: capture.entry for key, capture in iam.items() if capture.entry is not None}
    unverified = {key for key, capture in iam.items() if capture.status == "unverified_source"}
    iam_origins = {
        key: origin for key, capture in iam.items() for origin in capture_origins(capture)
    }
    fact = access.data_access_permissions(
        entries, account_id=account_id, unverified_sources=unverified, resource_sources=sources
    )
    admin_actions = administration_actions()
    admin = review_assigned_allows(
        entries,
        account_id=account_id,
        unverified_sources=unverified,
        classify_actions=statement_classifier(admin_actions),
        observed_label="declared administration signal",
        scope="7.5",
    )
    admin["matching_statements"] = access.index_statements(admin["assignments"])
    identities = {
        f"{row['identity_kind']}/{row['identity']}": arn
        for row in fact["assignments"]
        if (arn := row.get("identity_arn")) and _IAM.fullmatch(arn)
    }
    direct_iam, admin_iam = (tuple(_identity_signals(f, iam_origins)) for f in (fact, admin))
    admin_resources, _, _, _ = access._resource_context(sources, administration=admin_actions)
    direct_resource = _resource_index(fact["resource_declarations"])
    admin_resource = _resource_index(admin_resources)
    source_index = {
        (group, row.region): (row.status, capture_origins(row))
        for group, key in _RESOURCE_KEYS.items()
        for row in sources.get(key, ())
    }
    gaps = set()
    for label, result in (("5.10", fact), ("admin", admin)):
        if result["coverage"] != "complete":
            gaps.add(Gap(label, "global", result["coverage"], tuple(iam_origins.values())))
    for item in fact["resource_coverage"]:
        region = item["region"]
        for key, info in item["sources"].items():
            if key not in (
                access.BUCKET_POLICIES_KEY,
                access.TABLE_POLICIES_KEY,
                access.KEYS,
                access.KEY_POLICIES,
                access.GRANTS,
            ):
                continue
            status = info["status"]
            if status not in _OK:
                capture = next((row for row in sources.get(key, ()) if row.region == region), None)
                gaps.add(
                    Gap(
                        key,
                        region,
                        info.get("listing", status) if status == "gap" else status,
                        capture_origins(capture),
                    )
                )
    links = _key_links(stores, settings, account_id, partition, gaps)
    by_role = _workload_index(changes)
    routes = {}
    for store in stores:
        arn = _store_arn(store, account_id, partition)
        key, link = links.get(store_key(store), (None, ()))
        reads = tuple(
            a
            for a in access.ACTIONS_BY_FAMILY[access.STORES]
            if a.partition(":")[0] == _SERVICE.get(store.kind)
        )
        combined = []
        for route, current, declared, actions, kms_actions in (
            (
                "direct",
                direct_iam,
                direct_resource,
                reads,
                access.ACTIONS_BY_FAMILY[access.DECRYPTION],
            ),
            (
                "administrative",
                admin_iam,
                admin_resource,
                admin_actions.get(store.kind, ()),
                admin_actions["kms"],
            ),
        ):
            targets = ([(arn, actions, ())] if arn and actions else []) + (
                [(key, kms_actions, link)] if key else []
            )
            if not targets:
                continue
            # Resource declarations stay anchored to their own attached store or key,
            # even if they contain a wildcard resource or unrelated actions.
            for target, kinds, link_origins in targets:
                resource_signals = _resource_signals(
                    store,
                    arn if target != key else None,
                    key if target == key else None,
                    declared,
                    source_index,
                    gaps,
                    administrative=route == "administrative",
                )
                combined.extend(
                    _signals(route, [(target, kinds, link_origins)], (*current, *resource_signals))
                )
        direct = tuple(signal for signal in combined if signal.route == "direct")
        combined.extend(_indirect(direct, identities, by_role))
        routes[store_key(store)] = tuple(dict.fromkeys(combined))
    return Review(
        routes, tuple(sorted(gaps, key=lambda gap: (gap.key, gap.region, gap.status))), identities
    )
