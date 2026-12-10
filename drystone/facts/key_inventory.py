"""Item 7.3: key inventory and explicit KMS references, not proof of use."""

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass

from drystone.audit.kms_aliases_archive import ACTION, ALIASES, KMS_ARN, alias_name, key_id
from drystone.audit.s3_destination_archive import bucket_name, bucket_region
from drystone.audit.store_settings_archive import BUCKETS, QUEUES, TABLES, TOPICS
from drystone.collect.aws.inventory import INVENTORY_ACTIONS, REGIONAL_TYPES
from drystone.facts.data_store_inventory import REGIONS, enabled_region_coverage
from drystone.facts.inventory import propose_inventory
from drystone.project.snapshots import RegionalCaptureEvidence

FACT = "drystone.facts.key_inventory:key_inventory"
KEYS = "kms/keys"
ROTATION = "kms/key_rotation_status"
SECRETS = "secretsmanager/secrets"
DETAILS = "secretsmanager/secret_details"
ACTIONS = {
    KEYS: ("kms:ListKeys", "kms:DescribeKey"),
    ALIASES: (ACTION,),
    ROTATION: ("kms:GetKeyRotationStatus",),
    DETAILS: ("secretsmanager:DescribeSecret",),
}
SETTINGS = {
    BUCKETS: ("s3_bucket", "Bucket", "s3:ListAllMyBuckets"),
    TABLES: ("dynamodb_table", "TableName", "dynamodb:ListTables"),
    QUEUES: ("sqs_queue", "QueueUrl", "sqs:ListQueues"),
    TOPICS: ("sns_topic", "TopicArn", "sns:ListTopics"),
    SECRETS: ("secret", "ARN", "secretsmanager:ListSecrets"),
}
PENDING = {"PendingDeletion", "PendingReplicaDeletion"}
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
_ORIGINS = ("AWS_KMS", "EXTERNAL", "AWS_CLOUDHSM", "EXTERNAL_KEY_STORE")
_SEQUENCE = (list, tuple)
_READABLE = {"collected", "collected_empty"}


@dataclass(frozen=True)
class Coverage:
    key: str
    source: RegionalCaptureEvidence
    status: str

    @property
    def gap(self):
        return self.status not in _READABLE


@dataclass(frozen=True)
class Usage:
    region: str
    status: str
    sources: tuple[RegionalCaptureEvidence, ...] = ()


@dataclass(frozen=True)
class Key:
    arn: str
    id: str
    region: str
    state: str | None
    manager: str | None
    origin: str | None
    rotation: str
    period: int | None
    source: RegionalCaptureEvidence
    rotation_source: RegionalCaptureEvidence
    usage: Usage

    @property
    def at_risk(self):
        return self.state == "Disabled" or self.state in PENDING


@dataclass(frozen=True)
class Alias:
    name: str
    arn: str
    target: str | None
    source: RegionalCaptureEvidence


@dataclass(frozen=True)
class Dependency:
    kind: str
    region: str
    resource: str
    reference: str
    key: Key | None
    external: bool
    sources: tuple[RegionalCaptureEvidence, ...]


@dataclass(frozen=True)
class Inventory:
    keys: tuple[Key, ...]
    aliases: tuple[Alias, ...]
    dependencies: tuple[Dependency, ...]
    coverage: tuple[Coverage, ...]
    usage: tuple[Usage, ...]
    scope: Coverage

    @property
    def not_applicable(self):
        return (
            not self.scope.gap
            and not self.keys
            and not self.dependencies
            and not any(alias.target for alias in self.aliases)
            and all(not row.gap for row in self.coverage)
        )


def _get(sources, key, region):
    return sources.get((key, region), RegionalCaptureEvidence(region, "not_collected"))


def _index(source, actions, field, validate, *, exact=True):
    if source.status != "collected":
        return {}, source.status
    entry = source.entry
    actions_match = (
        entry.api_calls == actions if exact else all(a in entry.api_calls for a in actions)
    )
    if not actions_match or not isinstance(entry.data, _SEQUENCE):
        return {}, "malformed"
    rows = {}
    for row in entry.data:
        value = row.get(field) if isinstance(row, Mapping) else None
        if not validate(value) or value in rows:
            return {}, "malformed"
        rows[value] = row
    return rows, "collected" if rows else "collected_empty"


def _rotation(eligible, known, record):
    if not known:
        return "unknown", None
    if not eligible:
        return "not_checked", None
    if (
        record.get("Status") != "collected"
        or type(enabled := record.get("KeyRotationEnabled")) is not bool
    ):
        return "unknown", None
    period = record.get("RotationPeriodInDays")
    return ("on" if enabled else "off"), (
        period if enabled and type(period) is int and period > 0 else None
    )


def _resource(value):
    return (
        isinstance(value, str)
        and 0 < len(value) <= 1024
        and value.isprintable()
        and not any(char.isspace() or char == "|" for char in value)
    )


def _reference(value):
    return isinstance(value, str) and (
        key_id(value) or alias_name(value) or KMS_ARN.fullmatch(value)
    )


def _usage(region, scope, inventory, configured):
    """Use phase 1's defaults rule, but require every regional read for a negative."""
    evidence = []
    for key in REGIONAL_TYPES:
        source = _get(inventory, key, region)
        if source.status == "collected" and source.entry.api_calls == INVENTORY_ACTIONS[key]:
            evidence.append(source)
    if configured:
        return Usage(region, "observed", (configured,))
    if scope.status != "collected" or not evidence:
        return Usage(region, "unknown")
    try:
        proposal = propose_inventory(scope.entry, (row.entry for row in evidence), ())
    except (ValueError, TypeError):
        return Usage(region, "unknown")
    if region in proposal.active_regions:
        origins = tuple(
            row
            for row in evidence
            if proposal.non_default_regional_counts[region].get(row.entry.key)
        )
        return Usage(region, "observed", origins[:1])
    if region in proposal.empty_regions and len(evidence) == len(REGIONAL_TYPES):
        return Usage(region, "empty", (scope, *evidence))
    return Usage(region, "unknown")


def _secret_detail(source, resource):
    if source.status != "collected":
        return None, source.status
    if source.entry.api_calls != ACTIONS[DETAILS] or not isinstance(source.entry.data, Mapping):
        return None, "malformed"
    record = source.entry.data.get(resource)
    if not isinstance(record, Mapping) or record.get("Status") != "collected":
        return None, "partial"
    data = record.get("Data")
    return (data, "collected") if isinstance(data, Mapping) else (None, "malformed")


def _settings(key, source, full, account_id, partition):
    kind, field, listing = SETTINGS[key]
    rows, status = _index(
        source, (listing,), field, bucket_name if key == BUCKETS else _resource, exact=False
    )
    details_statuses = set()
    observed, refs = {}, []
    for resource, row in rows.items():
        region = row.get("Region") if key == BUCKETS else source.region
        if not bucket_region(region):
            status = "partial"
            continue
        if key in (TOPICS, SECRETS):
            service = "sns" if key == TOPICS else "secretsmanager"
            suffix = "secret:" if key == SECRETS else ""
            prefix = f"arn:{partition}:{service}:{region}:{account_id}:{suffix}"
            if not resource.startswith(prefix) or len(resource) == len(prefix):
                status = "partial"
                continue
        observed[region] = source
        origins = (source,)
        if key == BUCKETS:
            encryption = row.get("Encryption")
            if not isinstance(encryption, _SEQUENCE):
                status = "partial"
                continue
            values = []
            for setting in encryption:
                if not isinstance(setting, Mapping):
                    status = "partial"
                    continue
                if "KmsKey" in setting:
                    values.append(setting["KmsKey"])
                elif setting.get("Algorithm") != "AES256":
                    status = "partial"
        elif key == TABLES:
            setting = row.get("Encryption", {})
            if not isinstance(setting, Mapping):
                status = "partial"
                continue
            values = [setting["KmsKey"]] if "KmsKey" in setting else []
            if setting.get("Algorithm") == "KMS" and not values:
                status = "partial"
        elif key == SECRETS:
            values = [row["KmsKeyId"]] if "KmsKeyId" in row else []
            if not values:
                detail_source = _get(full, DETAILS, region)
                detail, detail_status = _secret_detail(detail_source, resource)
                if detail is None:
                    details_statuses.add(detail_status)
                elif "KmsKeyId" in detail:
                    values = [detail["KmsKeyId"]]
                    origins = (source, detail_source)
        else:
            values = [row["KmsKey"]] if "KmsKey" in row else []
            if (
                row.get("Encrypted") is not False
                and row.get("SqsManagedSseEnabled") is not True
                and not values
            ):
                status = "partial"
        valid = {value for value in values if _reference(value)}
        if any(not _reference(value) for value in values):
            status = "partial"
        refs.extend((kind, region, resource, value, origins) for value in sorted(valid))
    coverage = [Coverage(key, source, status)]
    if details_statuses:
        coverage.extend(
            Coverage(DETAILS, _get(full, DETAILS, source.region), state)
            for state in sorted(details_statuses)
        )
    return refs, observed, coverage


def _dependency(kind, region, resource, reference, sources, *, scope, keys, aliases):
    partition, account = scope
    arn = KMS_ARN.fullmatch(reference)
    if arn and (arn[1], arn[3]) != scope:
        # Cross-partition references cannot be resolved from this account either.
        return Dependency(kind, region, resource, reference, None, True, sources)
    prefix = f"arn:{partition}:kms:{region}:{account}:"
    target = (
        reference if arn else prefix + (reference if alias_name(reference) else f"key/{reference}")
    )
    if alias := aliases.get(target):
        target = alias.target
        sources = (*sources, alias.source)
    key = keys.get(target)
    if key is not None:
        sources = (*sources, key.source)
    return Dependency(kind, region, resource, reference, key, False, sources)


def key_inventory(full_regions, full, inventory, *, account_id, partition):
    scope = _get(inventory, REGIONS, "global")
    enabled, scope_status = enabled_region_coverage(scope, full_regions)
    regions = sorted(enabled | set(full_regions))
    coverage, refs, configured = [], [], {}
    for key in SETTINGS:
        for region in ("global",) if key == BUCKETS else regions:
            observed_refs, observed_regions, store_coverage = _settings(
                key, _get(full, key, region), full, account_id, partition
            )
            refs.extend(observed_refs)
            configured.update(observed_regions)
            coverage.extend(store_coverage)
    usage = {region: _usage(region, scope, inventory, configured.get(region)) for region in regions}

    keys, aliases = {}, {}
    for region in regions:
        prefix = f"arn:{partition}:kms:{region}:{account_id}:"
        key_source, alias_source, rotation_source = (
            _get(full, key, region) for key in (KEYS, ALIASES, ROTATION)
        )
        rows, keys_status = _index(key_source, ACTIONS[KEYS], "KeyId", key_id)
        alias_rows, aliases_status = _index(alias_source, ACTIONS[ALIASES], "AliasName", alias_name)
        rotations, rotation_status = _index(rotation_source, ACTIONS[ROTATION], "KeyId", key_id)
        if rotations.keys() - rows.keys():
            rotation_status = "partial"
        for id, row in rows.items():
            arn = f"{prefix}key/{id}"
            if row.get("Arn") != arn:
                keys_status = "partial"
                continue
            readable = row.get("Status") == "collected"
            manager = (
                row.get("KeyManager")
                if readable and row.get("KeyManager") in ("AWS", "CUSTOMER")
                else None
            )
            state = row.get("KeyState") if readable and row.get("KeyState") in _STATES else None
            origin = row.get("Origin") if readable and row.get("Origin") in _ORIGINS else None
            spec = row.get("KeySpec") if readable else None
            if None in (manager, state, origin):
                keys_status = "partial"
            known = None not in (manager, state, origin) and isinstance(spec, str) and bool(spec)
            eligible = (
                manager == "CUSTOMER"
                and state == "Enabled"
                and origin == "AWS_KMS"
                and spec == "SYMMETRIC_DEFAULT"
            )
            rotation, period = _rotation(eligible, known, rotations.get(id, {}))
            if rotation == "unknown" and rotation_status in _READABLE:
                rotation_status = "partial"
            keys[arn] = Key(
                arn,
                id,
                region,
                state,
                manager,
                origin,
                rotation,
                period,
                key_source,
                rotation_source,
                usage[region],
            )
        for name, row in alias_rows.items():
            alias_arn = prefix + name
            target_id = row.get("TargetKeyId")
            target = f"{prefix}key/{target_id}" if key_id(target_id) else None
            if (target and target not in keys) or (
                target is None and not name.startswith("alias/aws/")
            ):
                aliases_status = "partial"
            aliases[alias_arn] = Alias(name, alias_arn, target, alias_source)
        coverage.extend(
            (
                Coverage(KEYS, key_source, keys_status),
                Coverage(ALIASES, alias_source, aliases_status),
                Coverage(ROTATION, rotation_source, rotation_status),
            )
        )

    dependencies = tuple(
        _dependency(*row, scope=(partition, account_id), keys=keys, aliases=aliases) for row in refs
    )
    return Inventory(
        tuple(keys[arn] for arn in sorted(keys)),
        tuple(aliases[arn] for arn in sorted(aliases)),
        dependencies,
        tuple(coverage),
        tuple(usage.values()),
        Coverage(REGIONS, scope, scope_status),
    )


def select(inventory, *, region, resource_type, resources):
    """Region selects key region (store region for an unresolved bare reference)."""
    selectors = defaultdict(set)
    for alias in inventory.aliases:
        if alias.target:
            selectors[alias.target].update((alias.name, alias.arn))
    for key in inventory.keys:
        selectors[key.arn].update((key.id, key.arn))

    def matches(values):
        return resources is None or any(value in resources for value in values)

    def dep_region(row):
        if row.key:
            return row.key.region
        arn = KMS_ARN.fullmatch(row.reference)
        return arn[2] if arn else row.region

    dependencies = tuple(
        row
        for row in inventory.dependencies
        if region in (None, dep_region(row))
        and resource_type in (None, row.kind)
        and matches({row.reference, *(selectors[row.key.arn] if row.key else ())})
    )
    related = {row.key.arn for row in dependencies if row.key}
    keys = tuple(
        row
        for row in inventory.keys
        if region in (None, row.region)
        and (resource_type is None or row.arn in related)
        and (row.arn in related or matches(selectors[row.arn]))
    )
    selected = {row.arn for row in keys}
    aliases = tuple(
        row
        for row in inventory.aliases
        if region in (None, row.source.region)
        and (
            row.target in selected
            or (resource_type is None and matches((row.name, row.arn, row.target)))
        )
    )
    return keys, aliases, dependencies
