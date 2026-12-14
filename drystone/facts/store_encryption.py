"""Items 7.2 and 7.8: saved encryption settings, not live connection tests."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime

from drystone.audit.s3_destination_archive import (
    BUCKET_POLICIES_KEY,
    BUCKET_POLICY_ACTIONS,
    bucket_name,
    bucket_region,
)
from drystone.audit.store_settings_archive import (
    BUCKETS,
    CLUSTER_GROUP,
    INSTANCE_GROUP,
    PRODUCES,
    QUEUES,
    TABLES,
    TOPICS,
    file_system_id,
    identifier,
    kms,
    volume_id,
)
from drystone.collect.aws.ebs_store_settings import (
    ENCRYPTION_DEFAULTS,
    VOLUME_SETTINGS,
    EbsStoreSettingsCollector,
)
from drystone.collect.aws.efs_store_settings import FILE_SYSTEM_SETTINGS, EfsStoreSettingsCollector
from drystone.collect.aws.kms import KmsCollector
from drystone.collect.aws.rds_store_settings import (
    CLUSTER_SETTINGS,
    INSTANCE_SETTINGS,
    TRANSIT_PARAMETERS,
    RdsStoreSettingsCollector,
)
from drystone.facts.data_store_inventory import BUCKET_KIND, Coverage
from drystone.facts.iam.kms_key_ownership import classify_kms_key
from drystone.project.snapshots import RegionalCaptureEvidence

REST = "7.2"
TRANSIT = "7.8"
KMS = "kms/keys"
SETTINGS = {
    BUCKET_KIND: (BUCKETS, "Bucket"),
    "rds_instance": (INSTANCE_SETTINGS, "DBInstanceIdentifier"),
    "rds_cluster": (CLUSTER_SETTINGS, "DBClusterIdentifier"),
    "dynamodb_table": (TABLES, "TableName"),
    "sqs_queue": (QUEUES, "QueueUrl"),
    "sns_topic": (TOPICS, "TopicArn"),
    "efs_file_system": (FILE_SYSTEM_SETTINGS, "FileSystemId"),
    "ebs_volume": (VOLUME_SETTINGS, "VolumeId"),
}
TRANSIT_SETTINGS = {
    BUCKET_KIND: (BUCKET_POLICIES_KEY, "bucket"),
    "rds_instance": SETTINGS["rds_instance"],
    "rds_cluster": SETTINGS["rds_cluster"],
}
EXTRA_KEYS = {REST: (ENCRYPTION_DEFAULTS, KMS), TRANSIT: (TRANSIT_PARAMETERS,)}
_REGIONAL_ACTIONS = {
    **EbsStoreSettingsCollector.produces,
    **EfsStoreSettingsCollector.produces,
    **RdsStoreSettingsCollector.produces,
}
GAPS = frozenset(
    {
        "not_collected",
        "access_denied",
        "error",
        "unverified_source",
        "malformed",
        "service_disabled",
        "partial",
    }
)


@dataclass(frozen=True)
class Protection:
    kind: str
    region: str
    resource: str
    enabled: bool | None
    sources: tuple[RegionalCaptureEvidence, ...]
    key: str | None = None
    manager: str | None = None
    certificate: str | None = None
    expires: str | None = None


@dataclass(frozen=True)
class Review:
    rows: tuple[Protection, ...]
    defaults: tuple[Protection, ...]
    coverage: tuple[Coverage, ...]
    not_applicable: bool


def _get(sources, key, region):
    return sources.get((key, region), RegionalCaptureEvidence(region, "not_collected"))


def _seq(value):
    return value if isinstance(value, (tuple, list)) else None


def _mapping(value):
    return value if isinstance(value, Mapping) else {}


def _identifier(field, value):
    if field in ("Bucket", "bucket"):
        return bucket_name(value)
    if field == "VolumeId":
        return volume_id(value)
    if field == "FileSystemId":
        return file_system_id(value)
    if field in ("QueueUrl", "TopicArn"):
        prefix = "https://" if field == "QueueUrl" else "arn:"
        return (
            value
            if isinstance(value, str)
            and value.startswith(prefix)
            and len(value) <= 1024
            and all(33 <= ord(c) <= 126 and c != "|" for c in value)
            else None
        )
    return identifier(value)


def _index(source, field, key):
    if source.status != "collected":
        return {}, source.status
    calls = source.entry.api_calls
    rows = _seq(source.entry.data)
    if rows is None:
        return {}, "malformed"
    # Global readers make no detail calls on empty listings or outside captured regions.
    if key == BUCKET_POLICIES_KEY:
        count = 3 if any("policy" in _mapping(row) for row in rows) else 2 if rows else 1
        expected = BUCKET_POLICY_ACTIONS[:count]
    elif key == BUCKETS:
        count = (
            None
            if any(_mapping(row).get("Coverage") != "outside_confirmed_regions" for row in rows)
            else 2
            if rows
            else 1
        )
        expected = PRODUCES[key][:count]
    elif key in PRODUCES:
        expected = PRODUCES[key] if rows else PRODUCES[key][:1]
    else:
        expected = _REGIONAL_ACTIONS[key]
    if calls != expected:
        return {}, "malformed"
    result = {}
    for row in rows:
        name = _identifier(field, _mapping(row).get(field))
        if name is None or name in result:
            return {}, "malformed"
        result[name] = row
    return result, "collected" if rows else "collected_empty"


def _bool(value):
    return value if type(value) is bool else None


def _kms_reference(value):
    return kms(value) if isinstance(value, str) and len(value) <= 512 else None


def _at_rest(kind, record):
    if kind == BUCKET_KIND:
        rules = _seq(record.get("Encryption"))
        if rules == () or rules == []:
            return True, None, "s3_default"
        rule = _mapping(rules[0]) if rules and len(rules) == 1 else {}
        algorithm = rule.get("Algorithm")
        key = _kms_reference(rule.get("KmsKey"))
        manager = "s3_provider" if algorithm == "AES256" and "KmsKey" not in rule else None
        return True, key, manager
    if kind == "dynamodb_table":
        sse = _mapping(record.get("Encryption"))
        return (
            True,
            _kms_reference(sse.get("KmsKey")),
            "owned" if sse.get("Algorithm") == "AES256" and "KmsKey" not in sse else None,
        )
    if kind in ("rds_instance", "rds_cluster"):
        enabled, scheme, modes = (
            _bool(record.get("StorageEncrypted")),
            record.get("StorageEncryptionType"),
            ("sse-rds", "sse-kms", "none"),
        )
    else:
        enabled, scheme, modes = (
            _bool(record.get("Encrypted")),
            record.get("SseType"),
            ("sse-ebs", "sse-kms", "none") if kind == "ebs_volume" else (),
        )
    key = _kms_reference(
        record.get("KmsKeyId") if kind not in ("sqs_queue", "sns_topic") else record.get("KmsKey")
    )
    managed_sqs = kind == "sqs_queue" and record.get("SqsManagedSseEnabled") is True
    if scheme in modes:
        scheme_enabled = scheme != "none"
        if enabled is not None and enabled != scheme_enabled:
            return None, key, None
        enabled = scheme_enabled
    owned = managed_sqs or bool(modes and scheme == modes[0])
    if enabled is False and (key or owned or "KmsKeyId" in record or "KmsKey" in record):
        return None, key, None
    return enabled, key, "owned" if enabled is True and owned and not key else None


def _key_info(key, region, sources):
    source = _get(sources, KMS, region)
    data = (
        source.entry.data
        if source.status == "collected" and source.entry.api_calls == KmsCollector.produces[KMS]
        else None
    )
    manager, consulted = classify_kms_key(key, data)
    return manager.value, (source,) if consulted or manager.value == "unknown" else ()


def _one_or_many(value):
    if isinstance(value, str):
        return (value,)
    values = _seq(value)
    return values if values and all(isinstance(item, str) for item in values) else ()


def _all_principals(value):
    return value == "*" or (
        isinstance(value, Mapping)
        and set(value) == {"AWS"}
        and tuple(_one_or_many(value["AWS"])) == ("*",)
    )


def _insecure_only(condition):
    if not isinstance(condition, Mapping) or set(condition) != {"Bool"}:
        return False
    terms = _mapping(condition["Bool"])
    if len(terms) != 1:
        return False
    name, value = next(iter(terms.items()))
    return name.lower() == "aws:securetransport" and (
        value is False or tuple(_one_or_many(value)) == ("false",)
    )


def _bucket_transport(record, resource, partition):
    if record.get("status") != "readable" or not bucket_region(record.get("region")):
        return None
    policy = _mapping(record.get("policy"))
    if policy.get("status") == "verified absence":
        return False
    if policy.get("status") != "readable":
        return None
    statements = _mapping(policy.get("Policy")).get("Statement")
    if isinstance(statements, Mapping):
        statements = (statements,)
    if not (statements := _seq(statements)):
        return None
    bucket = f"arn:{partition}:s3:::{resource}"
    allow_only = True
    for raw in statements:
        statement = _mapping(raw)
        principal = statement.get("Principal")
        actions = {action.lower() for action in _one_or_many(statement.get("Action"))}
        resources = set(_one_or_many(statement.get("Resource")))
        simple = set(statement) <= {"Sid", "Effect", "Principal", "Action", "Resource", "Condition"}
        if (
            simple
            and statement.get("Effect") == "Deny"
            and _all_principals(principal)
            and bool(actions & {"*", "s3:*"})
            and ("*" in resources or {bucket, f"{bucket}/*"} <= resources)
            and _insecure_only(statement.get("Condition"))
        ):
            return True
        allow_only &= bool(
            simple
            and statement.get("Effect") == "Allow"
            and (isinstance(principal, str) or isinstance(principal, Mapping) and bool(principal))
            and actions
            and resources
            and "Condition" not in statement
        )
    return False if allow_only else None


def _parameter_index(source):
    if source.status != "collected":
        return {}, source.status
    rows = _seq(source.entry.data)
    if rows is None or source.entry.api_calls != _REGIONAL_ACTIONS[TRANSIT_PARAMETERS]:
        return {}, "malformed"
    result = {}
    for raw in rows:
        row = _mapping(raw)
        keys = set(row) & {CLUSTER_GROUP, INSTANCE_GROUP}
        if len(keys) != 1:
            return {}, "malformed"
        (key,) = keys
        group, params = identifier(row.get(key)), _seq(row.get("Parameters"))
        if not group or params is None or (key, group) in result:
            return {}, "malformed"
        names = {}
        for raw_param in params:
            param = _mapping(raw_param)
            name = identifier(param.get("ParameterName"))
            if not name or name in names:
                return {}, "malformed"
            names[name] = param.get("ParameterValue")
        result[key, group] = names
    return result, "collected" if rows else "collected_empty"


def _ssl_parameter(engine):
    if engine in ("postgres", "aurora-postgresql"):
        return "rds.force_ssl"
    if engine in ("mysql", "aurora-mysql", "mariadb"):
        return "require_secure_transport"
    return None


def _parameter(value):
    if value in ("1", "on", "true"):
        return True
    if value in ("0", "off", "false"):
        return False
    return None


def _members_applied(cluster):
    members = _seq(cluster.get("DBClusterMembers"))
    if not members:
        return None
    rows = {}
    for raw in members:
        member = _mapping(raw)
        name = identifier(member.get("DBInstanceIdentifier"))
        if not name or name in rows:
            return None
        rows[name] = member.get("DBClusterParameterGroupStatus") == "in-sync"
    return rows


def _cluster_transport(cluster, params, setting, member=None):
    members = _members_applied(cluster)
    if not members or (not all(members.values()) if member is None else not members.get(member)):
        return None
    group = identifier(cluster.get("DBClusterParameterGroup"))
    return _parameter(params.get((CLUSTER_GROUP, group), {}).get(setting))


def _instance_transport(record, params, setting, cluster, name):
    states = []
    groups = _seq(record.get("DBParameterGroups"))
    if not groups:
        return None
    for raw in groups:
        group = _mapping(raw)
        values = params.get((INSTANCE_GROUP, identifier(group.get(INSTANCE_GROUP))))
        if values is None or group.get("ParameterApplyStatus") != "in-sync":
            return None
        if setting in values:
            states.append(_parameter(values[setting]))
    if "DBClusterIdentifier" in record:
        states.append(_cluster_transport(cluster, params, setting, member=name))
    return states[0] if states and all(value is states[0] for value in states) else None


def _certificate(record):
    details = _mapping(record.get("CertificateDetails"))
    ca = identifier(details.get("CAIdentifier")) or identifier(
        record.get("CACertificateIdentifier")
    )
    expiry = details.get("ValidTill")
    try:
        date = (
            datetime.fromisoformat(expiry)
            if isinstance(expiry, str) and len(expiry) <= 40
            else None
        )
    except ValueError:
        date = None
    return ca, date.isoformat() if date and date.utcoffset() is not None else None


def store_encryption(item, inventory, sources, partition):
    rest = item == REST
    families = SETTINGS if rest else TRANSIT_SETTINGS
    coverage = [inventory.scope, *(row for row in inventory.coverage if row.kind in families)]
    regions = sorted(
        ({row.source.region for row in inventory.coverage} | {region for _, region in sources})
        - {"global"}
    )
    listings, candidates, defaults, params, kms_coverage = {}, {}, [], {}, {}
    inventory_lists = {
        (row.kind, row.source.region): set()
        for row in inventory.coverage
        if row.kind in families and row.status in ("collected", "collected_empty")
    }
    for row in inventory.stores:
        if row.kind in families:
            scope = "global" if row.kind == BUCKET_KIND else row.region
            candidates[row.kind, scope, row.resource] = row
            if (row.kind, scope) in inventory_lists:
                inventory_lists[row.kind, scope].add(row.resource)

    def ownership(key, region):
        manager, extra = _key_info(key, region, sources)
        if extra and manager == "unknown":
            (source,) = extra
            status = source.status if source.status != "collected" else "partial"
            kms_coverage[region] = Coverage(KMS, source, status)
        return manager, extra

    for kind, (key, field) in families.items():
        for region in ("global",) if kind == BUCKET_KIND else regions:
            source = _get(sources, key, region)
            records, status = _index(source, field, key)
            listings[kind, region] = source, records
            listed = inventory_lists.get((kind, region))
            if (
                status in ("collected", "collected_empty")
                and listed is not None
                and records.keys() != listed
            ):
                status = (
                    "partial"  # Different listings must not be read as account-wide completeness.
                )
            coverage.append(Coverage(key, source, status))
            for resource in records:
                candidates.setdefault((kind, region, resource), None)
    for region in regions:
        if rest:
            source = _get(sources, ENCRYPTION_DEFAULTS, region)
            verified = (
                source.status == "collected"
                and source.entry.api_calls == _REGIONAL_ACTIONS[ENCRYPTION_DEFAULTS]
            )
            data = _mapping(source.entry.data) if verified else {}
            enabled, key = (
                _bool(data.get("EbsEncryptionByDefault")),
                _kms_reference(data.get("KmsKeyId")),
            )
            coverage.append(
                Coverage(
                    ENCRYPTION_DEFAULTS,
                    source,
                    ("collected" if enabled is not None else "malformed")
                    if source.status == "collected"
                    else source.status,
                )
            )
            if source.entry:
                manager, extra = (
                    ownership(key, region)
                    if key
                    else ("owned" if data.get("SseType") == "sse-ebs" else "unknown", ())
                )
                defaults.append(
                    Protection("ebs_volume", region, "", enabled, (source, *extra), key, manager)
                )
        else:
            source = _get(sources, TRANSIT_PARAMETERS, region)
            values, status = _parameter_index(source)
            params[region] = source, values
            coverage.append(Coverage(TRANSIT_PARAMETERS, source, status))
    rows = []
    for (kind, scope, resource), store in sorted(candidates.items()):
        source, records = listings[kind, scope]
        record = records.get(resource, {})
        fallback = store.sources if store else ()
        refs = (source,) if resource in records else (*fallback, source)
        location = scope
        if kind == BUCKET_KIND:
            observed = bucket_region(record.get("Region" if rest else "region"))
            location = observed or (store.region if store else "unknown")
            if not observed:
                refs = (*refs, *fallback)
            elif store and store.region not in (location, "unknown"):
                location, record, refs = "unknown", {}, (*refs, *fallback)
        if rest:
            enabled, key, manager = _at_rest(kind, record)
            if key and manager is None:
                manager, extra = ownership(key, location)
                refs = (*refs, *extra)
            rows.append(Protection(kind, location, resource, enabled, refs, key, manager))
            continue
        if kind == BUCKET_KIND:
            enabled = _bucket_transport(record, resource, partition)
            rows.append(Protection(kind, location, resource, enabled, refs))
            continue
        parameter_source, values = params[scope]
        refs = (*refs, parameter_source)
        setting = _ssl_parameter(record.get("Engine"))
        enabled = None
        if setting and kind == "rds_cluster":
            enabled = _cluster_transport(record, values, setting)
            instance_source, instances = listings["rds_instance", scope]
            for name in (_members_applied(record) or {}).keys() & instances.keys():
                # Where member groups are recorded, don't infer enforcement over competing settings.
                refs = (*refs, instance_source) if instance_source not in refs else refs
                member = instances[name]
                if member.get("DBClusterIdentifier") != resource or (
                    _instance_transport(member, values, setting, record, name) is not enabled
                ):
                    enabled = None
                    break
        if setting and kind == "rds_instance":
            cluster_source, clusters = listings["rds_cluster", scope]
            cluster_name = identifier(record.get("DBClusterIdentifier"))
            cluster = clusters.get(cluster_name, {})
            if "DBClusterIdentifier" in record:
                refs = (*refs, cluster_source)
            enabled = _instance_transport(record, values, setting, cluster, resource)
        ca, expires = _certificate(record)
        rows.append(
            Protection(kind, location, resource, enabled, refs, certificate=ca, expires=expires)
        )
    coverage.extend(kms_coverage.values())
    if inventory.unlisted_buckets:
        coverage.append(Coverage("s3/bucket_public_access", inventory.locations, "partial"))
    not_applicable = (
        not rows
        and not inventory.unlisted_buckets
        and bool(regions)
        and all(row.status not in GAPS for row in coverage)
        and all(row.status == "collected_empty" for row in coverage if row.kind in families)
    )
    return Review(tuple(rows), tuple(defaults), tuple(coverage), not_applicable)
