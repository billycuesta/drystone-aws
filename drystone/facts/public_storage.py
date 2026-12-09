"""Derive public storage and sharing signals from saved configuration only."""

from collections import Counter
from collections.abc import Mapping

from drystone.audit.public_storage_archive import (
    ACCESS_POINTS,
    ACCOUNT_BLOCK,
    AMIS,
    BUCKET_ACCESS,
    CLUSTERS,
    EBS,
    RDS,
    block_settings,
    is_account,
)
from drystone.audit.s3_destination_archive import BUCKET_POLICIES_KEY
from drystone.core.evidence import CollectionStatus
from drystone.facts.policy_access import document_public
from drystone.facts.segmentation_services import observation

FACT = "drystone.facts.public_storage:public_storage"
BUCKET_POLICIES = BUCKET_POLICIES_KEY
ECR = "ecr/repository_policies"
GLOBAL_KEYS = (ACCOUNT_BLOCK, BUCKET_ACCESS, BUCKET_POLICIES)
BACKUP_TYPES = {
    EBS: ("ebs_snapshot", "SnapshotId"),
    RDS: ("rds_snapshot", "DBSnapshotIdentifier"),
    CLUSTERS: ("cluster_snapshot", "DBClusterSnapshotIdentifier"),
    AMIS: ("ami", "ImageId"),
}
REGIONAL_TYPES = BACKUP_TYPES | {
    ECR: ("ecr_repository", "RepositoryName"),
    ACCESS_POINTS: ("access_point", "Name"),
}
SOURCE_KEYS = (*GLOBAL_KEYS, *REGIONAL_TYPES)
_PUBLIC_GROUPS = (
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
)
_ORDER = {"public": 0, "unknown": 2, "not_public": 3, "settings_only": 4}


def _get(row, key):
    return row.get(key) if isinstance(row, Mapping) else None


def _data(view, ref):
    source = view.get(ref)
    if source and source[0].status is CollectionStatus.collected:
        return source[0].data
    return None


def _listing(view, ref, id_key):
    rows = _data(view, ref)
    if not isinstance(rows, (list, tuple)):
        return None
    result = {}
    for row in rows:
        ident = _get(row, id_key)
        if not isinstance(ident, str) or not ident or ident in result:
            return None
        result[ident] = row
    return result


def _acl(grants):
    if not isinstance(grants, (list, tuple)):
        return "unknown"
    unknown = False
    for grant in grants:
        grantee = _get(grant, "Grantee")
        kind = _get(grantee, "Type")
        uri = _get(grantee, "URI")
        if kind == "Group" and uri in _PUBLIC_GROUPS:
            return "yes"
        if (kind == "Group" and not isinstance(uri, str)) or kind not in (
            "Group",
            "CanonicalUser",
            "AmazonCustomerByEmail",
        ):
            unknown = True
    return "unknown" if unknown else "no"


def _policy(row, region):
    if _get(row, "region") != region or _get(row, "status") != "readable":
        return "unknown"
    policy = row.get("policy")
    if _get(policy, "status") == "verified absence":
        return "no"
    if _get(policy, "status") == "readable":
        return document_public(policy.get("Policy"))
    return "unknown"


def _path(grant, account, bucket, neutralizer):
    if any(settings and settings[neutralizer] for settings in (account, bucket)):
        return "no"
    if grant != "yes":
        return grant
    return "yes" if account is not None and bucket is not None else "unknown"


def _status(access):
    return {"yes": "public", "no": "not_public", "unknown": "unknown"}[access]


def _bucket(ident, region, row, policy_row, account, refs):
    policy = _policy(policy_row, region)
    acl = _acl(_get(row, "Grants"))
    block = block_settings(_get(row, "PublicAccessBlock"))
    website = _get(row, "Website")
    paths = (
        _path(policy, account, block, "RestrictPublicBuckets"),
        _path(acl, account, block, "IgnorePublicAcls"),
    )
    access = "yes" if "yes" in paths else "unknown" if "unknown" in paths else "no"
    return observation(
        "s3_bucket",
        region,
        "",
        refs,
        resource=ident,
        status=_status(access),
        policy=policy,
        acl=acl,
        policy_path=paths[0],
        acl_path=paths[1],
        account_block=account,
        public_access_block=block,
        website=website if type(website) is bool else None,
    )


def _regional(kind, region, ref, ident, row):
    values = {"resource": ident}
    if kind == "access_point":
        block = block_settings(row.get("PublicAccessBlock"))
        bucket = row.get("Bucket")
        origin = row.get("NetworkOrigin")
        values.update(
            status="settings_only"
            if block and isinstance(bucket, str) and origin in ("Internet", "VPC")
            else "unknown",
            bucket=bucket if isinstance(bucket, str) else None,
            network_origin=origin if origin in ("Internet", "VPC") else None,
            public_access_block=block,
        )
    elif kind == "ecr_repository":
        status = row.get("Status")
        access = (
            document_public(row.get("Document"))
            if status == "collected"
            else "no"
            if status == "not_found"
            else "unknown"
        )
        values["status"] = _status(access)
    else:
        shares = row.get("Shares")
        known = isinstance(shares, (list, tuple)) and all(
            value == "all" or is_account(value) for value in shares
        )
        values.update(
            status=("public" if "all" in shares else "not_public") if known else "unknown",
            accounts=tuple(sorted({value for value in shares if is_account(value)}))
            if known
            else None,
        )
    return observation(kind, region, "", (ref,), **values)


def _coverage(region, sources, view):
    refs = [(key, region) for key in sources if (key, region) in view]
    return observation(
        "coverage",
        region,
        "",
        refs,
        unknown=tuple(key for key, data in sources.items() if data is None),
    )


def _priority(row):
    values = row["values"]
    status = values["status"]
    priority = 1 if values.get("accounts") and status == "not_public" else _ORDER[status]
    return priority, row["kind"], row["region"], values["resource"]


def public_storage(view, *, regions=None, region_filter=None):
    if regions is not None:
        scope = set(regions)
    elif region_filter is not None:
        scope = {region_filter}
    else:
        scope = {region for _, region in view if region != "global"}
    if region_filter is not None:
        scope &= {region_filter}
    rows, coverage = [], []
    if region_filter is None or scope:
        account = block_settings(_data(view, (ACCOUNT_BLOCK, "global")))
        buckets = _listing(view, (BUCKET_ACCESS, "global"), "Name")
        policies = _listing(view, (BUCKET_POLICIES, "global"), "bucket")
        coverage.append(
            _coverage(
                "global", dict(zip(GLOBAL_KEYS, (account, buckets, policies), strict=True)), view
            )
        )
        for ident in sorted((buckets or {}).keys() | (policies or {}).keys()):
            row = (buckets or {}).get(ident)
            policy = (policies or {}).get(ident)
            region = _get(row, "Region") or _get(policy, "region")
            if not isinstance(region, str):
                if region_filter is not None:
                    continue
                region = "global"  # location unresolved; never combine unlocated settings
                row, policy = None, None
            elif region not in scope and (regions is not None or region_filter is not None):
                continue
            refs = [(key, "global") for key in GLOBAL_KEYS if (key, "global") in view]
            rows.append(_bucket(ident, region, row, policy, account, refs))
    for region in sorted(scope):
        sources = {}
        for key, (kind, id_key) in REGIONAL_TYPES.items():
            ref = key, region
            listing = sources[key] = _listing(view, ref, id_key)
            for ident, row in (listing or {}).items():
                rows.append(_regional(kind, region, ref, ident, row))
        coverage.append(_coverage(region, sources, view))
    rows.sort(key=_priority)
    counts = Counter(row["values"]["status"] for row in rows)
    counts.update(
        shared_accounts=sum(bool(row["values"].get("accounts")) for row in rows),
        websites=sum(row["values"].get("website") is True for row in rows),
        access_points=sum(row["kind"] == "access_point" for row in rows),
    )
    return dict(rows=rows, counts=dict(counts), coverage=coverage)
