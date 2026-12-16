"""Closed raw-archive projections for access, logging, container, organization and security reads.

Each projection keeps only what the collector named in the comment reads and builds evidence from:

- Whole items where the evidence keeps every item member (Access Analyzer, CloudWatch alarms and
  metric filters, Config recorder status, Security Hub standards, Identity Center instances,
  Inspector account status, Organizations policy summaries).
- Identifying fields only where the evidence keeps identifiers (Directory Service, ECR scan status
  and policy documents, GuardDuty detector settings).
- Derived values only where the evidence derives them (RDS event subscriptions keep the topic
  token or the external account, and a source count instead of source identifiers).

Request parameters are kept only when the evidence keys its records by them. Pagination tokens,
response metadata and free text the evidence does not read are never archived. Errors keep only
the classified error code.
"""

import hashlib
import re
from collections.abc import Mapping
from typing import Any

from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.network_path_archive import MalformedNetworkListing

ACCESS_ANALYZER = "access-analyzer"
CLOUDWATCH = "cloudwatch"
DIRECTORY_EVENT_TOPICS = "directory_event_topics"
ECR = "ecr"
ORGANIZATIONS = "organizations"
RDS_EVENT_SUBSCRIPTIONS = "rds_event_subscriptions"
SECURITY_SERVICES = "security-services"
SSO_ADMIN = "sso-admin"

# RDS event subscriptions: the evidence in collect/aws/rds_event_subscriptions.py.
_SNS_TOPIC = re.compile(r"arn:[a-z0-9-]+:sns:([a-z0-9-]+):(\d{12}):[^\s]+")
_CATEGORY = re.compile(r"[a-z-]{1,40}")
_SOURCE_TYPES = frozenset(
    (
        "db-instance",
        "db-cluster",
        "db-parameter-group",
        "db-security-group",
        "db-snapshot",
        "db-cluster-snapshot",
    )
)
_GUARDDUTY_DETECTOR_MEMBERS = (
    "CreatedAt",
    "FindingPublishingFrequency",
    "ServiceRole",
    "Status",
    "UpdatedAt",
    "DataSources",
    "Tags",
    "Features",
)


def _mapping(value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise MalformedNetworkListing
    return value


def _rows(response: Any, member: str) -> list[Mapping[str, Any]]:
    rows = _mapping(response).get(member) or []
    if not isinstance(rows, list) or not all(isinstance(row, Mapping) for row in rows):
        raise MalformedNetworkListing
    return rows


def _strict_rows(response: Any, member: str) -> list[Mapping[str, Any]]:
    # The evidence treats a missing member as malformed, unlike an empty list.
    if not isinstance(_mapping(response).get(member), list):
        raise MalformedNetworkListing
    return _rows(response, member)


def _whole(response: Any, member: str) -> dict[str, Any]:
    return {member: [dict(row) for row in _rows(response, member)]}


def _closed(row: Mapping[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    return {field: row[field] for field in fields if row.get(field) is not None}


def _identifiers(params: Any, *names: str) -> dict[str, str]:
    source = params if isinstance(params, Mapping) else {}
    return {name: source[name] for name in names if isinstance(source.get(name), str)}


def _topic_token(arn: str) -> str:
    # Must stay equal to rds_event_subscriptions.topic_token, the value the evidence keeps.
    return hashlib.sha256(arn.encode()).hexdigest()


def _subscription(row: Any, region: str, account_id: str | None) -> dict[str, Any]:
    if not isinstance(row, Mapping):
        raise MalformedNetworkListing
    arn = row.get("SnsTopicArn")
    match = _SNS_TOPIC.fullmatch(arn) if isinstance(arn, str) else None
    categories = row.get("EventCategoriesList") or []
    sources = row.get("SourceIdsList") or []
    if match is None or match.group(1) != region:
        raise MalformedNetworkListing
    if not isinstance(categories, list) or not isinstance(sources, list):
        raise MalformedNetworkListing
    kept = {key: row[key] for key in ("Status", "Enabled") if key in row}
    kept["EventCategoriesList"] = [
        category
        for category in categories
        if isinstance(category, str) and _CATEGORY.fullmatch(category)
    ]
    if row.get("SourceType") in _SOURCE_TYPES:
        kept["SourceType"] = row["SourceType"]
    kept["SourceIdsCount"] = len(sources)
    if match.group(2) == account_id:
        kept["TopicToken"] = _topic_token(arn)
    else:
        kept["TopicAccountId"] = match.group(2)
    return kept


def _organization_policy_summary(row: Any) -> dict[str, Any]:
    if not isinstance(row, Mapping) or not isinstance(row.get("Id"), str):
        raise MalformedNetworkListing
    return _closed(row, ("Id", "Name"))


def _ecr_image_params(params: Any) -> dict[str, Any]:
    kept = _identifiers(params, "repositoryName")
    image = params.get("imageId") if isinstance(params, Mapping) else None
    if isinstance(image, Mapping) and isinstance(image.get("imageDigest"), str):
        kept["imageId"] = {"imageDigest": image["imageDigest"]}
    return kept


def _ecr_scan_findings(response: Any) -> dict[str, Any]:
    page = _mapping(response)
    kept: dict[str, Any] = {}
    if page.get("imageScanStatus") is not None:
        kept["imageScanStatus"] = _closed(_mapping(page["imageScanStatus"]), ("status",))
    if page.get("imageScanFindings") is not None:
        findings = _mapping(page["imageScanFindings"])
        kept["imageScanFindings"] = _closed(findings, ("findingSeverityCounts",))
    return kept


def _project(key: tuple[str, str, str], params: Any, response: Any, region: str, account_id):
    """Return (kept params, kept response) for one successful, readable reply."""
    if key == (ACCESS_ANALYZER, "accessanalyzer", "ListAnalyzers"):
        return {}, _whole(response, "analyzers")
    if key == (CLOUDWATCH, "cloudwatch", "DescribeAlarms"):
        return {}, _whole(response, "MetricAlarms")
    if key == (CLOUDWATCH, "logs", "DescribeMetricFilters"):
        return _identifiers(params, "logGroupName"), _whole(response, "metricFilters")
    if key == (DIRECTORY_EVENT_TOPICS, "ds", "DescribeDirectories"):
        directories = []
        for row in _strict_rows(response, "DirectoryDescriptions"):
            if not isinstance(row.get("DirectoryId"), str):
                raise MalformedNetworkListing
            directories.append({"DirectoryId": row["DirectoryId"]})
        return {}, {"DirectoryDescriptions": directories}
    if key == (ECR, "ecr", "DescribeImageScanFindings"):
        return _ecr_image_params(params), _ecr_scan_findings(response)
    if key == (ECR, "ecr", "GetLifecyclePolicy"):
        document = _closed(_mapping(response), ("lifecyclePolicyText",))
        return _identifiers(params, "repositoryName"), document
    if key == (ECR, "ecr", "GetRepositoryPolicy"):
        document = _closed(_mapping(response), ("policyText",))
        return _identifiers(params, "repositoryName"), document
    if key == (ORGANIZATIONS, "organizations", "ListPoliciesForTarget"):
        policies = [_organization_policy_summary(row) for row in _rows(response, "Policies")]
        return _identifiers(params, "TargetId"), {"Policies": policies}
    if key == (ORGANIZATIONS, "organizations", "DescribePolicy"):
        policy = _mapping(_mapping(response).get("Policy"))
        return _identifiers(params, "PolicyId"), {
            "Policy": _closed(policy, ("Content", "PolicyName"))
        }
    if key == (RDS_EVENT_SUBSCRIPTIONS, "rds", "DescribeEventSubscriptions"):
        raw = _mapping(response).get("EventSubscriptionsList")
        if not isinstance(raw, list):
            raise MalformedNetworkListing
        rows = [_subscription(row, region, account_id) for row in raw]
        return {}, {"EventSubscriptionsList": rows}
    if key == (SECURITY_SERVICES, "config", "DescribeConfigurationRecorderStatus"):
        return {}, _whole(response, "ConfigurationRecordersStatus")
    if key == (SECURITY_SERVICES, "guardduty", "GetDetector"):
        detector = _mapping(response)
        kept = {name: detector[name] for name in _GUARDDUTY_DETECTOR_MEMBERS if name in detector}
        return _identifiers(params, "DetectorId"), kept
    if key == (SECURITY_SERVICES, "inspector2", "BatchGetAccountStatus"):
        return {}, _whole(response, "accounts")
    if key == (SECURITY_SERVICES, "securityhub", "GetEnabledStandards"):
        return {}, _whole(response, "StandardsSubscriptions")
    if key == (SSO_ADMIN, "sso-admin", "ListInstances"):
        return {}, _whole(response, "Instances")
    raise KeyError(key)


OPERATIONS = frozenset(
    {
        (ACCESS_ANALYZER, "accessanalyzer", "ListAnalyzers"),
        (CLOUDWATCH, "cloudwatch", "DescribeAlarms"),
        (CLOUDWATCH, "logs", "DescribeMetricFilters"),
        (DIRECTORY_EVENT_TOPICS, "ds", "DescribeDirectories"),
        (ECR, "ecr", "DescribeImageScanFindings"),
        (ECR, "ecr", "GetLifecyclePolicy"),
        (ECR, "ecr", "GetRepositoryPolicy"),
        (ORGANIZATIONS, "organizations", "DescribePolicy"),
        (ORGANIZATIONS, "organizations", "ListPoliciesForTarget"),
        (RDS_EVENT_SUBSCRIPTIONS, "rds", "DescribeEventSubscriptions"),
        (SECURITY_SERVICES, "config", "DescribeConfigurationRecorderStatus"),
        (SECURITY_SERVICES, "guardduty", "GetDetector"),
        (SECURITY_SERVICES, "inspector2", "BatchGetAccountStatus"),
        (SECURITY_SERVICES, "securityhub", "GetEnabledStandards"),
        (SSO_ADMIN, "sso-admin", "ListInstances"),
    }
)


def project_archive(
    collector, service, operation, *, params, response, error, http_status, region, account_id
):
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return {}, None, {"code": aws_error_code(code)}, "error"
    try:
        kept_params, kept = _project(
            (collector, service, operation), params, response, region, account_id
        )
    except MalformedNetworkListing:
        return {}, None, None, "partial"
    return kept_params, kept, None, "success"
