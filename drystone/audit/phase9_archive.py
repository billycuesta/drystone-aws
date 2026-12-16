"""Closed raw archive projections for the phase 9 reads (ticket 13).

Each phase 9 response is archived as the fields its evidence keeps, with foreign
identifiers reduced to classes: no foreign account id, foreign bucket, topic or log
group name, IP address, finding title or resource id is written under raw/. A subscriber
endpoint is written only as its minimised destination (see `subscription_destination`),
the same value the evidence keeps; the raw endpoint, owner and subscription ARN never
are. A failed read keeps the AWS error code only. A page that cannot be projected is
archived as partial, with no response.

Ownership uses the account id of the run. Without it, no name is classed as own and
no InAccount flag is written, so nothing is claimed that the run could not check.
"""

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from drystone.audit.data_access_archive import aws_error_code

TOPICS = "topic_subscriptions"
TRAILS = "cloudtrail"
FLOW_LOGS = "flow_logs"
ELBV2 = "elbv2_logging"
ELB = "elb_logging"
CLOUDFRONT = "cloudfront_logging"
WAF = "waf_logging"
WAF_CLOUDFRONT = "cloudfront_waf_logging"
API = "api_stage_logging"
BUCKETS = "bucket_logging"
FUNCTIONS = "function_logging"
DETECTION = "detection_findings"
PENDING = "PendingConfirmation"
BUCKET_LIST = (BUCKETS, "s3", "ListBuckets")
ORGANIZATIONS = "organizations"
TRAIL_BUCKET_LIST = (TRAILS, "s3", "ListBuckets")

_PROTOCOLS = frozenset(
    {"application", "email", "email-json", "firehose", "http", "https", "lambda", "sms", "sqs"}
)
_TRAIL_FLAGS = (
    "IsMultiRegionTrail",
    "IsOrganizationTrail",
    "LogFileValidationEnabled",
    "IncludeGlobalServiceEvents",
)
_READ_WRITE = ("ReadOnly", "WriteOnly", "All")
_FLOW_DESTINATIONS = ("cloud-watch-logs", "s3", "kinesis-data-firehose")
_FLOW_TRAFFIC = ("ACCEPT", "REJECT", "ALL")
_FLOW_STATUS = ("ACTIVE", "INACTIVE")
_FLOW_DELIVERY = ("SUCCESS", "FAILED")
_RESOURCE_KINDS = ("vpc", "subnet", "eni")
_LB_TYPES = ("application", "network", "gateway")
_LB_ATTRIBUTES = ("access_logs.s3.enabled", "connection_logs.s3.enabled")
_LOG_FORMATS = ("Text", "JSON")
_LOG_SERVICES = ("logs", "s3", "firehose")
_API_PROTOCOLS = ("HTTP", "WEBSOCKET")
_DETECTOR_STATUS = ("ENABLED", "DISABLED")
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
_WORKFLOWS = ("NEW", "NOTIFIED", "RESOLVED", "SUPPRESSED")
_TYPE_CLASSES = (
    "Software and Configuration Checks",
    "TTPs",
    "Effects",
    "Unusual Behaviors",
    "Sensitive Data Identifications",
)
_COMPLIANCE = ("COMPLIANT", "NON_COMPLIANT", "INSUFFICIENT_DATA", "NOT_APPLICABLE")
_DELIVERY = ("SUCCESS", "FAILURE", "NOT_APPLICABLE", "PENDING")
_OWN_LOG_GROUP = re.compile(r"[A-Za-z0-9._/#-]{1,512}")
_FEATURE_SETS = ("ALL", "CONSOLIDATED_BILLING")
_POLICY_TYPES = (
    "SERVICE_CONTROL_POLICY",
    "TAG_POLICY",
    "BACKUP_POLICY",
    "AISERVICES_OPT_OUT_POLICY",
    "CHATBOT_POLICY",
    "DECLARATIVE_POLICY_EC2",
)
_POLICY_STATUS = ("ENABLED", "PENDING_ENABLE", "PENDING_DISABLE")
_SEVERITY_KEY = re.compile(r"[0-9]{1,2}(?:\.[0-9]{1,2})?")
_EMAIL_ADDRESS = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+")
_PHONE = re.compile(r"\+?[0-9][0-9 ()./-]{4,30}")
_PHONE_DIGITS = (5, 15)
_HOST = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
)
_ENDPOINT_ARN = re.compile(
    r"arn:[a-z0-9-]{1,20}:(lambda|sqs|firehose):[a-z0-9-]{0,20}:[0-9]{0,12}:[A-Za-z0-9_./:-]{1,256}"
)
_ENDPOINT_MAX = 2048


class Malformed(ValueError):
    """The response cannot be projected into a complete closed record."""


def _closed(value: Any, allowed: tuple[str, ...], fallback: Any = None) -> Any:
    return value if isinstance(value, str) and value in allowed else fallback


def _map(value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise Malformed("not a mapping")
    return value


def _rows(page: Any, member: str) -> list[Mapping[str, Any]]:
    items = _map(page).get(member) or []
    if not isinstance(items, (list, tuple)) or not all(isinstance(i, Mapping) for i in items):
        raise Malformed(member)
    return list(items)


def _maps(value: Any) -> list[Mapping[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)) or not all(isinstance(i, Mapping) for i in value):
        raise Malformed("not a list of mappings")
    return list(value)


def _text(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise Malformed("missing identity")
    return value


def _label(value: Any) -> str:
    return value if isinstance(value, str) else "other"


def _count(value: Any) -> int:
    return len(value) if isinstance(value, (list, tuple)) else 0


def _own(arn: str, account: str | None) -> bool:
    parts = arn.split(":")
    return account is not None and len(parts) >= 6 and parts[4] == account


def _trail_name(arn: str) -> str:
    return arn.rsplit("/", 1)[-1]


def _trail_ref(arn: str, account: str | None) -> dict[str, str]:
    return {"TrailARN": arn} if _own(arn, account) else {"TrailName": _trail_name(arn)}


def _destination(arn: Any, account: str | None) -> dict[str, Any] | None:
    """Service class and in-account flag; the ARN and any name in it are never kept."""
    if not isinstance(arn, str):
        return None
    parts = arn.split(":")
    if len(parts) < 5 or parts[0] != "arn":
        return None
    row: dict[str, Any] = {"Service": _closed(parts[2], _LOG_SERVICES, "other")}
    if account is not None and len(parts) >= 6 and parts[4]:
        row["InAccount"] = parts[4] == account
    return row


def _own_log_group(arn: Any, account: str | None) -> str | None:
    if not isinstance(arn, str) or account is None:
        return None
    parts = arn.split(":")
    if len(parts) < 7 or parts[0] != "arn" or parts[2] != "logs" or parts[4] != account:
        return None
    if parts[5] != "log-group" or _OWN_LOG_GROUP.fullmatch(parts[6]) is None:
        return None
    return parts[6]


def _stage(row: Mapping[str, Any], name: str, settings: str, dest: str, account: Any) -> dict:
    out: dict[str, Any] = {name: _text(row.get(name))}
    if isinstance(found := row.get(settings), Mapping):
        target = _destination(found.get(dest), account)
        out[settings] = {"Destination": target} if target is not None else {}
    return out


def _topics(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    return {"Topics": [{"TopicArn": _text(row.get("TopicArn"))} for row in _rows(page, "Topics")]}


def subscription_destination(protocol: str, endpoint: Any) -> str | None:
    """Minimised destination of one subscription, chosen by its closed protocol.

    email and email-json keep the address; sms keeps only `***` and the last four digits;
    http and https keep only the host name; lambda, sqs and firehose keep the endpoint ARN.
    Any other protocol, a non-string endpoint or a value that does not parse keeps None.
    """
    if not isinstance(endpoint, str) or len(endpoint) > _ENDPOINT_MAX:
        return None
    if protocol in ("email", "email-json"):
        return endpoint if _EMAIL_ADDRESS.fullmatch(endpoint) else None
    if protocol == "sms":
        return _masked_phone(endpoint)
    if protocol in ("http", "https"):
        return _web_host(endpoint, protocol)
    if protocol in ("lambda", "sqs", "firehose"):
        match = _ENDPOINT_ARN.fullmatch(endpoint)
        return endpoint if match and match.group(1) == protocol else None
    return None


def _masked_phone(value: str) -> str | None:
    if _PHONE.fullmatch(value) is None:
        return None
    digits = re.sub(r"[^0-9]", "", value)
    if not _PHONE_DIGITS[0] <= len(digits) <= _PHONE_DIGITS[1]:
        return None
    return f"***{digits[-4:]}"


def _web_host(value: str, protocol: str) -> str | None:
    """Host name only; an IP literal, a port, a path, a query and user information are dropped."""
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises ValueError on a malformed port
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme != protocol or not host or len(host) > 253:
        return None
    if _HOST.fullmatch(host) is None or not any(c.isalpha() for c in host.rsplit(".", 1)[-1]):
        return None
    return host


def _subscriptions(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    out = []
    for row in _rows(page, "Subscriptions"):
        arn = row.get("SubscriptionArn")
        if arn == PENDING:
            state = "pending"
        elif isinstance(arn, str) and arn.startswith("arn:"):
            state = "confirmed"
        else:
            state = "unknown"
        protocol = _closed(row.get("Protocol"), tuple(_PROTOCOLS), "other")
        out.append(
            {
                "Protocol": protocol,
                "State": state,
                "Destination": subscription_destination(protocol, row.get("Endpoint")),
            }
        )
    return {"Subscriptions": out}


def _trails(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    out = []
    for trail in _rows(page, "trailList"):
        row: dict[str, Any] = _trail_ref(_text(trail.get("TrailARN")), account)
        if isinstance(home := trail.get("HomeRegion"), str):
            row["HomeRegion"] = home
        for field in _TRAIL_FLAGS:
            if isinstance(value := trail.get(field), bool):
                row[field] = value
        if isinstance(key := trail.get("KmsKeyId"), str):
            row["KmsEncrypted"] = key != ""
            parts = key.split(":")
            if key and len(parts) >= 6 and parts[0] == "arn" and account is not None:
                row["KmsKeyInAccount"] = parts[4] == account
        out.append(row)
    return {"trailList": out}


def _trail_status(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    value = _map(page).get("IsLogging")
    return {"IsLogging": value} if isinstance(value, bool) else {}


def _selectors(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    basic = []
    for selector in _maps(_map(page).get("EventSelectors")):
        row: dict[str, Any] = {}
        if (rw := _closed(selector.get("ReadWriteType"), _READ_WRITE)) is not None:
            row["ReadWriteType"] = rw
        if isinstance(manage := selector.get("IncludeManagementEvents"), bool):
            row["IncludeManagementEvents"] = manage
        sources = selector.get("ExcludeManagementEventSources")
        if isinstance(sources, (list, tuple)) and all(isinstance(s, str) for s in sources):
            row["ExcludeManagementEventSources"] = list(sources)
        row["DataResources"] = [
            {"Type": _label(resource.get("Type")), "ValueCount": _count(resource.get("Values"))}
            for resource in _maps(selector.get("DataResources"))
        ]
        basic.append(row)
    advanced = [
        {
            "FieldSelectors": [
                {"Field": _label(field.get("Field")), "ValueCount": _count(field.get("Equals"))}
                for field in _maps(selector.get("FieldSelectors"))
            ]
        }
        for selector in _maps(_map(page).get("AdvancedEventSelectors"))
    ]
    return {"EventSelectors": basic, "AdvancedEventSelectors": advanced}


def _flow_logs(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    out = []
    for row in _rows(page, "FlowLogs"):
        item: dict[str, Any] = {"FlowLogId": _text(row.get("FlowLogId"))}
        resource = row.get("ResourceId")
        kind = resource.split("-", 1)[0] if isinstance(resource, str) else None
        if kind in _RESOURCE_KINDS:
            item["ResourceKind"] = kind
        if (dest := _closed(row.get("LogDestinationType"), _FLOW_DESTINATIONS)) is not None:
            item["LogDestinationType"] = dest
        if (traffic := _closed(row.get("TrafficType"), _FLOW_TRAFFIC)) is not None:
            item["TrafficType"] = traffic
        if (status := _closed(row.get("FlowLogStatus"), _FLOW_STATUS)) is not None:
            item["FlowLogStatus"] = status
        if (deliver := _closed(row.get("DeliverLogsStatus"), _FLOW_DELIVERY)) is not None:
            item["DeliverLogsStatus"] = deliver
        if type(interval := row.get("MaxAggregationInterval")) is int:
            item["MaxAggregationInterval"] = interval
        if (found := _destination(row.get("LogDestination"), account)) is not None:
            item["Destination"] = found
        if (group := _own_log_group(row.get("LogDestination"), account)) is not None:
            item["LogGroupName"] = group
        out.append(item)
    return {"FlowLogs": out}


def _lbs(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    out = []
    for lb in _rows(page, "LoadBalancers"):
        item: dict[str, Any] = {"LoadBalancerArn": _text(lb.get("LoadBalancerArn"))}
        if (kind := _closed(lb.get("Type"), _LB_TYPES)) is not None:
            item["Type"] = kind
        out.append(item)
    return {"LoadBalancers": out}


def _lb_attributes(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    out = [
        {"Key": row["Key"], "Value": row.get("Value")}
        for row in _rows(page, "Attributes")
        if row.get("Key") in _LB_ATTRIBUTES and row.get("Value") in ("true", "false")
    ]
    return {"Attributes": out}


def _classic_lbs(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    rows = _rows(page, "LoadBalancerDescriptions")
    return {
        "LoadBalancerDescriptions": [
            {"LoadBalancerName": _text(r.get("LoadBalancerName"))} for r in rows
        ]
    }


def _classic_attributes(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    attributes = _map(page).get("LoadBalancerAttributes")
    access = attributes.get("AccessLog") if isinstance(attributes, Mapping) else None
    if isinstance(access, Mapping) and isinstance(enabled := access.get("Enabled"), bool):
        return {"LoadBalancerAttributes": {"AccessLog": {"Enabled": enabled}}}
    return {"LoadBalancerAttributes": {}}


def _distributions(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    listing = _map(_map(page).get("DistributionList"))
    items = [{"Id": _text(row.get("Id"))} for row in _rows(listing, "Items")]
    return {"DistributionList": {"Items": items, "IsTruncated": listing.get("IsTruncated") is True}}


def _distribution_config(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    config = _map(page).get("DistributionConfig")
    logging = config.get("Logging") if isinstance(config, Mapping) else None
    if isinstance(logging, Mapping) and isinstance(enabled := logging.get("Enabled"), bool):
        return {"DistributionConfig": {"Logging": {"Enabled": enabled}}}
    return {"DistributionConfig": {}}


def _waf(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    out = []
    for config in _rows(page, "LoggingConfigurations"):
        destinations = config.get("LogDestinationConfigs") or []
        if not isinstance(destinations, (list, tuple)):
            raise Malformed("destinations")
        found = [_destination(arn, account) for arn in destinations]
        out.append(
            {
                "ResourceArn": _text(config.get("ResourceArn")),
                "LogDestinationConfigs": [row for row in found if row is not None],
            }
        )
    return {"LoggingConfigurations": out}


def _rest_apis(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    return {"items": [{"id": _text(row.get("id"))} for row in _rows(page, "items")]}


def _rest_stages(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    stages = [
        _stage(r, "stageName", "accessLogSettings", "destinationArn", account)
        for r in _rows(page, "item")
    ]
    return {"item": stages}


def _http_apis(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    out = []
    for row in _rows(page, "Items"):
        item: dict[str, Any] = {"ApiId": _text(row.get("ApiId"))}
        if (protocol := _closed(row.get("ProtocolType"), _API_PROTOCOLS)) is not None:
            item["ProtocolType"] = protocol
        out.append(item)
    return {"Items": out}


def _http_stages(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    stages = [
        _stage(r, "StageName", "AccessLogSettings", "DestinationArn", account)
        for r in _rows(page, "Items")
    ]
    return {"Items": stages}


def _buckets(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    return {"Buckets": [{"Name": _text(row.get("Name"))} for row in _rows(page, "Buckets")]}


def _bucket_location(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    location = _map(page).get("LocationConstraint")
    return {"LocationConstraint": location} if isinstance(location, str) and location else {}


def _bucket_logging(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    logging = _map(page).get("LoggingEnabled")
    if not isinstance(logging, Mapping):
        return {}
    target = logging.get("TargetBucket")
    if not isinstance(target, str):
        return {"LoggingEnabled": {}}
    return {"LoggingEnabled": {"TargetInAccount": target in archive.owned_buckets}}


def _functions(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    out = []
    for fn in _rows(page, "Functions"):
        name = _text(fn.get("FunctionName"))
        item: dict[str, Any] = {"FunctionName": name}
        logging = fn.get("LoggingConfig")
        if isinstance(logging, Mapping):
            config: dict[str, Any] = {}
            if (fmt := _closed(logging.get("LogFormat"), _LOG_FORMATS)) is not None:
                config["LogFormat"] = fmt
            if isinstance(group := logging.get("LogGroup"), str):
                config["DefaultLogGroup"] = group == f"/aws/lambda/{name}"
            item["LoggingConfig"] = config
        out.append(item)
    return {"Functions": out}


def _detectors(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    ids = _map(page).get("DetectorIds") or []
    if not isinstance(ids, (list, tuple)):
        raise Malformed("detector ids")
    return {"DetectorIds": [_text(value) for value in ids]}


def _detector(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    status = _closed(_map(page).get("Status"), _DETECTOR_STATUS)
    return {"Status": status} if status is not None else {}


def _guard_stats(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    stats = _map(page).get("FindingStatistics") or {}
    counts = _map(_map(stats).get("CountBySeverity") or {})
    kept: dict[str, int] = {}
    for key, count in counts.items():
        if not isinstance(key, str) or _SEVERITY_KEY.fullmatch(key) is None:
            raise Malformed("severity key")
        if type(count) is not int or count < 0:
            raise Malformed("severity count")
        kept[key] = count
    return {"FindingStatistics": {"CountBySeverity": kept}}


def _findings(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    out = []
    for finding in _rows(page, "Findings"):
        severity, workflow, types = (
            finding.get("Severity"),
            finding.get("Workflow"),
            finding.get("Types"),
        )
        head = None
        if isinstance(types, (list, tuple)) and types and isinstance(types[0], str):
            head = types[0].split("/", 1)[0]
        item: dict[str, Any] = {
            "Severity": {
                "Label": _closed(
                    severity.get("Label") if isinstance(severity, Mapping) else None,
                    _SEVERITIES,
                    "UNKNOWN",
                )
            },
            "Workflow": {
                "Status": _closed(
                    workflow.get("Status") if isinstance(workflow, Mapping) else None,
                    _WORKFLOWS,
                    "UNKNOWN",
                )
            },
            "Types": [_closed(head, _TYPE_CLASSES, "Other")],
        }
        if isinstance(created := finding.get("CreatedAt"), str):
            item["CreatedAt"] = created
        out.append(item)
    return {"Findings": out}


def _compliance(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    out = []
    for row in _rows(page, "ComplianceByConfigRules"):
        compliance = row.get("Compliance")
        kind = compliance.get("ComplianceType") if isinstance(compliance, Mapping) else None
        out.append({"Compliance": {"ComplianceType": _closed(kind, _COMPLIANCE, "OTHER")}})
    return {"ComplianceByConfigRules": out}


def _channels(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    out = []
    for row in _rows(page, "DeliveryChannels"):
        bucket = row.get("s3BucketName")
        out.append({"HasBucket": isinstance(bucket, str) and bool(bucket)})
    return {"DeliveryChannels": out}


def _channel_status(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    out = []
    for row in _rows(page, "DeliveryChannelsStatus"):
        info = row.get("configSnapshotDeliveryInfo")
        last = info.get("lastStatus") if isinstance(info, Mapping) else None
        out.append(
            {"configSnapshotDeliveryInfo": {"lastStatus": _closed(last, _DELIVERY, "UNKNOWN")}}
        )
    return {"DeliveryChannelsStatus": out}


def _aggregators(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    out = []
    for row in _rows(page, "ConfigurationAggregators"):
        sources = row.get("AccountAggregationSources")
        rows = sources if isinstance(sources, list) else []
        all_regions = any(
            isinstance(source, Mapping) and source.get("AllAwsRegions") is True for source in rows
        )
        out.append(
            {
                "AllAwsRegions": all_regions,
                "Organization": isinstance(row.get("OrganizationAggregationSource"), Mapping),
            }
        )
    return {"ConfigurationAggregators": out}


def _trail_buckets(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    names = []
    for row in _rows(page, "Buckets"):
        names.append({"Name": _text(row.get("Name"))})
    return {"Buckets": names}


def _organization(page: Any, account: Any, archive: "Phase9Archive") -> dict[str, Any]:
    """Closed fields only: the management account email and ARN are never saved."""
    org = _map(page).get("Organization")
    if not isinstance(org, Mapping):
        raise Malformed("organization")
    out: dict[str, Any] = {}
    for field in ("Id", "Arn", "MasterAccountId"):
        if isinstance(value := org.get(field), str):
            out[field] = value
    if (feature := _closed(org.get("FeatureSet"), _FEATURE_SETS)) is not None:
        out["FeatureSet"] = feature
    out["AvailablePolicyTypes"] = [
        {
            "Type": _closed(row.get("Type"), _POLICY_TYPES, "OTHER"),
            "Status": _closed(row.get("Status"), _POLICY_STATUS, "OTHER"),
        }
        for row in _maps(org.get("AvailablePolicyTypes"))
    ]
    return {"Organization": out}


_PROJECTORS = {
    (ORGANIZATIONS, "organizations", "DescribeOrganization"): _organization,
    TRAIL_BUCKET_LIST: _trail_buckets,
    (TOPICS, "sns", "ListTopics"): _topics,
    (TOPICS, "sns", "ListSubscriptionsByTopic"): _subscriptions,
    (TRAILS, "cloudtrail", "DescribeTrails"): _trails,
    (TRAILS, "cloudtrail", "GetTrailStatus"): _trail_status,
    (TRAILS, "cloudtrail", "GetEventSelectors"): _selectors,
    (FLOW_LOGS, "ec2", "DescribeFlowLogs"): _flow_logs,
    (ELBV2, "elbv2", "DescribeLoadBalancers"): _lbs,
    (ELBV2, "elbv2", "DescribeLoadBalancerAttributes"): _lb_attributes,
    (ELB, "elb", "DescribeLoadBalancers"): _classic_lbs,
    (ELB, "elb", "DescribeLoadBalancerAttributes"): _classic_attributes,
    (CLOUDFRONT, "cloudfront", "ListDistributions"): _distributions,
    (CLOUDFRONT, "cloudfront", "GetDistributionConfig"): _distribution_config,
    (WAF, "wafv2", "ListLoggingConfigurations"): _waf,
    (WAF_CLOUDFRONT, "wafv2", "ListLoggingConfigurations"): _waf,
    (API, "apigateway", "GetRestApis"): _rest_apis,
    (API, "apigateway", "GetStages"): _rest_stages,
    (API, "apigatewayv2", "GetApis"): _http_apis,
    (API, "apigatewayv2", "GetStages"): _http_stages,
    BUCKET_LIST: _buckets,
    (BUCKETS, "s3", "GetBucketLocation"): _bucket_location,
    (BUCKETS, "s3", "GetBucketLogging"): _bucket_logging,
    (FUNCTIONS, "lambda", "ListFunctions"): _functions,
    (DETECTION, "guardduty", "ListDetectors"): _detectors,
    (DETECTION, "guardduty", "GetDetector"): _detector,
    (DETECTION, "guardduty", "GetFindingsStatistics"): _guard_stats,
    (DETECTION, "securityhub", "GetFindings"): _findings,
    (DETECTION, "config", "DescribeComplianceByConfigRule"): _compliance,
    (DETECTION, "config", "DescribeDeliveryChannels"): _channels,
    (DETECTION, "config", "DescribeDeliveryChannelStatus"): _channel_status,
    (DETECTION, "config", "DescribeConfigurationAggregators"): _aggregators,
}
OPERATIONS = frozenset(_PROJECTORS)

# Request parameters kept per read; every other parameter (tokens, free text) is dropped.
_KEPT_PARAMS = {
    (TOPICS, "sns", "ListSubscriptionsByTopic"): ("TopicArn",),
    (TRAILS, "cloudtrail", "DescribeTrails"): ("includeShadowTrails",),
    (ELBV2, "elbv2", "DescribeLoadBalancerAttributes"): ("LoadBalancerArn",),
    (ELB, "elb", "DescribeLoadBalancerAttributes"): ("LoadBalancerName",),
    (CLOUDFRONT, "cloudfront", "GetDistributionConfig"): ("Id",),
    (WAF, "wafv2", "ListLoggingConfigurations"): ("Scope",),
    (WAF_CLOUDFRONT, "wafv2", "ListLoggingConfigurations"): ("Scope",),
    (API, "apigateway", "GetStages"): ("restApiId",),
    (API, "apigatewayv2", "GetStages"): ("ApiId",),
    (BUCKETS, "s3", "GetBucketLocation"): ("Bucket", "ExpectedBucketOwner"),
    (BUCKETS, "s3", "GetBucketLogging"): ("Bucket", "ExpectedBucketOwner"),
    (DETECTION, "guardduty", "GetDetector"): ("DetectorId",),
    (DETECTION, "guardduty", "GetFindingsStatistics"): ("DetectorId",),
    (DETECTION, "securityhub", "GetFindings"): ("MaxResults",),
}
_TRAIL_PARAM = {"GetTrailStatus": "Name", "GetEventSelectors": "TrailName"}


def _params(key: tuple[str, str, str], params: Any, account: str | None) -> dict[str, Any]:
    source = params if isinstance(params, Mapping) else {}
    if key[2] in _TRAIL_PARAM:
        arn = source.get(_TRAIL_PARAM[key[2]])
        if not isinstance(arn, str) or not arn:
            return {}
        return {_TRAIL_PARAM[key[2]]: arn if _own(arn, account) else _trail_name(arn)}
    return {
        name: source[name]
        for name in _KEPT_PARAMS.get(key, ())
        if isinstance(source.get(name), (str, int, bool))
    }


class Phase9Archive:
    """Projects phase 9 reads for one snapshot run; remembers the run's own bucket names."""

    def __init__(self) -> None:
        self.owned_buckets: set[str] = set()

    def project(
        self,
        collector: str,
        service: str,
        operation: str,
        *,
        params: Any,
        response: Any,
        error: Any,
        http_status: Any,
        account_id: str | None,
    ) -> tuple[dict[str, Any], Any, Any, str]:
        key = (collector, service, operation)
        kept = _params(key, params, account_id)
        inline = response.get("Error") if isinstance(response, Mapping) else None
        if (
            error is not None
            or (type(http_status) is int and http_status >= 400)
            or inline is not None
        ):
            code = (error or {}).get("code")
            if code is None and isinstance(inline, Mapping):
                code = inline.get("Code")
            return kept, None, {"code": aws_error_code(code)}, "error"
        try:
            projected = _PROJECTORS[key](response, account_id, self)
        except Malformed:
            return kept, None, None, "partial"
        if key == BUCKET_LIST:
            self.owned_buckets = {row["Name"] for row in projected["Buckets"]}
        return kept, projected, None, "success"
