"""Items 9.8, 9.9 and 9.12: alert chains per event family and notification reach.

Reads only the saved metric filters, metric alarms and topic subscriptions of phase 9.
Subscriptions are counts by state, each with the minimised destination the collector
saved (email address, masked phone number, web host name or endpoint ARN). Owners,
subscription ARNs and foreign names are never kept. A chain has four links, each judged from
its own evidence: the filter pattern names a family event (pattern), an enabled alarm
exists on the filter's metric (alarm),
the alarm has a notification action (action), and that topic has a confirmed
subscription (subscription). A family is covered only by a chain whose pattern, alarm
and action hold. Any missing, failed or malformed source is a declared limit, never a
clean result, and suppresses the proposals for that account.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from drystone.facts.data_store_inventory import confirmed_region_scope, enabled_region_coverage
from drystone.project.snapshots import RegionalCaptureEvidence

ITEM_ALARMS = "9.8"
ITEM_TOPICS = "9.9"
ITEM_LEAD = "9.12"
FILTERS = "cloudwatch/metric_filters"
ALARMS = "cloudwatch/metric_alarms"
TOPICS = "sns/topic_subscriptions"
CHAIN_KEYS = (FILTERS, ALARMS, TOPICS)
READABLE = ("collected", "collected_empty")
CATEGORY = "alert_chain_gap"
# Event names per family, matched as whole words in a filter pattern. "Root" is the
# userIdentity type of root use, which the root-use check reads from the same pattern.
FAMILY_EVENTS: dict[str, tuple[str, ...]] = {
    "access": (
        "ConsoleLogin",
        "AssumeRole",
        "AssumeRoleWithSAML",
        "AssumeRoleWithWebIdentity",
        "GetFederationToken",
        "GetSessionToken",
        "Root",
    ),
    "identity": (
        "CreateUser",
        "DeleteUser",
        "CreateAccessKey",
        "CreateLoginProfile",
        "UpdateLoginProfile",
        "AttachUserPolicy",
        "AttachRolePolicy",
        "AttachGroupPolicy",
        "PutUserPolicy",
        "PutRolePolicy",
        "PutGroupPolicy",
        "CreatePolicyVersion",
        "DeactivateMFADevice",
        "UpdateAssumeRolePolicy",
    ),
    "log_tampering": (
        "CreateTrail",
        "StartLogging",
        "PutConfigurationRecorder",
        "StopLogging",
        "DeleteTrail",
        "UpdateTrail",
        "PutEventSelectors",
        "DeleteFlowLogs",
        "DeleteLogGroup",
        "DeleteLogStream",
        "DeleteDetector",
        "DisableSecurityHub",
        "StopConfigurationRecorder",
        "DeleteConfigurationRecorder",
        "DeleteDeliveryChannel",
    ),
    "keys": (
        "Decrypt",
        "GenerateDataKey",
        "DisableKey",
        "ScheduleKeyDeletion",
        "PutKeyPolicy",
        "CreateGrant",
        "RevokeGrant",
    ),
    "data": ("GetObject", "PutObject", "DeleteObject", "GetItem", "PutItem", "DeleteItem"),
    "network": (
        "AuthorizeSecurityGroupIngress",
        "AuthorizeSecurityGroupEgress",
        "RevokeSecurityGroupIngress",
        "RevokeSecurityGroupEgress",
        "CreateSecurityGroup",
        "DeleteSecurityGroup",
        "CreateNetworkAclEntry",
        "ReplaceNetworkAclEntry",
        "DeleteNetworkAclEntry",
        "CreateRoute",
        "ReplaceRoute",
        "DeleteRoute",
        "CreateInternetGateway",
        "CreateNatGateway",
        "CreateVpc",
        "DeleteVpc",
        "ModifyVpcAttribute",
        "CreateVpcPeeringConnection",
        "DeleteVpcPeeringConnection",
        "AcceptVpcPeeringConnection",
        "RejectVpcPeeringConnection",
        "CreateRouteTable",
        "DeleteRouteTable",
        "ReplaceRouteTableAssociation",
        "DisassociateRouteTable",
        "AttachInternetGateway",
        "DetachInternetGateway",
        "DeleteInternetGateway",
        "CreateCustomerGateway",
        "DeleteCustomerGateway",
    ),
    "organization": (
        "CreateOrganization",
        "DeleteOrganization",
        "LeaveOrganization",
        "InviteAccountToOrganization",
        "RemoveAccountFromOrganization",
        "AcceptHandshake",
        "DeclineHandshake",
        "CreateOrganizationalUnit",
        "DeleteOrganizationalUnit",
        "MoveAccount",
        "AttachPolicy",
        "DetachPolicy",
        "CreatePolicy",
        "DeletePolicy",
        "UpdatePolicy",
        "EnablePolicyType",
        "DisablePolicyType",
    ),
    "storage_policy": (
        "PutBucketPolicy",
        "DeleteBucketPolicy",
        "PutBucketAcl",
        "PutBucketPublicAccessBlock",
        "DeleteBucketPublicAccessBlock",
        "PutBucketCors",
        "DeleteBucketCors",
        "PutBucketLifecycle",
        "DeleteBucketLifecycle",
        "PutBucketReplication",
        "DeleteBucketReplication",
    ),
    "unauthorized_calls": ("UnauthorizedOperation", "AccessDenied"),
    "console_without_mfa": ("ConsoleLogin", "MFAUsed"),
}
FAMILIES = tuple(FAMILY_EVENTS)
_PATTERNS = {
    family: re.compile(r"(?<![A-Za-z])(?:" + "|".join(events) + r")(?![A-Za-z])")
    for family, events in FAMILY_EVENTS.items()
}
_ROOT = re.compile(r"(?<![A-Za-z])Root(?![A-Za-z])")
# CloudTrail events that change the trail itself: the only names that count as logging changes.
_TRAIL = re.compile(
    r"(?<![A-Za-z])(?:StopLogging|DeleteTrail|UpdateTrail|PutEventSelectors)(?![A-Za-z])"
)
_NEGATION = re.compile(r"(?:!=|!|\bNOT)$")
PROPOSED_TARGETS = ("root_use", "logging_changes")
# Actions that cover a family when the alarm is active. "non_sns" is no notification and
# is judged as missing. "outside" (a foreign SNS topic) may be the notifier: a limit.
COVERING_ACTIONS = ("topic", "mixed", "outside")
OUTSIDE_ACTIONS = ("outside",)


@dataclass(frozen=True)
class Chain:
    region: str
    family: str
    alarm: str  # active | inactive | missing
    action: str  # topic | mixed | outside | non_sns | none
    confirmed: int
    pending: int
    listed: bool
    topic_arns: tuple[str, ...]
    root: bool
    trail: bool
    covered: bool
    reaches_confirmed: bool
    sources: dict[str, RegionalCaptureEvidence] = field(default_factory=dict)
    events: tuple[str, ...] = ()  # positively named events in this filter, not every family event

    @property
    def unverifiable(self) -> bool:
        """A declared limit, never clean: metric math, dimensions or a foreign SNS topic."""
        return self.alarm == "unverified" or self.action in OUTSIDE_ACTIONS


@dataclass(frozen=True)
class Topic:
    region: str
    arn: str
    name: str
    confirmed: int
    pending: int
    links: int
    source: RegionalCaptureEvidence | None
    # (protocol, state, destination) per subscription; destination None when not kept.
    destinations: tuple[tuple[str, str, str | None], ...] = ()


@dataclass(frozen=True)
class Review:
    scope_status: str
    regions: tuple[str, ...]
    chains: tuple[Chain, ...]
    matching: dict[tuple[str, str], int]
    topics: tuple[Topic, ...]
    outside: dict[str, int]
    limits: tuple[tuple[str, str, str], ...]
    sources: dict[tuple[str, str], RegionalCaptureEvidence]
    ready: bool
    out_of_scope: tuple[str, ...] = ()


def _is_sequence(value: Any) -> bool:
    """Saved lists come back as tuples of read-only mappings; both are sequences."""
    return isinstance(value, (list, tuple))


def _names(pattern: str, regex: re.Pattern[str]) -> bool:
    """True when the pattern names one of the events without negating it (!= or NOT)."""
    for match in regex.finditer(pattern):
        before = pattern[: match.start()].rstrip().rstrip("\"'").rstrip()
        if not _NEGATION.search(before):
            return True
    return False


def _read(source: RegionalCaptureEvidence | None) -> tuple[Any, str]:
    if source is None or source.status not in READABLE:
        return None, "not_collected" if source is None else source.status
    if source.entry is None:
        return None, "malformed"
    return source.entry.data, "collected"


def _metric_pairs(row: Any) -> tuple[str, tuple[tuple[str, str], ...]] | None:
    if not isinstance(row, Mapping) or not isinstance(row.get("filterPattern"), str):
        return None
    transformations = row.get("metricTransformations")
    if not _is_sequence(transformations):
        return None
    pairs = []
    for item in transformations:
        if not isinstance(item, Mapping):
            return None
        name, namespace = item.get("metricName"), item.get("metricNamespace")
        if not isinstance(name, str) or not isinstance(namespace, str):
            return None
        pairs.append((name, namespace))
    return row["filterPattern"], tuple(pairs)


def _alarm_rows(data: Any) -> list[Mapping] | None:
    if not _is_sequence(data) or not all(isinstance(row, Mapping) for row in data):
        return None
    return data


def _destination_index(data: Any, region: str, account_id: str, partition: str) -> dict:
    """Saved destinations per own topic ARN; a malformed item is left out, counts stay."""
    index: dict[str, tuple[tuple[str, str, str | None], ...]] = {}
    if not _is_sequence(data):
        return index
    prefix = f"arn:{partition}:sns:{region}:{account_id}:"
    for row in data:
        if not isinstance(row, Mapping) or not isinstance(row.get("TopicArn"), str):
            continue
        if not row["TopicArn"].startswith(prefix) or not _is_sequence(row.get("Destinations")):
            continue
        items = []
        for item in row["Destinations"]:
            if not isinstance(item, Mapping) or not isinstance(item.get("Protocol"), str):
                continue
            if not isinstance(item.get("State"), str):
                continue
            destination = item.get("Destination")
            if destination is not None and not isinstance(destination, str):
                continue
            items.append((item["Protocol"], item["State"], destination))
        index[row["TopicArn"]] = tuple(items)
    return index


def _topic_index(data: Any, region: str, account_id: str, partition: str):
    """Counts per own topic ARN; None when the listing is not a list of mappings."""
    if not _is_sequence(data) or not all(isinstance(row, Mapping) for row in data):
        return None
    prefix = f"arn:{partition}:sns:{region}:{account_id}:"
    index: dict[str, tuple[int, int]] = {}
    for row in data:
        arn = row.get("TopicArn")
        if not isinstance(arn, str) or not arn.startswith(prefix):
            continue
        confirmed = pending = 0
        for sub in row.get("Subscriptions") or []:
            if not isinstance(sub, Mapping) or type(sub.get("Count")) is not int:
                return None
            if sub.get("State") == "confirmed":
                confirmed += sub["Count"]
            elif sub.get("State") == "pending":
                pending += sub["Count"]
        index[arn] = (confirmed, pending)
    return index


def _region_chains(region, sources, account_id, partition, outside, matching, limits):
    """Chains for one region; returns (chains, topics) or None when the region is unreadable."""
    data = {}
    for key in CHAIN_KEYS:
        value, status = _read(sources.get((key, region)))
        if status not in READABLE:
            limits.append((region, key, status))
            return None
        data[key] = value
    filters, alarms = data[FILTERS], _alarm_rows(data[ALARMS])
    topics = _topic_index(data[TOPICS], region, account_id, partition)
    destinations = _destination_index(data[TOPICS], region, account_id, partition)
    if not _is_sequence(filters) or alarms is None or topics is None:
        for key, value in ((FILTERS, filters), (ALARMS, alarms), (TOPICS, topics)):
            if value is None or (key == FILTERS and not _is_sequence(value)):
                limits.append((region, key, "malformed"))
        return None
    chains: list[Chain] = []
    for row in filters:
        parsed = _metric_pairs(row)
        if parsed is None:
            limits.append((region, FILTERS, "malformed"))
            return None
        pattern, pairs = parsed
        families = [
            family
            for family in FAMILIES
            if (
                _names(pattern, _PATTERNS[family])
                if family != "console_without_mfa"
                else all(
                    _names(pattern, re.compile(r"(?<![A-Za-z])" + token + r"(?![A-Za-z])"))
                    for token in FAMILY_EVENTS[family]
                )
            )
        ]
        for family in families:
            matching[region, family] = matching.get((region, family), 0) + 1
        if not families:
            continue
        # An alarm links to a filter only by its own metric without dimensions. Metric math
        # (no MetricName) or a dimensioned alarm on the same metric may watch it: a limit.
        linked = [
            alarm_row
            for alarm_row in alarms
            if (alarm_row.get("MetricName"), alarm_row.get("Namespace")) in pairs
            and not alarm_row.get("Dimensions")
        ]
        opaque = [
            alarm_row
            for alarm_row in alarms
            if not isinstance(alarm_row.get("MetricName"), str)
            or (
                (alarm_row.get("MetricName"), alarm_row.get("Namespace")) in pairs
                and alarm_row.get("Dimensions")
            )
        ]
        active = [row_ for row_ in linked if row_.get("ActionsEnabled") is True]
        actions = [
            arn for row_ in active for arn in row_.get("AlarmActions") or [] if isinstance(arn, str)
        ]
        if active:
            alarm_state = "active"
        elif linked:
            alarm_state = "inactive"
        else:
            alarm_state = "unverified" if opaque else "missing"
        own = [arn for arn in actions if _owned(arn, region, account_id, partition)]
        others = [arn for arn in actions if not _owned(arn, region, account_id, partition)]
        if own:
            counts = [topics.get(arn, (0, 0)) for arn in own]
            confirmed = sum(count[0] for count in counts)
            pending = sum(count[1] for count in counts)
            listed = any(arn in topics for arn in own)
            topic_arns = tuple(own)
        else:
            confirmed = pending = 0
            listed = False
            topic_arns = ()
        if own and not others:
            action = "topic"
        elif own:
            action = "mixed"
        elif any(arn.startswith(f"arn:{partition}:sns:") for arn in others):
            action = "outside"
        elif others:
            action = "non_sns"
        else:
            action = "none"
        if others:
            outside[region] = outside.get(region, 0) + len(others)
        covered = alarm_state == "active" and action in COVERING_ACTIONS
        for family in families:
            chains.append(
                Chain(
                    region=region,
                    family=family,
                    alarm=alarm_state,
                    action=action,
                    confirmed=confirmed,
                    pending=pending,
                    listed=listed,
                    topic_arns=topic_arns,
                    root=_names(pattern, _ROOT),
                    trail=_names(pattern, _TRAIL),
                    covered=covered,
                    reaches_confirmed=covered and action in ("topic", "mixed") and confirmed >= 1,
                    events=tuple(
                        event
                        for event in FAMILY_EVENTS[family]
                        if _names(pattern, re.compile(r"(?<![A-Za-z])" + event + r"(?![A-Za-z])"))
                    ),
                    sources={
                        key: sources[key, region] for key in CHAIN_KEYS if (key, region) in sources
                    },
                )
            )
    topic_rows = []
    for arn, (confirmed, pending) in sorted(topics.items()):
        links = sum(
            1
            for chain in chains
            if chain.region == region and chain.covered and arn in chain.topic_arns
        )
        topic_rows.append(
            Topic(
                region=region,
                arn=arn,
                name=arn.rsplit(":", 1)[-1],
                confirmed=confirmed,
                pending=pending,
                links=links,
                source=sources.get((TOPICS, region)),
                destinations=destinations.get(arn, ()),
            )
        )
    return chains, topic_rows


def _owned(arn: str, region: str, account_id: str, partition: str) -> bool:
    return arn.startswith(f"arn:{partition}:sns:{region}:{account_id}:")


def alert_chains(
    sources, region_source, *, account_id: str, partition: str, confirmed=None
) -> Review:
    """Items 9.8 and 9.9: per-region chains, topics and limits. Never partial."""
    captured = {region for _, region in sources}
    if confirmed:
        enabled, scope_status, out_of_scope = confirmed_region_scope(region_source, confirmed)
    else:
        enabled, scope_status = enabled_region_coverage(region_source, captured)
        out_of_scope = ()
    regions = tuple(sorted(enabled | captured))
    limits: list[tuple[str, str, str]] = []
    matching: dict[tuple[str, str], int] = {}
    outside: dict[str, int] = {}
    chains: list[Chain] = []
    topics: list[Topic] = []
    complete = scope_status == "collected"
    for region in regions:
        result = _region_chains(region, sources, account_id, partition, outside, matching, limits)
        if result is None:
            complete = False
            continue
        chains.extend(result[0])
        topics.extend(result[1])
    if scope_status != "collected":
        limits.append(("global", "inventory/regions", scope_status))
    return Review(
        scope_status=scope_status,
        regions=regions,
        out_of_scope=out_of_scope,
        chains=tuple(chains),
        matching=matching,
        topics=tuple(topics),
        outside=outside,
        limits=tuple(dict.fromkeys(limits)),
        sources=dict(sources),
        ready=complete and not limits,
    )


def _target_chains(review: Review, target: str) -> list[Chain]:
    if target == "root_use":
        return [chain for chain in review.chains if chain.root]
    return [chain for chain in review.chains if chain.family == "log_tampering" and chain.trail]


def proposed_gaps(review: Review) -> list[tuple[str, str]]:
    """(target, reason) for root use and logging changes with no confirmed notification.

    reason is "missing" when no chain covers the target, "unconfirmed" when some do but
    none reaches a topic with a confirmed subscription. A target with an unverifiable chain
    (metric math, dimensions, or a foreign SNS topic that may be the notifier) is a declared
    limit and never proposed. Own topics of a mixed action are judged on their own part.
    Nothing is proposed unless every region's evidence is complete.
    """
    if not review.ready:
        return []
    gaps = []
    for target in PROPOSED_TARGETS:
        chains = _target_chains(review, target)
        if any(chain.reaches_confirmed for chain in chains):
            continue
        if any(chain.unverifiable for chain in chains):
            continue
        reason = "unconfirmed" if any(chain.covered for chain in chains) else "missing"
        gaps.append((target, reason))
    return gaps


__all__ = [
    "CATEGORY",
    "FAMILIES",
    "FAMILY_EVENTS",
    "ITEM_ALARMS",
    "ITEM_LEAD",
    "ITEM_TOPICS",
    "Chain",
    "Review",
    "Topic",
    "alert_chains",
    "proposed_gaps",
]
