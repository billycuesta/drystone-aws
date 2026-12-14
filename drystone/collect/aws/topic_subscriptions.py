"""SNS subscription counts per topic: protocol and state only, never endpoints.

`sns/topic_subscriptions` is evaluated per region over the account's own topics.
Subscriptions are counted by protocol and by state (pending or confirmed); the
endpoint, owner and subscription ARN are never saved. A failed or malformed page
makes the whole region an error: partial counts are never stored as collected.
"""

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

from drystone.audit.data_access_archive import aws_error_code
from drystone.collect.base import CollectionContext, Collector, _build_entry
from drystone.collect.errors import classify_error, error_code
from drystone.core.evidence import CollectionStatus, EvidenceEntry

SUBSCRIPTIONS_KEY = "sns/topic_subscriptions"
# Closed list of SNS protocols; anything else is counted as "other".
PROTOCOLS = frozenset(
    {"application", "email", "email-json", "firehose", "http", "https", "lambda", "sms", "sqs"}
)
PENDING_ARN = "PendingConfirmation"
# An AWS error code is a short token; anything else is replaced by the generic code.
_CODE = re.compile(r"[A-Za-z][A-Za-z0-9.]{0,79}")


class MalformedTopicResponse(Exception):
    """Raised when a listing is not the account's own, or repeats a topic."""


def _code(exc: BaseException) -> str:
    if isinstance(exc, MalformedTopicResponse):
        return "MalformedTopicResponse"
    code = error_code(exc)
    if isinstance(code, str) and _CODE.fullmatch(code):
        return code
    return aws_error_code(None)


def _failure_entry(ctx, *, key, region, api_calls, exc, service_disabled):
    """Failure entry that keeps the AWS error code only, never the message text."""
    code = _code(exc)
    return _build_entry(
        ctx,
        key=key,
        region=region,
        status=classify_error(exc, service_disabled=service_disabled),
        data=None,
        api_calls=api_calls,
        code=code,
        message=code,
    )


def _protocol(value: Any) -> str:
    return value if isinstance(value, str) and value in PROTOCOLS else "other"


def _state(subscription_arn: Any) -> str:
    """Only a real subscription ARN is confirmed; pending, Deleted and anything else never are."""
    if subscription_arn == PENDING_ARN:
        return "pending"
    if isinstance(subscription_arn, str) and subscription_arn.startswith("arn:"):
        return "confirmed"
    return "unknown"


def _topic_rows(ctx: CollectionContext, region: str) -> list[dict[str, Any]]:
    client = ctx.client("sns", region)
    prefix = f"arn:{ctx.partition}:sns:{region}:{ctx.account_id}:"
    arns: list[Any] = []
    for page in client.get_paginator("list_topics").paginate():
        for row in page.get("Topics") or []:
            if not isinstance(row, Mapping):
                raise MalformedTopicResponse("topic row is not a mapping")
            arns.append(row.get("TopicArn"))
    if not all(isinstance(arn, str) and arn.startswith(prefix) for arn in arns):
        raise MalformedTopicResponse("topic outside the audited account or region")
    if len(set(arns)) != len(arns):
        raise MalformedTopicResponse("topic listed twice")
    rows = []
    for arn in sorted(arns):
        counts: Counter[tuple[str, str]] = Counter()
        for page in client.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=arn):
            for subscription in page.get("Subscriptions") or []:
                if not isinstance(subscription, Mapping):
                    raise MalformedTopicResponse("subscription row is not a mapping")
                counts[
                    _protocol(subscription.get("Protocol")),
                    _state(subscription.get("SubscriptionArn")),
                ] += 1
        rows.append(
            {
                "TopicArn": arn,
                "Subscriptions": [
                    {"Protocol": protocol, "State": state, "Count": count}
                    for (protocol, state), count in sorted(counts.items())
                ],
            }
        )
    return rows


class TopicSubscriptionsCollector(Collector):
    service = "topic_subscriptions"
    scope = "regional"
    produces = {SUBSCRIPTIONS_KEY: ("sns:ListTopics", "sns:ListSubscriptionsByTopic")}

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        api_calls = self.produces[SUBSCRIPTIONS_KEY]
        for region in ctx.regions:
            try:
                rows = _topic_rows(ctx, region)
            except Exception as exc:  # noqa: BLE001 - region is declared, never partial
                yield _failure_entry(
                    ctx,
                    key=SUBSCRIPTIONS_KEY,
                    region=region,
                    api_calls=api_calls,
                    exc=exc,
                    service_disabled=(),
                )
                continue
            yield _build_entry(
                ctx,
                key=SUBSCRIPTIONS_KEY,
                region=region,
                status=CollectionStatus.collected,
                data=rows,
                api_calls=api_calls,
            )
