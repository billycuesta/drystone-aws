"""Privacy-minimized Directory Service event topics, only in regions with directories."""

from collections.abc import Iterable, Mapping

from drystone.collect.aws.rds_event_subscriptions import _ARN, topic_token
from drystone.collect.aws.topic_subscriptions import _failure_entry
from drystone.collect.base import CollectionContext, Collector, _build_entry
from drystone.core.evidence import CollectionStatus, EvidenceEntry

KEY = "ds/event_topics"


def _rows(ctx, region):
    client = ctx.client("ds", region)
    directories = []
    token = None
    seen = set()
    while True:
        page = client.describe_directories(**({"NextToken": token} if token else {}))
        if not isinstance(page, Mapping) or not isinstance(page.get("DirectoryDescriptions"), list):
            raise ValueError("MalformedDirectories")
        directories.extend(page["DirectoryDescriptions"])
        token = page.get("NextToken")
        if not token:
            break
        if not isinstance(token, str) or token in seen:
            raise ValueError("MalformedDirectories")
        seen.add(token)
    ids = {row.get("DirectoryId") for row in directories if isinstance(row, Mapping)}
    if len(ids) != len(directories) or not all(isinstance(value, str) for value in ids):
        raise ValueError("MalformedDirectories")
    if not ids:
        return {"has_directories": False, "topics": []}
    page = client.describe_event_topics()
    if not isinstance(page, Mapping) or not isinstance(page.get("EventTopics"), list):
        raise ValueError("MalformedEventTopics")
    raw = page["EventTopics"]
    topics = []
    for row in raw:
        if not isinstance(row, Mapping) or row.get("DirectoryId") not in ids:
            raise ValueError("MalformedEventTopics")
        arn = row.get("TopicArn")
        match = _ARN.fullmatch(arn) if isinstance(arn, str) else None
        if not match or match.group(1) != region:
            raise ValueError("MalformedEventTopics")
        own = match.group(2) == ctx.account_id
        topics.append(
            {
                "enabled": row.get("Status") == "Registered",
                "topic": "own" if own else "external",
                **(
                    {"topic_token": topic_token(arn)}
                    if own
                    else {"topic_account_id": match.group(2)}
                ),
            }
        )
    return {"has_directories": True, "topics": topics}


class DirectoryEventTopicsCollector(Collector):
    service = "directory_event_topics"
    scope = "regional"
    produces = {KEY: ("ds:DescribeDirectories", "ds:DescribeEventTopics")}

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        for region in ctx.regions:
            try:
                rows = _rows(ctx, region)
            except Exception as exc:  # noqa: BLE001 - discard partial reads and sensitive AWS messages
                yield _failure_entry(
                    ctx,
                    key=KEY,
                    region=region,
                    api_calls=self.produces[KEY],
                    exc=exc,
                    service_disabled=(),
                )
                continue
            yield _build_entry(
                ctx,
                key=KEY,
                region=region,
                status=CollectionStatus.collected,
                data=rows,
                api_calls=self.produces[KEY],
            )
