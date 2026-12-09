"""Offline pagination and failure isolation for alerting evidence."""

from datetime import UTC, datetime

from drystone.collect.aws import default_collectors
from drystone.collect.aws.cloudwatch import ALARMS, FILTERS, CloudWatchCollector
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus


class Paginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kwargs):
        for page in self.pages:
            if isinstance(page, Exception):
                raise page
            yield page


class Client:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def get_paginator(self, operation):
        self.calls.append(operation)
        return Paginator(self.responses[operation].pop(0))


class Session:
    def __init__(self, clients):
        self.clients = clients

    def client(self, service_name=None, **kwargs):
        return self.clients[service_name]


def context(logs, alarms):
    return CollectionContext(
        session=Session({"logs": logs, "cloudwatch": alarms}),
        account_id="123456789012",
        regions=("us-east-1",),
        clock=lambda: datetime(2025, 1, 1, tzinfo=UTC),
    )


def test_cloudwatch_collector_paginated_filters_and_alarm_registration():
    logs = Client(
        {
            "describe_log_groups": [
                [{"logGroups": [{"logGroupName": "one"}]}, {"logGroups": [{"logGroupName": "two"}]}]
            ],
            "describe_metric_filters": [
                [
                    {
                        "metricFilters": [
                            {
                                "logGroupName": "one",
                                "metricTransformations": [
                                    {"metricName": "root", "metricNamespace": "Audit"}
                                ],
                            }
                        ]
                    }
                ],
                [
                    {
                        "metricFilters": [
                            {
                                "logGroupName": "two",
                                "metricTransformations": [
                                    {"metricName": "api", "metricNamespace": "Audit"}
                                ],
                            }
                        ]
                    }
                ],
            ],
        }
    )
    alarms = Client(
        {
            "describe_alarms": [
                [
                    {"MetricAlarms": [{"MetricName": "root", "Namespace": "Audit"}]},
                    {"MetricAlarms": [{"MetricName": "api", "Namespace": "Audit"}]},
                ]
            ]
        }
    )
    entries = list(CloudWatchCollector().collect(context(logs, alarms)))
    assert [entry.key for entry in entries] == [FILTERS, ALARMS]
    assert all(
        entry.status is CollectionStatus.collected and len(entry.data) == 2 for entry in entries
    )
    assert any(isinstance(collector, CloudWatchCollector) for collector in default_collectors())


def test_cloudwatch_second_group_failure_discards_first_group():
    logs = Client(
        {
            "describe_log_groups": [
                [{"logGroups": [{"logGroupName": "one"}, {"logGroupName": "two"}]}]
            ],
            "describe_metric_filters": [
                [{"metricFilters": [{"logGroupName": "one"}]}],
                [PermissionError("denied")],
            ],
        }
    )
    entry = CloudWatchCollector()._filters(context(logs, Client({})), "us-east-1")
    assert entry.status is not CollectionStatus.collected
    assert entry.data is None
