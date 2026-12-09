"""Regional EC2 launch-template inventory completeness tests (offline clients)."""

from drystone.collect.aws import default_collectors
from drystone.collect.aws.ec2 import Ec2Collector
from drystone.collect.base import CollectionContext, run_collectors
from drystone.core.evidence import CollectionStatus

from ..conftest import FIXED_TIME


class Paginator:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def paginate(self, **kwargs):
        self.calls.append(kwargs)
        yield from self.pages


class Client:
    def __init__(self, templates, versions):
        self.templates = Paginator(templates)
        self.versions = {key: Paginator(pages) for key, pages in versions.items()}

    def get_paginator(self, operation):
        if operation == "describe_launch_templates":
            return self.templates
        assert operation == "describe_launch_template_versions"
        return VersionPaginator(self.versions)


class VersionPaginator:
    def __init__(self, versions):
        self.versions = versions

    def paginate(self, **kwargs):
        yield from self.versions[kwargs["LaunchTemplateId"]].paginate(**kwargs)


class Session:
    def __init__(self, clients):
        self.clients = clients

    def client(self, service_name=None, region_name=None, config=None, **kwargs):
        assert service_name == "ec2"
        return self.clients[region_name]


def collect(clients):
    ctx = CollectionContext(
        session=Session(clients),
        account_id="123456789012",
        partition="aws",
        regions=tuple(clients),
        clock=lambda: FIXED_TIME,
    )
    return run_collectors(ctx, [Ec2Collector()])


def test_two_regions_and_all_pages_with_versions():
    east = Client(
        [
            {"LaunchTemplates": [{"LaunchTemplateId": "lt-1", "LaunchTemplateName": "first"}]},
            {"LaunchTemplates": [{"LaunchTemplateId": "lt-2", "LaunchTemplateName": "second"}]},
        ],
        {
            "lt-1": [
                {
                    "LaunchTemplateVersions": [
                        {
                            "VersionNumber": 1,
                            "LaunchTemplateData": {
                                "MetadataOptions": {
                                    "HttpEndpoint": "enabled",
                                    "HttpTokens": "optional",
                                }
                            },
                        }
                    ]
                },
                {
                    "LaunchTemplateVersions": [
                        {
                            "VersionNumber": 2,
                            "LaunchTemplateData": {
                                "MetadataOptions": {
                                    "HttpEndpoint": "enabled",
                                    "HttpTokens": "required",
                                }
                            },
                        }
                    ]
                },
            ],
            "lt-2": [{"LaunchTemplateVersions": [{"VersionNumber": 1, "LaunchTemplateData": {}}]}],
        },
    )
    west = Client([{"LaunchTemplates": []}], {})
    snapshot = collect({"us-east-1": east, "eu-west-1": west})
    entries = {entry.region: entry for entry in snapshot.entries}
    assert set(entries) == {"us-east-1", "eu-west-1"}
    assert all(entry.status is CollectionStatus.collected for entry in entries.values())
    assert len(entries["us-east-1"].data) == 2
    assert len(entries["us-east-1"].data[0]["Versions"]) == 2
    assert entries["eu-west-1"].data == () or entries["eu-west-1"].data == []
    assert east.versions["lt-1"].calls == [{"LaunchTemplateId": "lt-1"}]
    assert any(isinstance(collector, Ec2Collector) for collector in default_collectors())


def test_partial_version_pages_discard_inventory():
    client = Client(
        [{"LaunchTemplates": [{"LaunchTemplateId": "lt-1", "LaunchTemplateName": "first"}]}],
        {
            "lt-1": [
                {"LaunchTemplateVersions": [{"VersionNumber": 1, "LaunchTemplateData": {}}]},
                {"LaunchTemplateVersions": "invalid"},
            ],
        },
    )
    entry = collect({"us-east-1": client}).entries[0]
    assert entry.status is CollectionStatus.error
    assert entry.data is None


def test_partial_template_pages_and_api_error_discard_inventory():
    def broken_pages():
        yield {"LaunchTemplates": [{"LaunchTemplateId": "lt-1", "LaunchTemplateName": "first"}]}
        raise RuntimeError("late page failure")

    client = Client(broken_pages(), {})
    entry = collect({"us-east-1": client}).entries[0]
    assert entry.status is CollectionStatus.error
    assert entry.data is None


def test_empty_versions_are_not_a_complete_inventory():
    client = Client(
        [{"LaunchTemplates": [{"LaunchTemplateId": "lt-1", "LaunchTemplateName": "first"}]}],
        {
            "lt-1": [{"LaunchTemplateVersions": []}],
        },
    )
    entry = collect({"us-east-1": client}).entries[0]
    assert entry.status is CollectionStatus.error
    assert entry.data is None
