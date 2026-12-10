"""Presence evidence for the five regional security services."""

from collections.abc import Mapping
from datetime import UTC, datetime

import pytest
from botocore.exceptions import ClientError

from drystone.collect.aws.security_services import SecurityServicesCollector
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus
from drystone.project.compare import snapshot_entries_equal

REGION = "eu-west-1"
ACCOUNT = "123456789012"
KEYS = (
    "guardduty/detectors",
    "securityhub/hub",
    "config/recorders",
    "inspector2/account_status",
    "inspector2/coverage",
    "inspector2/findings",
    "macie2/session",
)


def failure(code, message):
    return ClientError({"Error": {"Code": code, "Message": message}}, "TestOperation")


class FakeClient:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def _call(self, operation, kwargs):
        self.calls.append((operation, kwargs))
        result = self.responses[operation]
        if isinstance(result, Exception):
            raise result
        return result

    def __getattr__(self, operation):
        return lambda **kwargs: self._call(operation, kwargs)

    def get_paginator(self, operation):
        client = self

        class Paginator:
            def paginate(self, **kwargs):
                for page in client._call(operation, kwargs):
                    if isinstance(page, Exception):
                        raise page
                    yield page

        return Paginator()


class Session:
    def __init__(self, clients):
        self.clients = clients

    def client(self, service_name=None, region_name=None, **kwargs):
        assert region_name == REGION
        return self.clients[service_name]


def _with_response_metadata(response, request_id):
    return {
        **response,
        "ResponseMetadata": {
            "RequestId": request_id,
            "HTTPStatusCode": 200,
            "HTTPHeaders": {"date": "Mon, 01 Jan 2026 00:00:00 GMT"},
            "RetryAttempts": 0,
        },
    }


def clients(request_id=None):
    def response(value):
        return _with_response_metadata(value, request_id) if request_id is not None else value

    return {
        "guardduty": FakeClient(
            {
                "list_detectors": [
                    response({"DetectorIds": ["d-1"]}),
                    response({"DetectorIds": ["d-2"]}),
                ],
                "get_detector": response({"Status": "ENABLED"}),
            }
        ),
        "securityhub": FakeClient(
            {
                "describe_hub": response({"HubArn": "arn:hub"}),
                "get_enabled_standards": [
                    response({"StandardsSubscriptions": [{"StandardsArn": "arn:standard:1"}]}),
                    response({"StandardsSubscriptions": [{"StandardsArn": "arn:standard:2"}]}),
                ],
            }
        ),
        "config": FakeClient(
            {
                "describe_configuration_recorders": response(
                    {"ConfigurationRecorders": [{"name": "main"}]}
                ),
                "describe_configuration_recorder_status": response(
                    {"ConfigurationRecordersStatus": [{"name": "main", "recording": True}]}
                ),
            }
        ),
        "inspector2": FakeClient(
            {
                "batch_get_account_status": response(
                    {
                        "accounts": [
                            {
                                "accountId": ACCOUNT,
                                **(
                                    {"state": {"status": "DISABLED"}}
                                    if request_id is not None
                                    else {}
                                ),
                            }
                        ]
                    }
                )
            }
        ),
        "macie2": FakeClient({"get_macie_session": response({"status": "ENABLED"})}),
    }


def contains_response_metadata(value):
    if isinstance(value, Mapping):
        return "ResponseMetadata" in value or any(
            contains_response_metadata(child) for child in value.values()
        )
    if isinstance(value, (list, tuple)):
        return any(contains_response_metadata(child) for child in value)
    return False


def collect(client_map):
    ctx = CollectionContext(
        session=Session(client_map),
        account_id=ACCOUNT,
        regions=(REGION,),
        clock=lambda: datetime(2026, 1, 1, tzinfo=UTC),
    )
    return {entry.key: entry for entry in SecurityServicesCollector().collect(ctx)}


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        (
            "guardduty/detectors",
            {
                "detectors": [
                    {"Status": "ENABLED", "DetectorId": "d-1"},
                    {"Status": "ENABLED", "DetectorId": "d-2"},
                ]
            },
        ),
        (
            "securityhub/hub",
            {
                "hub": {"HubArn": "arn:hub"},
                "enabled_standards": [
                    {"StandardsArn": "arn:standard:1"},
                    {"StandardsArn": "arn:standard:2"},
                ],
            },
        ),
        (
            "config/recorders",
            {
                "recorders": [{"name": "main"}],
                "recorder_status": [{"name": "main", "recording": True}],
            },
        ),
        ("inspector2/account_status", {"accounts": [{"accountId": ACCOUNT}]}),
        ("macie2/session", {"session": {"status": "ENABLED"}}),
    ],
)
def test_enabled_service_preserves_complete_evidence(key, expected):
    entries = collect(clients())
    assert tuple(entries) == KEYS
    assert entries[key].status is CollectionStatus.collected
    assert entries[key].model_dump()["data"] == expected
    assert entries[key].region == REGION


def test_collected_security_service_entries_drop_response_metadata():
    entries = collect(clients(request_id="request-1"))
    assert all(entry.status is CollectionStatus.collected for entry in entries.values())
    assert all(not contains_response_metadata(entry.data) for entry in entries.values())


def test_response_metadata_only_changes_compare_equal():
    first = collect(clients(request_id="request-1"))
    second = collect(clients(request_id="request-2"))
    assert all(snapshot_entries_equal(first[key], second[key]) for key in KEYS)


@pytest.mark.parametrize(
    ("service", "operation", "response", "key", "expected"),
    [
        (
            "guardduty",
            "list_detectors",
            [{"DetectorIds": []}],
            "guardduty/detectors",
            {"detectors": []},
        ),
        (
            "securityhub",
            "describe_hub",
            failure("OptInRequired", "Not subscribed"),
            "securityhub/hub",
            {"hub": None, "enabled_standards": []},
        ),
        (
            "config",
            "describe_configuration_recorders",
            {"ConfigurationRecorders": []},
            "config/recorders",
            {"recorders": [], "recorder_status": []},
        ),
        (
            "inspector2",
            "batch_get_account_status",
            {"accounts": [{"accountId": ACCOUNT, "state": {"status": "DISABLED"}}]},
            "inspector2/account_status",
            {"accounts": [{"accountId": ACCOUNT, "state": {"status": "DISABLED"}}]},
        ),
        (
            "macie2",
            "get_macie_session",
            failure("AccessDeniedException", "Macie is not enabled for this account"),
            "macie2/session",
            {"session": None},
        ),
    ],
)
def test_not_enabled_service_is_collected_fact(service, operation, response, key, expected):
    client_map = clients()
    client_map[service].responses[operation] = response
    if service == "config":
        client_map[service].responses["describe_configuration_recorder_status"] = {
            "ConfigurationRecordersStatus": []
        }
    entry = collect(client_map)[key]
    assert entry.status is CollectionStatus.collected
    assert entry.model_dump()["data"] == expected


@pytest.mark.parametrize(
    ("service", "operation", "key"),
    [
        ("guardduty", "list_detectors", "guardduty/detectors"),
        ("securityhub", "describe_hub", "securityhub/hub"),
        ("config", "describe_configuration_recorders", "config/recorders"),
        ("inspector2", "batch_get_account_status", "inspector2/account_status"),
        ("macie2", "get_macie_session", "macie2/session"),
    ],
)
def test_permission_denial_never_becomes_negative_fact(service, operation, key):
    client_map = clients()
    client_map[service].responses[operation] = failure(
        "AccessDeniedException", "Not authorized to perform operation"
    )
    entry = collect(client_map)[key]
    assert entry.status is CollectionStatus.access_denied
    assert entry.data is None
    assert entry.error_code == "AccessDeniedException"


@pytest.mark.parametrize(
    ("code", "message", "status", "data"),
    [
        (
            "InvalidAccessException",
            "Account is not subscribed to Security Hub in this region",
            CollectionStatus.collected,
            {"hub": None, "enabled_standards": []},
        ),
        (
            "InvalidAccessException",
            "Not authorized to access Security Hub",
            CollectionStatus.access_denied,
            None,
        ),
        (
            "InvalidAccessException",
            "The account doesn't have permission to perform this action.",
            CollectionStatus.error,
            None,
        ),
        ("InvalidAccessException", "The account is not enabled", CollectionStatus.error, None),
        (
            "InvalidAccessException",
            "Account is not subscribed to Security Hub; user is not authorized",
            CollectionStatus.error,
            None,
        ),
        ("InvalidAccessException", "Cannot access Security Hub", CollectionStatus.error, None),
    ],
)
def test_securityhub_invalid_access_requires_explicit_message(code, message, status, data):
    client_map = clients()
    client_map["securityhub"].responses["describe_hub"] = failure(code, message)
    entry = collect(client_map)["securityhub/hub"]
    assert entry.status is status
    assert entry.model_dump()["data"] == data
    if status is CollectionStatus.error:
        assert entry.error_code == code
        assert message in entry.error_message


@pytest.mark.parametrize(
    "message",
    [
        "Macie is not enabled; request forbidden",
        "Macie not enabled: unauthorized",
        "explicit deny in SCP; macie is not enabled",
        "You are not allowed to call Macie; Macie is not enabled for caller",
        "Macie is not enabled. Permission to read denied by policy",
    ],
)
def test_macie_denied_with_extra_wording_is_never_not_enabled(message):
    client_map = clients()
    client_map["macie2"].responses["get_macie_session"] = failure("AccessDeniedException", message)
    entry = collect(client_map)["macie2/session"]
    assert entry.status is CollectionStatus.access_denied
    assert entry.model_dump()["data"] is None


@pytest.mark.parametrize(
    ("message", "status", "data"),
    [
        ("Macie is not enabled for this region", CollectionStatus.collected, {"session": None}),
        (
            "User is not authorized to perform macie2:GetMacieSession",
            CollectionStatus.access_denied,
            None,
        ),
        ("Access to Macie unavailable", CollectionStatus.error, None),
        (
            "Macie is not enabled and the user is not authorized to call this operation",
            CollectionStatus.error,
            None,
        ),
    ],
)
def test_macie_access_denied_requires_explicit_message(message, status, data):
    client_map = clients()
    client_map["macie2"].responses["get_macie_session"] = failure("AccessDeniedException", message)
    entry = collect(client_map)["macie2/session"]
    assert entry.status is status
    assert entry.model_dump()["data"] == data
    if status is CollectionStatus.error:
        assert entry.error_code == "AccessDeniedException"
        assert message in entry.error_message


def test_failure_on_later_guardduty_page_discards_partial_data():
    client_map = clients()
    client_map["guardduty"].responses["list_detectors"] = [
        {"DetectorIds": ["d-1"]},
        failure("ThrottlingException", "retry exhausted"),
    ]
    entry = collect(client_map)["guardduty/detectors"]
    assert entry.status is CollectionStatus.error
    assert entry.data is None


def test_failure_on_later_standards_page_discards_partial_data():
    client_map = clients()
    client_map["securityhub"].responses["get_enabled_standards"] = [
        {"StandardsSubscriptions": [{"StandardsArn": "first"}]},
        failure("ThrottlingException", "retry exhausted"),
    ]
    entry = collect(client_map)["securityhub/hub"]
    assert entry.status is CollectionStatus.error
    assert entry.data is None
