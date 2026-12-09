"""Tests for the collect helpers with botocore Stubber (no network, no moto)."""

from datetime import UTC, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from botocore.exceptions import EndpointConnectionError

from drystone.collect.base import (
    CollectionContext,
    Collector,
    _jsonify,
    collect_call,
    collect_paginated,
    run_collectors,
)
from drystone.core.evidence import CollectionStatus, EvidenceEntry

from .conftest import stubbed_client

IAM_USERS = ("iam:ListUsers",)


def _fake_paginator_client(pages):
    class Paginator:
        def paginate(self, **params):
            return iter(pages)

    class Client:
        def get_paginator(self, operation):
            return Paginator()

    return Client()


class ProgressCollector(Collector):
    service = "ec2"
    produces = {"ec2/instances": ("ec2:DescribeInstances",)}
    scope = "regional"

    def collect(self, ctx: CollectionContext):
        region = ctx.regions[0]
        yield EvidenceEntry(
            key="ec2/instances",
            region=region,
            status=CollectionStatus.collected,
            data=[],
            api_calls=("ec2:DescribeInstances",),
            collected_at=ctx.clock(),
        )


def _users(names, truncated=False, marker=None):
    users = [
        {
            "Path": "/",
            "UserName": name,
            "UserId": f"AIDAI2XB3MQZXEXAMPLE{name}",
            "Arn": f"arn:aws:iam::123456789012:user/{name}",
            "CreateDate": "2026-01-01T00:00:00+00:00",
        }
        for name in names
    ]
    response = {"Users": users, "IsTruncated": truncated}
    if marker:
        response["Marker"] = marker
    return response


def test_jsonify_normalizes_nested_datetimes_to_utc_independent_of_offset():
    instant = datetime(2026, 7, 1, 10, 0, tzinfo=UTC)
    equivalent = [
        instant.astimezone(timezone(timedelta(hours=2))),
        instant,
        instant.astimezone(ZoneInfo("Europe/Madrid")),
    ]
    payload = {"dates": [{"value": value} for value in equivalent], "count": 3}

    assert _jsonify(payload) == {
        "dates": [{"value": "2026-07-01T10:00:00Z"}] * 3,
        "count": 3,
    }


def test_jsonify_normalizes_naive_and_nested_aware_datetimes_exactly():
    naive = datetime(2026, 7, 1, 10, 0)
    offset = datetime(2026, 7, 1, 12, 0, tzinfo=timezone(timedelta(hours=2)))

    assert _jsonify({"naive": naive, "nested": [{"aware": offset}]}) == {
        "naive": "2026-07-01T10:00:00Z",
        "nested": [{"aware": "2026-07-01T10:00:00Z"}],
    }


class TestCollectPaginated:
    def test_three_pages_are_concatenated_into_one_entry(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response("list_users", _users(["a"], truncated=True, marker="m1"), {})
        stub.add_response(
            "list_users", _users(["b"], truncated=True, marker="m2"), {"Marker": "m1"}
        )
        stub.add_response("list_users", _users(["c"]), {"Marker": "m2"})

        entry = collect_paginated(
            ctx,
            key="iam/users",
            region="global",
            client=client,
            operation="list_users",
            result_key="Users",
            api_calls=IAM_USERS,
        )
        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        assert [u["UserName"] for u in entry.data] == ["a", "b", "c"]
        # Stubber supplies this field as a string; non-datetime strings stay unchanged.
        assert entry.data[0]["CreateDate"] == "2026-01-01T00:00:00+00:00"
        assert entry.error_code is None and entry.error_message is None
        assert entry.api_calls == IAM_USERS
        assert entry.collected_at == ctx.clock()

    def test_empty_result_is_a_valid_collected_entry(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response("list_users", _users([]), {})

        entry = collect_paginated(
            ctx,
            key="iam/users",
            region="global",
            client=client,
            operation="list_users",
            result_key="Users",
            api_calls=IAM_USERS,
        )
        assert entry.status is CollectionStatus.collected
        assert tuple(entry.data) == ()

    def test_declared_empty_result_may_be_omitted(self, session, ctx):
        client = _fake_paginator_client([{"IsTruncated": False}])
        entry = collect_paginated(
            ctx,
            key="iam/users",
            region="global",
            client=client,
            operation="list_users",
            result_key="Users",
            api_calls=IAM_USERS,
        )
        assert entry.status is CollectionStatus.collected
        assert tuple(entry.data) == ()

    def test_undeclared_result_key_fails_before_pagination(self, session, ctx):
        client, _ = stubbed_client(session, "iam")
        entry = collect_paginated(
            ctx,
            key="iam/users",
            region="global",
            client=client,
            operation="list_users",
            result_key="RenamedUsers",
            api_calls=IAM_USERS,
        )
        assert entry.status is CollectionStatus.error
        assert entry.data is None
        assert entry.error_code == "MissingResultKey"

    def test_non_mapping_page_fails_and_discards_data(self, session, ctx):
        client = _fake_paginator_client([["not", "a", "mapping"]])
        entry = collect_paginated(
            ctx,
            key="iam/users",
            region="global",
            client=client,
            operation="list_users",
            result_key="Users",
            api_calls=IAM_USERS,
        )
        assert entry.status is CollectionStatus.error
        assert entry.data is None

    def test_non_list_result_fails_and_discards_data(self, session, ctx):
        client = _fake_paginator_client([{"Users": {"bad": "shape"}}])
        entry = collect_paginated(
            ctx,
            key="iam/users",
            region="global",
            client=client,
            operation="list_users",
            result_key="Users",
            api_calls=IAM_USERS,
        )
        assert entry.status is CollectionStatus.error
        assert entry.data is None

    def test_access_denied_maps_to_access_denied_status(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_client_error(
            "list_users",
            service_error_code="AccessDenied",
            service_message="not allowed to list users",
            http_status_code=403,
        )

        entry = collect_paginated(
            ctx,
            key="iam/users",
            region="global",
            client=client,
            operation="list_users",
            result_key="Users",
            api_calls=IAM_USERS,
        )
        assert entry.status is CollectionStatus.access_denied
        assert entry.data is None
        assert entry.error_code == "AccessDenied"
        assert "not allowed to list users" in entry.error_message

    def test_opt_in_required_maps_to_service_disabled(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_client_error(
            "list_users",
            service_error_code="OptInRequired",
            service_message="please subscribe",
            http_status_code=403,
        )

        entry = collect_paginated(
            ctx,
            key="iam/users",
            region="global",
            client=client,
            operation="list_users",
            result_key="Users",
            api_calls=IAM_USERS,
        )
        assert entry.status is CollectionStatus.service_disabled
        assert entry.data is None
        assert entry.error_code == "OptInRequired"

    def test_real_botocore_model_validates_declared_output_key(self, session, ctx):
        from botocore.stub import Stubber

        client = session.client("iam", region_name="us-east-1")
        stub = Stubber(client)
        stub.add_response("list_users", {"Users": [], "IsTruncated": False}, {})
        stub.activate()
        entry = collect_paginated(
            ctx,
            key="iam/users",
            region="global",
            client=client,
            operation="list_users",
            result_key="RenamedUsers",
            api_calls=IAM_USERS,
        )
        assert entry.status is CollectionStatus.error
        assert entry.error_code == "MissingResultKey"

    def test_failure_on_second_page_discards_partial_pages(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response("list_users", _users(["a", "b"], truncated=True, marker="m1"), {})
        stub.add_client_error(
            "list_users",
            service_error_code="InternalFailure",
            service_message="page 2 exploded",
            http_status_code=500,
            expected_params={"Marker": "m1"},
        )

        entry = collect_paginated(
            ctx,
            key="iam/users",
            region="global",
            client=client,
            operation="list_users",
            result_key="Users",
            api_calls=IAM_USERS,
        )
        assert entry.status is CollectionStatus.error
        # The already-fetched page-1 users are NOT stored as collected data.
        assert entry.data is None
        assert entry.error_code == "InternalFailure"
        assert "page 2 exploded" in entry.error_message

    def test_non_client_error_is_classified_as_error(self, session, ctx, monkeypatch):
        client, _ = stubbed_client(session, "iam")

        def explode(*args, **kwargs):
            raise EndpointConnectionError(endpoint_url="https://iam.example")

        monkeypatch.setattr(client, "get_paginator", explode)
        entry = collect_paginated(
            ctx,
            key="iam/users",
            region="global",
            client=client,
            operation="list_users",
            result_key="Users",
            api_calls=IAM_USERS,
        )
        assert entry.status is CollectionStatus.error
        assert entry.error_code == "EndpointConnectionError"
        assert entry.data is None


class TestCollectCall:
    def test_single_call_extracts_result_key(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response("list_account_aliases", {"AccountAliases": ["corp"]}, {})

        entry = collect_call(
            ctx,
            key="iam/account_aliases",
            region="global",
            client=client,
            operation="list_account_aliases",
            result_key="AccountAliases",
            api_calls=("iam:ListAccountAliases",),
        )
        assert entry.status is CollectionStatus.collected
        assert list(entry.data) == ["corp"]

    def test_transform_is_applied_to_extracted_data(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response("list_account_aliases", {"AccountAliases": ["corp", "dev"]}, {})

        entry = collect_call(
            ctx,
            key="iam/account_aliases",
            region="global",
            client=client,
            operation="list_account_aliases",
            result_key="AccountAliases",
            api_calls=("iam:ListAccountAliases",),
            transform=lambda aliases: sorted(a.upper() for a in aliases),
        )
        assert list(entry.data) == ["CORP", "DEV"]

    def test_nested_response_mapping_is_stored(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response("get_account_summary", {"SummaryMap": {"Users": 3}}, {})

        entry = collect_call(
            ctx,
            key="iam/account_summary",
            region="global",
            client=client,
            operation="get_account_summary",
            result_key="SummaryMap",
            api_calls=("iam:GetAccountSummary",),
        )
        assert entry.data == {"Users": 3}

    def test_error_path_records_status_and_details(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_client_error(
            "list_account_aliases",
            service_error_code="AccessDeniedException",
            service_message="denied",
            http_status_code=403,
        )

        entry = collect_call(
            ctx,
            key="iam/account_aliases",
            region="global",
            client=client,
            operation="list_account_aliases",
            result_key="AccountAliases",
            api_calls=("iam:ListAccountAliases",),
        )
        assert entry.status is CollectionStatus.access_denied
        assert entry.data is None
        assert entry.error_code == "AccessDeniedException"

    def test_missing_result_key_becomes_explicit_error_entry(self, session, ctx):
        # GetBucketLocation legitimately omits LocationConstraint in us-east-1.
        client, stub = stubbed_client(session, "s3", "us-east-1")
        stub.add_response("get_bucket_location", {}, {"Bucket": "testbucket"})

        entry = collect_call(
            ctx,
            key="s3/bucket_location",
            region="us-east-1",
            client=client,
            operation="get_bucket_location",
            result_key="LocationConstraint",
            api_calls=("s3:GetBucketLocation",),
            Bucket="testbucket",
        )
        assert entry.status is CollectionStatus.error
        assert entry.data is None
        assert entry.error_code == "MissingResultKey"
        assert "LocationConstraint" in entry.error_message


def test_run_collectors_reports_completed_collector_region_units(session, ctx):
    seen = []

    run_collectors(ctx, (ProgressCollector(),), progress=seen.append)

    assert [(item.completed, item.total, item.collector, item.region) for item in seen] == [
        (0, 2, "", ""),
        (1, 2, "ec2", "eu-west-1"),
        (2, 2, "ec2", "us-east-1"),
    ]
