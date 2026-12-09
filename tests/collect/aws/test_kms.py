"""Tests for the regional KMS collector (botocore Stubber only, no network)."""

import json

from drystone.collect.aws.kms import KmsCollector
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus

from ..conftest import FIXED_TIME, stubbed_client

ACCOUNT = "123456789012"
REGION = "us-east-1"
KEY_ID_1 = "11111111-1111-1111-1111-111111111111"
KEY_ID_2 = "22222222-2222-2222-2222-222222222222"
KEY_ID_3 = "33333333-3333-3333-3333-333333333333"
KEY_ID_4 = "44444444-4444-4444-4444-444444444444"
KEY_ID_5 = "55555555-5555-5555-5555-555555555555"
ARN_1 = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID_1}"
ARN_2 = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID_2}"

POLICY_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:*"}],
}


class RoutingSession:
    """Session stand-in that returns one stubbed client per region."""

    def __init__(self, clients):
        self._clients = clients

    def client(self, service_name=None, region_name=None, config=None, **kwargs):
        return self._clients[region_name]


def make_ctx(client, regions=(REGION,)):
    return CollectionContext(
        session=RoutingSession({region: client for region in regions}),
        account_id=ACCOUNT,
        partition="aws",
        regions=tuple(regions),
        clock=lambda: FIXED_TIME,
    )


def key_metadata(key_id=KEY_ID_1, arn=ARN_1, **overrides):
    metadata = {
        "AWSAccountId": ACCOUNT,
        "KeyId": key_id,
        "Arn": arn,
        "KeyManager": "CUSTOMER",
        "KeyState": "Enabled",
        "Origin": "AWS_KMS",
        "KeySpec": "SYMMETRIC_DEFAULT",
        "CreationDate": "2026-01-01T00:00:00+00:00",
        "MultiRegion": False,
        "Description": "test key",
    }
    metadata.update(overrides)
    return metadata


def stub_list_keys(stub, key_ids, *, marker=None, next_marker=None):
    keys = [
        {"KeyId": key_id, "KeyArn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{key_id}"}
        for key_id in key_ids
    ]
    response = {"Keys": keys, "Truncated": next_marker is not None}
    if next_marker is not None:
        response["NextMarker"] = next_marker
    expected = {"Marker": marker} if marker is not None else {}
    stub.add_response("list_keys", response, expected)


def arn(key_id):
    return f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{key_id}"


def thaw(value):
    """Recursively convert EvidenceEntry's frozen mappingproxy/tuple back to plain data."""
    from collections.abc import Mapping

    if isinstance(value, Mapping):
        return {key: thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [thaw(item) for item in value]
    return value


def stub_describe(stub, metadata):
    stub.add_response("describe_key", {"KeyMetadata": metadata}, {"KeyId": metadata["KeyId"]})


def collect_all(client):
    return {entry.key: entry for entry in KmsCollector().collect(make_ctx(client))}


def collect_keys(client):
    return collect_all(client)["kms/keys"]


class TestKeyInventory:
    def test_keys_merges_paginated_list_and_describes_each_key(self, session):
        client, stub = stubbed_client(session, "kms", REGION)
        stub_list_keys(stub, [KEY_ID_1], next_marker="m1")
        stub_list_keys(stub, [KEY_ID_2], marker="m1")
        stub.add_response("describe_key", {"KeyMetadata": key_metadata()}, {"KeyId": KEY_ID_1})
        stub.add_response(
            "describe_key",
            {"KeyMetadata": key_metadata(KEY_ID_2, ARN_2, KeyManager="AWS")},
            {"KeyId": KEY_ID_2},
        )

        entry = collect_keys(client)

        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        assert entry.api_calls == ("kms:ListKeys", "kms:DescribeKey")
        records = [dict(record) for record in entry.data]
        assert [record["KeyId"] for record in records] == [KEY_ID_1, KEY_ID_2]
        first = records[0]
        assert first["Status"] == "collected"
        assert first["Arn"] == ARN_1
        assert first["KeyManager"] == "CUSTOMER"
        assert first["KeyState"] == "Enabled"
        assert first["Origin"] == "AWS_KMS"
        assert first["KeySpec"] == "SYMMETRIC_DEFAULT"
        assert first["MultiRegion"] is False
        assert records[1]["KeyManager"] == "AWS"

    def test_describe_key_access_denied_is_recorded_per_key(self, session):
        client, stub = stubbed_client(session, "kms", REGION)
        stub_list_keys(stub, [KEY_ID_1, KEY_ID_2])
        stub.add_response("describe_key", {"KeyMetadata": key_metadata()}, {"KeyId": KEY_ID_1})
        stub.add_client_error(
            "describe_key",
            service_error_code="AccessDeniedException",
            service_message="denied",
            expected_params={"KeyId": KEY_ID_2},
        )

        entry = collect_keys(client)

        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        records = [dict(record) for record in entry.data]
        assert records[0]["Status"] == "collected"
        assert records[0]["KeyState"] == "Enabled"
        failed = records[1]
        assert failed["KeyId"] == KEY_ID_2
        assert failed["Status"] == "access_denied"
        assert failed["ErrorCode"] == "AccessDeniedException"
        assert failed.get("KeyState") is None

    def test_list_keys_failure_classifies_the_whole_entry(self, session):
        client, stub = stubbed_client(session, "kms", REGION)
        stub.add_client_error(
            "list_keys", service_error_code="AccessDeniedException", service_message="denied"
        )

        entry = collect_keys(client)

        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.access_denied
        assert entry.data is None
        assert entry.error_code == "AccessDeniedException"

    def test_account_without_keys_is_collected_empty(self, session):
        client, stub = stubbed_client(session, "kms", REGION)
        stub_list_keys(stub, [])

        entry = collect_keys(client)

        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        assert list(entry.data) == []


def run_with_inventory(stub_setup, method, session):
    """Stub list_keys + describe_key calls, run _keys, then ``method(entry)``."""
    client, stub = stubbed_client(session, "kms", REGION)
    stub_setup(stub)
    collector = KmsCollector()
    ctx = make_ctx(client)
    keys_entry = collector._keys(ctx, client, REGION)
    return client, stub, keys_entry, method(collector, ctx, client, keys_entry)


class TestRotationStatus:
    def test_rotation_is_queried_only_for_eligible_keys(self, session):
        def setup(stub):
            stub_list_keys(stub, [KEY_ID_1, KEY_ID_2, KEY_ID_3, KEY_ID_4, KEY_ID_5])
            stub_describe(stub, key_metadata())
            stub_describe(stub, key_metadata(KEY_ID_2, arn(KEY_ID_2), Origin="EXTERNAL"))
            stub_describe(stub, key_metadata(KEY_ID_3, arn(KEY_ID_3), KeyManager="AWS"))
            stub_describe(stub, key_metadata(KEY_ID_4, arn(KEY_ID_4), KeyState="Disabled"))
            stub_describe(stub, key_metadata(KEY_ID_5, arn(KEY_ID_5), KeySpec="RSA_2048"))
            stub.add_response(
                "get_key_rotation_status",
                {"KeyRotationEnabled": True, "RotationPeriodInDays": 365},
                {"KeyId": KEY_ID_1},
            )

        client, stub, _, rotation = run_with_inventory(
            setup, lambda c, ctx, cl, entry: c._rotation_status(ctx, cl, REGION, entry), session
        )

        # assert_no_pending_responses plus the absence of extra stubs proves no
        # rotation call happened for the four ineligible keys.
        stub.assert_no_pending_responses()
        assert rotation.status is CollectionStatus.collected
        records = [dict(record) for record in rotation.data]
        assert [record["KeyId"] for record in records] == [KEY_ID_1]
        assert records[0]["Status"] == "collected"
        assert records[0]["KeyRotationEnabled"] is True
        assert records[0]["RotationPeriodInDays"] == 365

    def test_rotation_access_denied_is_recorded_per_key(self, session):
        def setup(stub):
            stub_list_keys(stub, [KEY_ID_1, KEY_ID_2])
            stub_describe(stub, key_metadata())
            stub_describe(stub, key_metadata(KEY_ID_2, ARN_2))
            stub.add_response(
                "get_key_rotation_status", {"KeyRotationEnabled": False}, {"KeyId": KEY_ID_1}
            )
            stub.add_client_error(
                "get_key_rotation_status",
                service_error_code="AccessDeniedException",
                service_message="denied",
                expected_params={"KeyId": KEY_ID_2},
            )

        _, stub, _, rotation = run_with_inventory(
            setup, lambda c, ctx, cl, entry: c._rotation_status(ctx, cl, REGION, entry), session
        )

        stub.assert_no_pending_responses()
        assert rotation.status is CollectionStatus.collected
        records = [dict(record) for record in rotation.data]
        assert records[0]["Status"] == "collected"
        assert records[0]["KeyRotationEnabled"] is False
        assert records[1]["KeyId"] == KEY_ID_2
        assert records[1]["Status"] == "access_denied"
        assert records[1]["ErrorCode"] == "AccessDeniedException"
        assert records[1].get("KeyRotationEnabled") is None

    def test_rotation_reports_dependency_error_when_inventory_failed(self, session):
        client, stub = stubbed_client(session, "kms", REGION)
        stub.add_client_error(
            "list_keys", service_error_code="AccessDeniedException", service_message="denied"
        )
        collector = KmsCollector()
        ctx = make_ctx(client)
        keys_entry = collector._keys(ctx, client, REGION)

        rotation = collector._rotation_status(ctx, client, REGION, keys_entry)

        stub.assert_no_pending_responses()
        assert keys_entry.status is CollectionStatus.access_denied
        assert rotation.status is CollectionStatus.error
        assert rotation.error_code == "DependencyNotCollected"
        assert "kms/keys" in (rotation.error_message or "")


class TestKeyPolicies:
    def test_key_policies_paginates_and_parses_documents(self, session):
        def setup(stub):
            stub_list_keys(stub, [KEY_ID_1])
            stub_describe(stub, key_metadata())
            stub.add_response(
                "list_key_policies",
                {"PolicyNames": ["default"], "Truncated": True, "NextMarker": "m1"},
                {"KeyId": KEY_ID_1},
            )
            stub.add_response(
                "list_key_policies",
                {"PolicyNames": ["additional"], "Truncated": False},
                {"KeyId": KEY_ID_1, "Marker": "m1"},
            )
            stub.add_response(
                "get_key_policy",
                {"Policy": json.dumps(POLICY_DOC)},
                {"KeyId": KEY_ID_1, "PolicyName": "default"},
            )
            stub.add_response(
                "get_key_policy",
                {"Policy": json.dumps(POLICY_DOC)},
                {"KeyId": KEY_ID_1, "PolicyName": "additional"},
            )

        _, stub, _, policies = run_with_inventory(
            setup, lambda c, ctx, cl, entry: c._key_policies(ctx, cl, REGION, entry), session
        )

        stub.assert_no_pending_responses()
        assert policies.status is CollectionStatus.collected
        records = [dict(record) for record in policies.data]
        assert records[0]["KeyId"] == KEY_ID_1
        assert records[0]["Status"] == "collected"
        names = [dict(policy) for policy in records[0]["Policies"]]
        assert [policy["PolicyName"] for policy in names] == ["default", "additional"]
        assert names[0]["Status"] == "collected"
        assert thaw(names[0]["Document"]) == POLICY_DOC

    def test_get_key_policy_denied_on_one_key_keeps_the_others(self, session):
        def setup(stub):
            stub_list_keys(stub, [KEY_ID_1, KEY_ID_2])
            stub_describe(stub, key_metadata())
            stub.add_client_error(
                "describe_key",
                service_error_code="AccessDeniedException",
                service_message="denied",
                expected_params={"KeyId": KEY_ID_2},
            )
            stub.add_response(
                "list_key_policies",
                {"PolicyNames": ["default"], "Truncated": False},
                {"KeyId": KEY_ID_1},
            )
            stub.add_response(
                "get_key_policy",
                {"Policy": json.dumps(POLICY_DOC)},
                {"KeyId": KEY_ID_1, "PolicyName": "default"},
            )
            # Key 2 failed DescribeKey but its policies are still attempted.
            stub.add_response(
                "list_key_policies",
                {"PolicyNames": ["default"], "Truncated": False},
                {"KeyId": KEY_ID_2},
            )
            stub.add_client_error(
                "get_key_policy",
                service_error_code="AccessDeniedException",
                service_message="denied",
                expected_params={"KeyId": KEY_ID_2, "PolicyName": "default"},
            )

        _, stub, _, policies = run_with_inventory(
            setup, lambda c, ctx, cl, entry: c._key_policies(ctx, cl, REGION, entry), session
        )

        stub.assert_no_pending_responses()
        assert policies.status is CollectionStatus.collected
        records = [dict(record) for record in policies.data]
        first = [dict(policy) for policy in records[0]["Policies"]]
        assert first[0]["Status"] == "collected"
        assert records[1]["KeyId"] == KEY_ID_2
        assert records[1]["Status"] == "collected"
        denied = [dict(policy) for policy in records[1]["Policies"]]
        assert denied[0]["Status"] == "access_denied"
        assert denied[0]["ErrorCode"] == "AccessDeniedException"

    def test_unparsable_policy_keeps_raw_as_parse_error(self, session):
        def setup(stub):
            stub_list_keys(stub, [KEY_ID_1])
            stub_describe(stub, key_metadata())
            stub.add_response(
                "list_key_policies",
                {"PolicyNames": ["default"], "Truncated": False},
                {"KeyId": KEY_ID_1},
            )
            stub.add_response(
                "get_key_policy",
                {"Policy": "{not json"},
                {"KeyId": KEY_ID_1, "PolicyName": "default"},
            )

        _, stub, _, policies = run_with_inventory(
            setup, lambda c, ctx, cl, entry: c._key_policies(ctx, cl, REGION, entry), session
        )

        stub.assert_no_pending_responses()
        assert policies.status is CollectionStatus.collected
        record = dict(next(iter(policies.data)))
        policy = dict(record["Policies"][0])
        assert policy["Status"] == "parse_error"
        assert policy["Raw"] == "{not json"
        assert policy["ParseError"]
        assert policy.get("Document") is None

    def test_missing_policy_is_recorded_as_not_found(self, session):
        def setup(stub):
            stub_list_keys(stub, [KEY_ID_1])
            stub_describe(stub, key_metadata())
            stub.add_response(
                "list_key_policies",
                {"PolicyNames": ["vanished"], "Truncated": False},
                {"KeyId": KEY_ID_1},
            )
            stub.add_client_error(
                "get_key_policy",
                service_error_code="NotFoundException",
                service_message="gone",
                expected_params={"KeyId": KEY_ID_1, "PolicyName": "vanished"},
            )

        _, stub, _, policies = run_with_inventory(
            setup, lambda c, ctx, cl, entry: c._key_policies(ctx, cl, REGION, entry), session
        )

        stub.assert_no_pending_responses()
        record = dict(next(iter(policies.data)))
        policy = dict(record["Policies"][0])
        assert policy["Status"] == "not_found"
        assert policy["ErrorCode"] == "NotFoundException"

    def test_list_key_policies_denied_is_recorded_per_key(self, session):
        def setup(stub):
            stub_list_keys(stub, [KEY_ID_1, KEY_ID_2])
            stub_describe(stub, key_metadata())
            stub_describe(stub, key_metadata(KEY_ID_2, ARN_2))
            stub.add_response(
                "list_key_policies",
                {"PolicyNames": ["default"], "Truncated": False},
                {"KeyId": KEY_ID_1},
            )
            stub.add_response(
                "get_key_policy",
                {"Policy": json.dumps(POLICY_DOC)},
                {"KeyId": KEY_ID_1, "PolicyName": "default"},
            )
            stub.add_client_error(
                "list_key_policies",
                service_error_code="AccessDeniedException",
                service_message="denied",
                expected_params={"KeyId": KEY_ID_2},
            )

        _, stub, _, policies = run_with_inventory(
            setup, lambda c, ctx, cl, entry: c._key_policies(ctx, cl, REGION, entry), session
        )

        stub.assert_no_pending_responses()
        records = [dict(record) for record in policies.data]
        assert records[0]["Status"] == "collected"
        assert records[1]["KeyId"] == KEY_ID_2
        assert records[1]["Status"] == "access_denied"
        assert records[1].get("Policies") is None

    def test_policies_report_dependency_error_when_inventory_failed(self, session):
        client, stub = stubbed_client(session, "kms", REGION)
        stub.add_client_error(
            "list_keys", service_error_code="AccessDeniedException", service_message="denied"
        )
        collector = KmsCollector()
        ctx = make_ctx(client)
        keys_entry = collector._keys(ctx, client, REGION)

        policies = collector._key_policies(ctx, client, REGION, keys_entry)

        stub.assert_no_pending_responses()
        assert policies.status is CollectionStatus.error
        assert policies.error_code == "DependencyNotCollected"


GRANT = {
    "GrantId": "073d6bb0d0d44c1e2a4e7d34a02a74fc8e6f750a3d9d3a3d3a4a2d6f4a4d6f75",
    "GranteePrincipal": "arn:aws:iam::123456789012:role/consumer",
    "IssuingAccount": f"arn:aws:iam::{ACCOUNT}:root",
    "Operations": ["Decrypt", "GenerateDataKey"],
    "Constraints": {"EncryptionContextEquals": {"service": "storage"}},
    "CreationDate": "2026-02-01T00:00:00+00:00",
}


class TestGrants:
    def test_grants_paginate_and_carry_key_id_and_constraints(self, session):
        def setup(stub):
            stub_list_keys(stub, [KEY_ID_1])
            stub_describe(stub, key_metadata())
            stub.add_response(
                "list_grants",
                {"Grants": [dict(GRANT)], "Truncated": True, "NextMarker": "m1"},
                {"KeyId": KEY_ID_1},
            )
            second = dict(GRANT, GrantId="b" * 64)
            stub.add_response(
                "list_grants",
                {"Grants": [second], "Truncated": False},
                {"KeyId": KEY_ID_1, "Marker": "m1"},
            )

        _, stub, _, grants = run_with_inventory(
            setup, lambda c, ctx, cl, entry: c._grants(ctx, cl, REGION, entry), session
        )

        stub.assert_no_pending_responses()
        assert grants.status is CollectionStatus.collected
        records = [dict(record) for record in grants.data]
        assert records[0]["KeyId"] == KEY_ID_1
        assert records[0]["Status"] == "collected"
        items = [thaw(grant) for grant in records[0]["Grants"]]
        assert len(items) == 2
        assert items[0]["KeyId"] == KEY_ID_1
        assert items[0]["GrantId"] == GRANT["GrantId"]
        assert items[0]["Constraints"] == {"EncryptionContextEquals": {"service": "storage"}}
        assert items[0]["Operations"] == ["Decrypt", "GenerateDataKey"]
        assert items[1]["GrantId"] == "b" * 64

    def test_list_grants_access_denied_is_recorded_per_key(self, session):
        def setup(stub):
            stub_list_keys(stub, [KEY_ID_1, KEY_ID_2])
            stub_describe(stub, key_metadata())
            stub_describe(stub, key_metadata(KEY_ID_2, ARN_2))
            stub.add_response(
                "list_grants", {"Grants": [dict(GRANT)], "Truncated": False}, {"KeyId": KEY_ID_1}
            )
            stub.add_client_error(
                "list_grants",
                service_error_code="AccessDeniedException",
                service_message="denied",
                expected_params={"KeyId": KEY_ID_2},
            )

        _, stub, _, grants = run_with_inventory(
            setup, lambda c, ctx, cl, entry: c._grants(ctx, cl, REGION, entry), session
        )

        stub.assert_no_pending_responses()
        records = [dict(record) for record in grants.data]
        assert records[0]["Status"] == "collected"
        assert len(records[0]["Grants"]) == 1
        assert records[1]["KeyId"] == KEY_ID_2
        assert records[1]["Status"] == "access_denied"
        assert records[1].get("Grants") is None

    def test_zero_grants_is_collected_empty(self, session):
        def setup(stub):
            stub_list_keys(stub, [KEY_ID_1])
            stub_describe(stub, key_metadata())
            stub.add_response(
                "list_grants", {"Grants": [], "Truncated": False}, {"KeyId": KEY_ID_1}
            )

        _, stub, _, grants = run_with_inventory(
            setup, lambda c, ctx, cl, entry: c._grants(ctx, cl, REGION, entry), session
        )

        stub.assert_no_pending_responses()
        assert grants.status is CollectionStatus.collected
        record = dict(next(iter(grants.data)))
        assert list(record["Grants"]) == []

    def test_grants_report_dependency_error_when_inventory_failed(self, session):
        client, stub = stubbed_client(session, "kms", REGION)
        stub.add_client_error(
            "list_keys", service_error_code="AccessDeniedException", service_message="denied"
        )
        collector = KmsCollector()
        ctx = make_ctx(client)
        keys_entry = collector._keys(ctx, client, REGION)

        grants = collector._grants(ctx, client, REGION, keys_entry)

        stub.assert_no_pending_responses()
        assert grants.status is CollectionStatus.error
        assert grants.error_code == "DependencyNotCollected"


class TestRegistration:
    def test_registered_in_default_collectors(self):
        from drystone.collect.aws import default_collectors

        collectors = list(default_collectors())
        assert any(isinstance(collector, KmsCollector) for collector in collectors)
        keys = {key for collector in collectors for key in collector.produces}
        assert {
            "kms/keys",
            "kms/key_rotation_status",
            "kms/key_policies",
            "kms/grants",
        } <= keys

    def test_run_collectors_produces_four_entries_per_region(self, session):
        from drystone.collect.base import run_collectors

        west, west_stub = stubbed_client(session, "kms", "eu-west-1")
        stub_list_keys(west_stub, [KEY_ID_1])
        stub_describe(west_stub, key_metadata())
        west_stub.add_response(
            "get_key_rotation_status", {"KeyRotationEnabled": True}, {"KeyId": KEY_ID_1}
        )
        west_stub.add_response(
            "list_key_policies",
            {"PolicyNames": ["default"], "Truncated": False},
            {"KeyId": KEY_ID_1},
        )
        west_stub.add_response(
            "get_key_policy",
            {"Policy": json.dumps(POLICY_DOC)},
            {"KeyId": KEY_ID_1, "PolicyName": "default"},
        )
        west_stub.add_response(
            "list_grants", {"Grants": [], "Truncated": False}, {"KeyId": KEY_ID_1}
        )
        east, east_stub = stubbed_client(session, "kms", "us-east-1")
        stub_list_keys(east_stub, [])

        ctx = CollectionContext(
            session=RoutingSession({"eu-west-1": west, "us-east-1": east}),
            account_id=ACCOUNT,
            partition="aws",
            regions=("eu-west-1", "us-east-1"),
            clock=lambda: FIXED_TIME,
        )
        snapshot = run_collectors(ctx, [KmsCollector()])

        west_stub.assert_no_pending_responses()
        east_stub.assert_no_pending_responses()
        by_pair = {(entry.key, entry.region): entry for entry in snapshot.entries}
        expected_keys = {
            "kms/keys",
            "kms/key_rotation_status",
            "kms/key_policies",
            "kms/grants",
        }
        assert set(by_pair) == {(key, region) for key in expected_keys for region in ctx.regions}
        assert all(entry.status is CollectionStatus.collected for entry in by_pair.values())
        west_keys = [dict(record) for record in by_pair[("kms/keys", "eu-west-1")].data]
        assert [record["KeyId"] for record in west_keys] == [KEY_ID_1]
        assert list(by_pair[("kms/keys", "us-east-1")].data) == []
