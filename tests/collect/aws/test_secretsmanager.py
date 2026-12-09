"""Tests for the regional SecretsManager collector (botocore Stubber only, no network)."""

import json
from datetime import UTC, datetime

from drystone.collect.aws.secretsmanager import SecretsManagerCollector
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus

from ..conftest import FIXED_TIME, stubbed_client

ACCOUNT = "123456789012"
REGION = "us-east-1"
NAME_1 = "prod/db-password"
NAME_2 = "prod/api-key"
NAME_3 = "replica/db-password"
ARN_1 = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:{NAME_1}-Ab1Cd2"
ARN_2 = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:{NAME_2}-Ef3Gh4"
ARN_3 = f"arn:aws:secretsmanager:eu-west-1:{ACCOUNT}:secret:{NAME_3}-Ij5Kl6"
CMK_ARN = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/11111111-1111-1111-1111-111111111111"
ROTATED = datetime(2026, 9, 1, 10, 0, tzinfo=UTC)
VERSION_ID = "0123456789abcdef0123456789abcdef"

POLICY_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "secretsmanager:*"}],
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


def thaw(value):
    """Recursively convert EvidenceEntry's frozen mappingproxy/tuple back to plain data."""
    from collections.abc import Mapping

    if isinstance(value, Mapping):
        return {key: thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [thaw(item) for item in value]
    return value


def secret(name=NAME_1, arn=ARN_1, **overrides):
    """A complete SecretListEntry: every check-relevant field present."""
    entry = {
        "ARN": arn,
        "Name": name,
        "Description": "database password",
        "KmsKeyId": CMK_ARN,
        "RotationEnabled": True,
        "RotationRules": {"AutomaticallyAfterDays": 30},
        "RotationLambdaARN": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:rotate",
        "LastRotatedDate": ROTATED,
        "LastChangedDate": ROTATED,
        "LastAccessedDate": ROTATED,
        "Tags": [{"Key": "Owner", "Value": "team-a"}],
        "SecretVersionsToStages": {VERSION_ID: ["AWSCURRENT"]},
    }
    entry.update(overrides)
    return entry


def stub_list_secrets(stub, secrets, *, token=None, next_token=None):
    response = {"SecretList": secrets}
    if next_token is not None:
        response["NextToken"] = next_token
    expected = {"IncludePlannedDeletion": True}
    if token is not None:
        expected["NextToken"] = token
    stub.add_response("list_secrets", response, expected)


def collect_all(client):
    return {entry.key: entry for entry in SecretsManagerCollector().collect(make_ctx(client))}


def collect_secrets(client):
    return collect_all(client)["secretsmanager/secrets"]


class TestSecretsInventory:
    def test_secrets_merges_pages_and_keeps_catalog_fields(self, session):
        client, stub = stubbed_client(session, "secretsmanager", REGION)
        stub_list_secrets(stub, [secret()], next_token="t1")
        stub_list_secrets(stub, [secret(NAME_2, ARN_2)], token="t1")

        entry = collect_secrets(client)

        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        assert entry.region == REGION
        assert entry.api_calls == ("secretsmanager:ListSecrets",)
        records = [dict(record) for record in entry.data]
        assert [record["ARN"] for record in records] == [ARN_1, ARN_2]
        first = records[0]
        assert first["Name"] == NAME_1
        assert first["Description"] == "database password"
        assert first["KmsKeyId"] == CMK_ARN
        assert first["RotationEnabled"] is True
        assert thaw(first["RotationRules"]) == {"AutomaticallyAfterDays": 30}
        assert first["RotationLambdaARN"].endswith(":function:rotate")
        # Dates are serialized as ISO 8601 UTC strings, never datetime objects.
        assert first["LastRotatedDate"] == "2026-09-01T10:00:00Z"
        assert first["LastChangedDate"] == "2026-09-01T10:00:00Z"
        assert first["LastAccessedDate"] == "2026-09-01T10:00:00Z"
        assert thaw(first["Tags"]) == [{"Key": "Owner", "Value": "team-a"}]
        assert thaw(first["SecretVersionsToStages"]) == {VERSION_ID: ["AWSCURRENT"]}

    def test_rotation_lifecycle_fields_are_preserved_as_metadata(self, session):
        client, stub = stubbed_client(session, "secretsmanager", REGION)
        created = datetime(2024, 1, 1, tzinfo=UTC)
        deleted = datetime(2026, 10, 1, tzinfo=UTC)
        stub_list_secrets(
            stub,
            [secret(CreatedDate=created, DeletedDate=deleted, OwningService="rds.amazonaws.com")],
        )

        entry = collect_secrets(client)

        stub.assert_no_pending_responses()
        record = dict(entry.data[0])
        assert record["CreatedDate"] == "2024-01-01T00:00:00Z"
        assert record["DeletedDate"] == "2026-10-01T00:00:00Z"
        assert record["OwningService"] == "rds.amazonaws.com"

    def test_absent_fields_stay_absent_without_sentinels(self, session):
        client, stub = stubbed_client(session, "secretsmanager", REGION)
        stub_list_secrets(stub, [{"ARN": ARN_1, "Name": NAME_1}])

        entry = collect_secrets(client)

        stub.assert_no_pending_responses()
        record = dict(next(iter(entry.data)))
        assert record["ARN"] == ARN_1
        for field in ("Description", "KmsKeyId", "RotationRules", "PrimaryRegion"):
            assert field not in record

    def test_no_datetime_objects_survive_in_the_entry(self, session):
        client, stub = stubbed_client(session, "secretsmanager", REGION)
        stub_list_secrets(stub, [secret()])

        entry = collect_secrets(client)

        def walk(value):
            if isinstance(value, datetime):
                raise AssertionError("datetime object left in evidence data")
            if isinstance(value, dict):
                [walk(item) for item in value.values()]
            elif isinstance(value, (list, tuple)):
                [walk(item) for item in value]

        walk(thaw(entry.data))

    def test_list_secrets_failure_classifies_the_whole_entry(self, session):
        client, stub = stubbed_client(session, "secretsmanager", REGION)
        stub.add_client_error(
            "list_secrets", service_error_code="AccessDeniedException", service_message="denied"
        )

        entry = collect_secrets(client)

        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.access_denied
        assert entry.data is None
        assert entry.error_code == "AccessDeniedException"

    def test_account_without_secrets_is_collected_empty(self, session):
        client, stub = stubbed_client(session, "secretsmanager", REGION)
        stub_list_secrets(stub, [])

        entry = collect_secrets(client)

        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        assert list(entry.data) == []


def run_with_inventory(stub_setup, method, session):
    """Stub list_secrets, run _secrets, then ``method(inventory_entry)``."""
    client, stub = stubbed_client(session, "secretsmanager", REGION)
    stub_setup(stub)
    collector = SecretsManagerCollector()
    ctx = make_ctx(client)
    inventory = collector._secrets(ctx, client, REGION)
    return client, stub, inventory, method(collector, ctx, client, inventory)


class TestSecretDetails:
    def test_enrichment_preserves_rotation_lifecycle_fields(self, session):
        incomplete = secret()
        del incomplete["Description"]
        created = datetime(2024, 1, 1, tzinfo=UTC)
        deleted = datetime(2026, 10, 1, tzinfo=UTC)

        def setup(stub):
            stub_list_secrets(stub, [incomplete])
            stub.add_response(
                "describe_secret",
                {
                    "ARN": ARN_1,
                    "Name": NAME_1,
                    "CreatedDate": created,
                    "DeletedDate": deleted,
                    "OwningService": "rds.amazonaws.com",
                },
                {"SecretId": ARN_1},
            )

        _, stub, _, details = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._secret_details(ctx, cl, REGION, e), session
        )
        stub.assert_no_pending_responses()
        record = thaw(details.data)[ARN_1]["Data"]
        assert record["CreatedDate"] == "2024-01-01T00:00:00Z"
        assert record["DeletedDate"] == "2026-10-01T00:00:00Z"
        assert record["OwningService"] == "rds.amazonaws.com"

    def test_details_called_only_for_replica_or_missing_metadata(self, session):
        incomplete = secret(NAME_2, ARN_2)
        del incomplete["KmsKeyId"]
        replica = secret(NAME_3, ARN_3, PrimaryRegion="eu-west-1")

        def setup(stub):
            stub_list_secrets(stub, [secret(), incomplete, replica])
            stub.add_response(
                "describe_secret",
                {"ARN": ARN_2, "Name": NAME_2, "KmsKeyId": CMK_ARN},
                {"SecretId": ARN_2},
            )
            stub.add_response(
                "describe_secret",
                {
                    "ARN": ARN_3,
                    "Name": NAME_3,
                    "PrimaryRegion": "eu-west-1",
                    "ReplicationStatus": [
                        {
                            "Region": "eu-west-1",
                            "Status": "InSync",
                            "KmsKeyId": CMK_ARN,
                            "LastAccessedDate": ROTATED,
                        }
                    ],
                },
                {"SecretId": ARN_3},
            )

        _, stub, _, details = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._secret_details(ctx, cl, REGION, e), session
        )

        # No pending responses plus only two stubs proves DescribeSecret was
        # NOT called for the complete, non-replica secret (ARN_1).
        stub.assert_no_pending_responses()
        assert details.key == "secretsmanager/secret_details"
        assert details.status is CollectionStatus.collected
        data = thaw(details.data)
        assert set(data) == {ARN_2, ARN_3}
        confirmed = data[ARN_2]
        assert confirmed["Status"] == "collected"
        assert confirmed["Data"]["KmsKeyId"] == CMK_ARN
        replication = data[ARN_3]
        assert replication["Status"] == "collected"
        assert replication["Data"]["PrimaryRegion"] == "eu-west-1"
        status = replication["Data"]["ReplicationStatus"][0]
        assert status["Status"] == "InSync"
        assert status["LastAccessedDate"] == "2026-09-01T10:00:00Z"

    def test_details_access_denied_per_arn_keeps_the_others(self, session):
        missing_a = secret()
        del missing_a["Description"]
        missing_b = secret(NAME_2, ARN_2)
        del missing_b["Description"]

        def setup(stub):
            stub_list_secrets(stub, [missing_a, missing_b])
            stub.add_response(
                "describe_secret",
                {"ARN": ARN_1, "Name": NAME_1, "Description": "database password"},
                {"SecretId": ARN_1},
            )
            stub.add_client_error(
                "describe_secret",
                service_error_code="AccessDeniedException",
                service_message="denied",
                expected_params={"SecretId": ARN_2},
            )

        _, stub, _, details = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._secret_details(ctx, cl, REGION, e), session
        )

        stub.assert_no_pending_responses()
        assert details.status is CollectionStatus.collected
        data = thaw(details.data)
        assert data[ARN_1]["Status"] == "collected"
        assert data[ARN_1]["Data"]["Description"] == "database password"
        assert data[ARN_2]["Status"] == "access_denied"
        assert data[ARN_2]["ErrorCode"] == "AccessDeniedException"
        assert "Data" not in data[ARN_2]

    def test_details_report_dependency_error_when_inventory_failed(self, session):
        client, stub = stubbed_client(session, "secretsmanager", REGION)
        stub.add_client_error(
            "list_secrets", service_error_code="AccessDeniedException", service_message="denied"
        )
        collector = SecretsManagerCollector()
        ctx = make_ctx(client)
        inventory = collector._secrets(ctx, client, REGION)

        details = collector._secret_details(ctx, client, REGION, inventory)

        stub.assert_no_pending_responses()
        assert inventory.status is CollectionStatus.access_denied
        assert details.status is CollectionStatus.error
        assert details.error_code == "DependencyNotCollected"


class TestResourcePolicies:
    def test_resource_policy_parsed_per_arn(self, session):
        def setup(stub):
            stub_list_secrets(stub, [secret(), secret(NAME_2, ARN_2)])
            for arn, name in ((ARN_1, NAME_1), (ARN_2, NAME_2)):
                stub.add_response(
                    "get_resource_policy",
                    {"ARN": arn, "Name": name, "ResourcePolicy": json.dumps(POLICY_DOC)},
                    {"SecretId": arn},
                )

        _, stub, _, policies = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._resource_policies(ctx, cl, REGION, e), session
        )

        stub.assert_no_pending_responses()
        assert policies.key == "secretsmanager/resource_policies"
        assert policies.status is CollectionStatus.collected
        data = thaw(policies.data)
        assert set(data) == {ARN_1, ARN_2}
        assert data[ARN_1]["Status"] == "collected"
        assert data[ARN_1]["Document"] == POLICY_DOC

    def test_absent_policy_is_confirmed_absent(self, session):
        def setup(stub):
            stub_list_secrets(stub, [secret()])
            stub.add_response(
                "get_resource_policy", {"ARN": ARN_1, "Name": NAME_1}, {"SecretId": ARN_1}
            )

        _, stub, _, policies = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._resource_policies(ctx, cl, REGION, e), session
        )

        stub.assert_no_pending_responses()
        data = thaw(policies.data)
        assert data[ARN_1]["Status"] == "absent"
        assert "Document" not in data[ARN_1]

    def test_policy_denied_on_one_secret_keeps_the_others(self, session):
        def setup(stub):
            stub_list_secrets(stub, [secret(), secret(NAME_2, ARN_2)])
            stub.add_response(
                "get_resource_policy",
                {"ARN": ARN_1, "Name": NAME_1, "ResourcePolicy": json.dumps(POLICY_DOC)},
                {"SecretId": ARN_1},
            )
            stub.add_client_error(
                "get_resource_policy",
                service_error_code="AccessDeniedException",
                service_message="denied",
                expected_params={"SecretId": ARN_2},
            )

        _, stub, _, policies = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._resource_policies(ctx, cl, REGION, e), session
        )

        stub.assert_no_pending_responses()
        data = thaw(policies.data)
        assert data[ARN_1]["Status"] == "collected"
        assert data[ARN_2]["Status"] == "access_denied"
        assert data[ARN_2]["ErrorCode"] == "AccessDeniedException"

    def test_unparsable_policy_keeps_raw_as_parse_error(self, session):
        def setup(stub):
            stub_list_secrets(stub, [secret()])
            stub.add_response(
                "get_resource_policy",
                {"ARN": ARN_1, "Name": NAME_1, "ResourcePolicy": "{not json"},
                {"SecretId": ARN_1},
            )

        _, stub, _, policies = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._resource_policies(ctx, cl, REGION, e), session
        )

        stub.assert_no_pending_responses()
        data = thaw(policies.data)
        assert data[ARN_1]["Status"] == "parse_error"
        assert data[ARN_1]["Raw"] == "{not json"
        assert data[ARN_1]["ParseError"]

    def test_deleted_secret_is_recorded_as_not_found(self, session):
        def setup(stub):
            stub_list_secrets(stub, [secret()])
            stub.add_client_error(
                "get_resource_policy",
                service_error_code="ResourceNotFoundException",
                service_message="gone",
                expected_params={"SecretId": ARN_1},
            )

        _, stub, _, policies = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._resource_policies(ctx, cl, REGION, e), session
        )

        stub.assert_no_pending_responses()
        data = thaw(policies.data)
        assert data[ARN_1]["Status"] == "not_found"
        assert data[ARN_1]["ErrorCode"] == "ResourceNotFoundException"

    def test_policies_report_dependency_error_when_inventory_failed(self, session):
        client, stub = stubbed_client(session, "secretsmanager", REGION)
        stub.add_client_error(
            "list_secrets", service_error_code="AccessDeniedException", service_message="denied"
        )
        collector = SecretsManagerCollector()
        ctx = make_ctx(client)
        inventory = collector._secrets(ctx, client, REGION)

        policies = collector._resource_policies(ctx, client, REGION, inventory)

        stub.assert_no_pending_responses()
        assert policies.status is CollectionStatus.error
        assert policies.error_code == "DependencyNotCollected"


class TestPrivacyAndRegistration:
    def test_planned_deletion_secret_reaches_public_policy_check_and_is_excluded_from_rotation(
        self, session
    ):
        client, stub = stubbed_client(session, "secretsmanager", REGION)
        pending = secret(DeletedDate=datetime(2026, 10, 1, tzinfo=UTC))
        public_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "secretsmanager:GetSecretValue",
                    "Resource": ARN_1,
                }
            ],
        }
        stub_list_secrets(stub, [pending])
        stub.add_response(
            "get_resource_policy",
            {"ARN": ARN_1, "Name": NAME_1, "ResourcePolicy": json.dumps(public_policy)},
            {"SecretId": ARN_1},
        )

        entries = collect_all(client)
        stub.assert_no_pending_responses()
        inventory = thaw(entries["secretsmanager/secrets"].data)

        from drystone.facts.iam.secretsmanager_inventory import is_excluded
        from drystone.facts.iam.secretsmanager_policy import public_access

        assert public_access(public_policy, ARN_1, None)[0] == "FAIL"
        assert is_excluded(inventory[0])

    def test_rejected_policy_of_planned_deletion_secret_gets_clear_status_without_poisoning_others(
        self, session
    ):
        client, stub = stubbed_client(session, "secretsmanager", REGION)
        pending = secret(DeletedDate=datetime(2026, 10, 1, tzinfo=UTC))
        other = secret(NAME_2, ARN_2)
        stub_list_secrets(stub, [pending, other])
        stub.add_client_error(
            "get_resource_policy",
            service_error_code="InvalidRequestException",
            service_message="marked for deletion",
            expected_params={"SecretId": ARN_1},
        )
        stub.add_response(
            "get_resource_policy",
            {"ARN": ARN_2, "Name": NAME_2, "ResourcePolicy": json.dumps(POLICY_DOC)},
            {"SecretId": ARN_2},
        )

        entries = collect_all(client)

        stub.assert_no_pending_responses()
        policies = thaw(entries["secretsmanager/resource_policies"].data)
        assert policies[ARN_1]["Status"] == "pending_deletion"
        assert policies[ARN_1]["ErrorCode"] == "InvalidRequestException"
        assert policies[ARN_2]["Status"] == "collected"

    def test_invalid_request_on_active_secret_keeps_generic_error_status(self, session):
        client, stub = stubbed_client(session, "secretsmanager", REGION)
        stub_list_secrets(stub, [secret()])
        stub.add_client_error(
            "get_resource_policy",
            service_error_code="InvalidRequestException",
            service_message="bad",
            expected_params={"SecretId": ARN_1},
        )

        entries = collect_all(client)

        policies = thaw(entries["secretsmanager/resource_policies"].data)
        assert policies[ARN_1]["Status"] == "error"

    def test_never_calls_secret_value_apis(self, session):
        """Full flow with only metadata APIs stubbed.

        The Stubber raises on any unstubbed operation, so a completed run with
        every record collected proves GetSecretValue/BatchGetSecretValue were
        never called; the source guard below makes the contract explicit.
        """
        import inspect

        import drystone.collect.aws.secretsmanager as module

        client, stub = stubbed_client(session, "secretsmanager", REGION)
        incomplete = secret()
        del incomplete["Description"]
        stub_list_secrets(stub, [incomplete])
        stub.add_response(
            "describe_secret",
            {"ARN": ARN_1, "Name": NAME_1, "Description": "database password"},
            {"SecretId": ARN_1},
        )
        stub.add_response(
            "get_resource_policy",
            {"ARN": ARN_1, "Name": NAME_1, "ResourcePolicy": json.dumps(POLICY_DOC)},
            {"SecretId": ARN_1},
        )

        entries = collect_all(client)

        stub.assert_no_pending_responses()
        assert all(entry.status is CollectionStatus.collected for entry in entries.values())
        assert thaw(entries["secretsmanager/secret_details"].data)[ARN_1]["Status"] == "collected"
        policies = thaw(entries["secretsmanager/resource_policies"].data)
        assert policies[ARN_1]["Status"] == "collected"
        declared = {action for entry in entries.values() for action in entry.api_calls}
        assert declared == {
            "secretsmanager:ListSecrets",
            "secretsmanager:DescribeSecret",
            "secretsmanager:GetResourcePolicy",
        }
        source = inspect.getsource(module).lower()
        assert "get_secret_value" not in source
        assert "batch_get_secret_value" not in source

    def test_registered_in_default_collectors(self):
        from drystone.collect.aws import default_collectors

        collectors = list(default_collectors())
        assert any(isinstance(collector, SecretsManagerCollector) for collector in collectors)
        keys = {key for collector in collectors for key in collector.produces}
        assert {
            "secretsmanager/secrets",
            "secretsmanager/secret_details",
            "secretsmanager/resource_policies",
        } <= keys

    def test_run_collectors_produces_three_entries_per_region(self, session):
        from drystone.collect.base import run_collectors

        west, west_stub = stubbed_client(session, "secretsmanager", "eu-west-1")
        stub_list_secrets(west_stub, [secret()])
        west_stub.add_response(
            "get_resource_policy",
            {"ARN": ARN_1, "Name": NAME_1},
            {"SecretId": ARN_1},
        )
        east, east_stub = stubbed_client(session, "secretsmanager", "us-east-1")
        stub_list_secrets(east_stub, [])

        ctx = CollectionContext(
            session=RoutingSession({"eu-west-1": west, "us-east-1": east}),
            account_id=ACCOUNT,
            partition="aws",
            regions=("eu-west-1", "us-east-1"),
            clock=lambda: FIXED_TIME,
        )
        snapshot = run_collectors(ctx, [SecretsManagerCollector()])

        west_stub.assert_no_pending_responses()
        east_stub.assert_no_pending_responses()
        by_pair = {(entry.key, entry.region): entry for entry in snapshot.entries}
        expected_keys = {
            "secretsmanager/secrets",
            "secretsmanager/secret_details",
            "secretsmanager/resource_policies",
        }
        assert set(by_pair) == {(key, region) for key in expected_keys for region in ctx.regions}
        assert all(entry.status is CollectionStatus.collected for entry in by_pair.values())
        west_secrets = [dict(r) for r in by_pair[("secretsmanager/secrets", "eu-west-1")].data]
        assert [record["ARN"] for record in west_secrets] == [ARN_1]
        # Complete metadata and no replica: no DescribeSecret was needed.
        assert thaw(by_pair[("secretsmanager/secret_details", "eu-west-1")].data) == {}
        assert thaw(by_pair[("secretsmanager/resource_policies", "eu-west-1")].data) == {
            ARN_1: {"Status": "absent"}
        }
        assert list(by_pair[("secretsmanager/secrets", "us-east-1")].data) == []
