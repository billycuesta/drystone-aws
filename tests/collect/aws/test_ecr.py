"""Tests for the regional ECR collector (botocore Stubber only, no network)."""

import json

import pytest

from drystone.collect.aws.ecr import EcrCollector
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus

from ..conftest import FIXED_TIME, stubbed_client

ACCOUNT = "123456789012"
REGION = "us-east-1"
REPO_1 = "service-one"
REPO_2 = "service-two"
ARN_1 = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{REPO_1}"
ARN_2 = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{REPO_2}"
CMK_ARN = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/11111111-1111-1111-1111-111111111111"

POLICY_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "ecr:*"}],
}
LIFECYCLE_DOC = {
    "rules": [
        {
            "rulePriority": 1,
            "selection": {
                "tagStatus": "untagged",
                "sinceImagePushed": {"unit": "days", "count": 14},
            },
            "action": {"type": "expire"},
        }
    ]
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


def repository(name=REPO_1, arn=ARN_1, **overrides):
    repo = {
        "repositoryArn": arn,
        "registryId": ACCOUNT,
        "repositoryName": name,
        "createdAt": "2026-01-01T00:00:00+00:00",
        "imageTagMutability": "IMMUTABLE",
        "imageScanningConfiguration": {"scanOnPush": True},
        "encryptionConfiguration": {"encryptionType": "KMS", "kmsKey": CMK_ARN},
    }
    repo.update(overrides)
    return repo


def stub_describe_repositories(stub, repos, *, token=None, next_token=None):
    response = {"repositories": repos}
    if next_token is not None:
        response["nextToken"] = next_token
    expected = {"nextToken": token} if token is not None else {}
    stub.add_response("describe_repositories", response, expected)


def collect_all(client):
    return {entry.key: entry for entry in EcrCollector().collect(make_ctx(client))}


def stub_images(stub, name=REPO_1, *, token=None, next_token=None, images=None):
    response = {"imageDetails": images if images is not None else []}
    if next_token:
        response["nextToken"] = next_token
    params = {"repositoryName": name}
    if token:
        params["nextToken"] = token
    stub.add_response("describe_images", response, params)


class TestImageEvidence:
    @pytest.mark.parametrize(
        ("scan_status", "expected_counts"),
        [("COMPLETE", {}), ("IN_PROGRESS", None)],
    )
    def test_scan_without_counts_normalizes_only_when_complete(
        self, session, scan_status, expected_counts
    ):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub_describe_repositories(stub, [repository()])
        stub_images(
            stub,
            images=[{"imageDigest": "sha256:clean", "imagePushedAt": "2026-01-01T00:00:00+00:00"}],
        )
        stub.add_response(
            "describe_image_scan_findings",
            {"imageScanStatus": {"status": scan_status}, "imageScanFindings": {}},
            {"repositoryName": REPO_1, "imageId": {"imageDigest": "sha256:clean"}},
        )
        collector = EcrCollector()
        ctx = make_ctx(client)
        repos = collector._repositories(ctx, client, REGION)
        images = collector._images(ctx, client, REGION, repos)
        findings = collector._image_scan_findings(ctx, client, REGION, repos, images)
        stub.assert_no_pending_responses()
        assert findings.data[0]["SeverityCounts"] == expected_counts

    def test_scan_selects_fractional_second_latest_image(self, session):
        from datetime import UTC, datetime

        client, stub = stubbed_client(session, "ecr", REGION)
        stub_describe_repositories(stub, [repository()])
        stub_images(
            stub,
            images=[
                {"imageDigest": "sha256:whole", "imagePushedAt": datetime(2025, 1, 1, tzinfo=UTC)},
                {
                    "imageDigest": "sha256:half",
                    "imagePushedAt": datetime(2025, 1, 1, 0, 0, 0, 500000, tzinfo=UTC),
                },
            ],
        )
        stub.add_response(
            "describe_image_scan_findings",
            {
                "imageScanStatus": {"status": "COMPLETE"},
                "imageScanFindings": {"findingSeverityCounts": {}},
            },
            {"repositoryName": REPO_1, "imageId": {"imageDigest": "sha256:half"}},
        )
        collector = EcrCollector()
        ctx = make_ctx(client)
        repos = collector._repositories(ctx, client, REGION)
        images = collector._images(ctx, client, REGION, repos)
        findings = collector._image_scan_findings(ctx, client, REGION, repos, images)
        stub.assert_no_pending_responses()
        assert findings.data[0]["ImageDigest"] == "sha256:half"

    def test_images_paginate_and_scan_latest_only(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub_describe_repositories(stub, [repository()])
        stub_images(
            stub,
            next_token="next",
            images=[{"imageDigest": "sha256:old", "imagePushedAt": "2025-01-01T00:00:00+00:00"}],
        )
        stub_images(
            stub,
            token="next",
            images=[
                {
                    "imageDigest": "sha256:new",
                    "imagePushedAt": "2026-01-01T00:00:00+00:00",
                    "imageScanStatus": {"status": "COMPLETE"},
                }
            ],
        )
        stub.add_response(
            "describe_image_scan_findings",
            {
                "imageScanStatus": {"status": "COMPLETE"},
                "imageScanFindings": {"findingSeverityCounts": {"MEDIUM": 2}},
                "nextToken": "more",
            },
            {"repositoryName": REPO_1, "imageId": {"imageDigest": "sha256:new"}},
        )
        # Only the first findings page is stubbed: the summary lives there, so the
        # collector must not paginate the rest of the findings list.
        collector = EcrCollector()
        ctx = make_ctx(client)
        repos = collector._repositories(ctx, client, REGION)
        images = collector._images(ctx, client, REGION, repos)
        findings = collector._image_scan_findings(ctx, client, REGION, repos, images)
        stub.assert_no_pending_responses()
        assert images.status is CollectionStatus.collected
        assert [item["ImageDigest"] for item in images.data] == ["sha256:old", "sha256:new"]
        assert findings.data[0]["ImageDigest"] == "sha256:new"
        assert findings.data[0]["Status"] == "collected"
        assert findings.data[0]["SeverityCounts"]["MEDIUM"] == 2

    def test_image_page_failure_keeps_other_repository_evidence(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub_describe_repositories(stub, [repository(), repository(REPO_2, ARN_2)])
        stub.add_client_error(
            "describe_images",
            service_error_code="AccessDeniedException",
            service_message="denied",
            expected_params={"repositoryName": REPO_1},
        )
        stub_images(stub, REPO_2)
        collector = EcrCollector()
        ctx = make_ctx(client)
        repos = collector._repositories(ctx, client, REGION)
        images = collector._images(ctx, client, REGION, repos)
        findings = collector._image_scan_findings(ctx, client, REGION, repos, images)
        stub.assert_no_pending_responses()
        assert images.data[0]["Status"] == "access_denied"
        assert images.data[0]["RepositoryName"] == REPO_1
        assert list(findings.data) == []

    def test_missing_scan_is_evaluable_but_denied_scan_is_not(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub_describe_repositories(stub, [repository(), repository(REPO_2, ARN_2)])
        stub_images(
            stub,
            images=[{"imageDigest": "sha256:one", "imagePushedAt": "2026-01-01T00:00:00+00:00"}],
        )
        stub_images(
            stub,
            REPO_2,
            images=[{"imageDigest": "sha256:two", "imagePushedAt": "2026-01-02T00:00:00+00:00"}],
        )
        stub.add_client_error(
            "describe_image_scan_findings",
            service_error_code="ScanNotFoundException",
            service_message="no scan",
            expected_params={"repositoryName": REPO_1, "imageId": {"imageDigest": "sha256:one"}},
        )
        stub.add_client_error(
            "describe_image_scan_findings",
            service_error_code="AccessDeniedException",
            service_message="denied",
            expected_params={"repositoryName": REPO_2, "imageId": {"imageDigest": "sha256:two"}},
        )
        collector = EcrCollector()
        ctx = make_ctx(client)
        repos = collector._repositories(ctx, client, REGION)
        images = collector._images(ctx, client, REGION, repos)
        findings = collector._image_scan_findings(ctx, client, REGION, repos, images)
        stub.assert_no_pending_responses()
        assert findings.data[0]["ScanStatus"] == "NOT_SCANNED"
        assert findings.data[1]["Status"] == "access_denied"

    def test_empty_inventory_and_failed_inventory(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub_describe_repositories(stub, [])
        collector = EcrCollector()
        ctx = make_ctx(client)
        repos = collector._repositories(ctx, client, REGION)
        images = collector._images(ctx, client, REGION, repos)
        findings = collector._image_scan_findings(ctx, client, REGION, repos, images)
        assert list(images.data) == list(findings.data) == []
        stub.assert_no_pending_responses()


def collect_repositories(client):
    collector = EcrCollector()
    return collector._repositories(make_ctx(client), client, REGION)


class TestRepositoryInventory:
    def test_repositories_merges_pages_and_normalizes_fields(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        repo_missing_mutability = repository(REPO_2, ARN_2)
        del repo_missing_mutability["imageTagMutability"]
        stub_describe_repositories(stub, [repository()], next_token="t1")
        stub_describe_repositories(stub, [repo_missing_mutability], token="t1")

        entry = collect_repositories(client)

        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        assert entry.region == REGION
        assert entry.api_calls == ("ecr:DescribeRepositories",)
        records = [dict(record) for record in entry.data]
        assert [record["RepositoryName"] for record in records] == [REPO_1, REPO_2]
        first = records[0]
        assert first["Status"] == "collected"
        assert first["RepositoryArn"] == ARN_1
        assert first["RegistryId"] == ACCOUNT
        assert first["ImageTagMutability"] == "IMMUTABLE"
        assert first["ScanOnPush"] is True
        assert first["EncryptionType"] == "KMS"
        assert first["KmsKey"] == CMK_ARN
        assert first["CreatedAt"] == "2026-01-01T00:00:00+00:00"
        # Conservative default: a missing field reads as MUTABLE, never as immutable.
        assert records[1]["ImageTagMutability"] == "MUTABLE"

    def test_describe_repositories_failure_classifies_the_whole_entry(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub.add_client_error(
            "describe_repositories",
            service_error_code="AccessDeniedException",
            service_message="denied",
        )

        entry = collect_repositories(client)

        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.access_denied
        assert entry.data is None
        assert entry.error_code == "AccessDeniedException"

    def test_account_without_repositories_is_collected_empty(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub_describe_repositories(stub, [])

        entry = collect_repositories(client)

        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        assert list(entry.data) == []


def run_with_inventory(stub_setup, method, session):
    """Stub describe_repositories, run _repositories, then ``method(entry)``."""
    client, stub = stubbed_client(session, "ecr", REGION)
    stub_setup(stub)
    collector = EcrCollector()
    ctx = make_ctx(client)
    repos_entry = collector._repositories(ctx, client, REGION)
    return client, stub, repos_entry, method(collector, ctx, client, repos_entry)


class TestRepositoryPolicies:
    def test_repository_policy_parsed_per_repo(self, session):
        def setup(stub):
            stub_describe_repositories(stub, [repository()])
            stub.add_response(
                "get_repository_policy",
                {"policyText": json.dumps(POLICY_DOC), "repositoryName": REPO_1},
                {"repositoryName": REPO_1},
            )

        _, stub, _, policy = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._repository_policies(ctx, cl, REGION, e), session
        )

        stub.assert_no_pending_responses()
        assert policy.key == "ecr/repository_policies"
        assert policy.status is CollectionStatus.collected
        record = dict(next(iter(policy.data)))
        assert record["RepositoryName"] == REPO_1
        assert record["Status"] == "collected"
        assert thaw(record["Document"]) == POLICY_DOC

    def test_absent_repository_policy_is_not_found(self, session):
        def setup(stub):
            stub_describe_repositories(stub, [repository()])
            stub.add_client_error(
                "get_repository_policy",
                service_error_code="RepositoryPolicyNotFoundException",
                service_message="no policy",
                expected_params={"repositoryName": REPO_1},
            )

        _, stub, _, policy = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._repository_policies(ctx, cl, REGION, e), session
        )

        stub.assert_no_pending_responses()
        assert policy.status is CollectionStatus.collected
        record = dict(next(iter(policy.data)))
        assert record["Status"] == "not_found"
        assert record["ErrorCode"] == "RepositoryPolicyNotFoundException"
        assert record.get("Document") is None

    def test_policy_denied_on_one_repo_keeps_the_others(self, session):
        def setup(stub):
            stub_describe_repositories(stub, [repository(), repository(REPO_2, ARN_2)])
            stub.add_response(
                "get_repository_policy",
                {"policyText": json.dumps(POLICY_DOC), "repositoryName": REPO_1},
                {"repositoryName": REPO_1},
            )
            stub.add_client_error(
                "get_repository_policy",
                service_error_code="AccessDeniedException",
                service_message="denied",
                expected_params={"repositoryName": REPO_2},
            )

        _, stub, _, policy = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._repository_policies(ctx, cl, REGION, e), session
        )

        stub.assert_no_pending_responses()
        assert policy.status is CollectionStatus.collected
        records = [dict(record) for record in policy.data]
        assert records[0]["RepositoryName"] == REPO_1
        assert records[0]["Status"] == "collected"
        assert records[1]["RepositoryName"] == REPO_2
        assert records[1]["Status"] == "access_denied"
        assert records[1]["ErrorCode"] == "AccessDeniedException"

    def test_unparsable_repository_policy_keeps_raw_as_parse_error(self, session):
        def setup(stub):
            stub_describe_repositories(stub, [repository()])
            stub.add_response(
                "get_repository_policy",
                {"policyText": "{not json", "repositoryName": REPO_1},
                {"repositoryName": REPO_1},
            )

        _, stub, _, policy = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._repository_policies(ctx, cl, REGION, e), session
        )

        stub.assert_no_pending_responses()
        assert policy.status is CollectionStatus.collected
        record = dict(next(iter(policy.data)))
        assert record["Status"] == "parse_error"
        assert record["Raw"] == "{not json"
        assert record["ParseError"]
        assert record.get("Document") is None

    def test_policies_report_dependency_error_when_inventory_failed(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub.add_client_error(
            "describe_repositories",
            service_error_code="AccessDeniedException",
            service_message="denied",
        )
        collector = EcrCollector()
        ctx = make_ctx(client)
        repos_entry = collector._repositories(ctx, client, REGION)

        policy = collector._repository_policies(ctx, client, REGION, repos_entry)

        stub.assert_no_pending_responses()
        assert repos_entry.status is CollectionStatus.access_denied
        assert policy.status is CollectionStatus.error
        assert policy.error_code == "DependencyNotCollected"


class TestLifecyclePolicies:
    def test_lifecycle_policy_parsed_per_repo(self, session):
        def setup(stub):
            stub_describe_repositories(stub, [repository()])
            stub.add_response(
                "get_lifecycle_policy",
                {"lifecyclePolicyText": json.dumps(LIFECYCLE_DOC), "repositoryName": REPO_1},
                {"repositoryName": REPO_1},
            )

        _, stub, _, lifecycle = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._lifecycle_policies(ctx, cl, REGION, e), session
        )

        stub.assert_no_pending_responses()
        assert lifecycle.key == "ecr/lifecycle_policies"
        assert lifecycle.status is CollectionStatus.collected
        record = dict(next(iter(lifecycle.data)))
        assert record["RepositoryName"] == REPO_1
        assert record["Status"] == "collected"
        assert thaw(record["Document"]) == LIFECYCLE_DOC

    def test_absent_lifecycle_policy_is_not_found(self, session):
        def setup(stub):
            stub_describe_repositories(stub, [repository()])
            stub.add_client_error(
                "get_lifecycle_policy",
                service_error_code="LifecyclePolicyNotFoundException",
                service_message="no policy",
                expected_params={"repositoryName": REPO_1},
            )

        _, stub, _, lifecycle = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._lifecycle_policies(ctx, cl, REGION, e), session
        )

        stub.assert_no_pending_responses()
        assert lifecycle.status is CollectionStatus.collected
        record = dict(next(iter(lifecycle.data)))
        assert record["Status"] == "not_found"
        assert record["ErrorCode"] == "LifecyclePolicyNotFoundException"

    def test_lifecycle_denied_on_one_repo_keeps_the_others(self, session):
        def setup(stub):
            stub_describe_repositories(stub, [repository(), repository(REPO_2, ARN_2)])
            stub.add_client_error(
                "get_lifecycle_policy",
                service_error_code="AccessDeniedException",
                service_message="denied",
                expected_params={"repositoryName": REPO_1},
            )
            stub.add_response(
                "get_lifecycle_policy",
                {"lifecyclePolicyText": json.dumps(LIFECYCLE_DOC), "repositoryName": REPO_2},
                {"repositoryName": REPO_2},
            )

        _, stub, _, lifecycle = run_with_inventory(
            setup, lambda c, ctx, cl, e: c._lifecycle_policies(ctx, cl, REGION, e), session
        )

        stub.assert_no_pending_responses()
        records = [dict(record) for record in lifecycle.data]
        assert records[0]["Status"] == "access_denied"
        assert records[1]["RepositoryName"] == REPO_2
        assert records[1]["Status"] == "collected"

    def test_lifecycle_reports_dependency_error_when_inventory_failed(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub.add_client_error(
            "describe_repositories",
            service_error_code="AccessDeniedException",
            service_message="denied",
        )
        collector = EcrCollector()
        ctx = make_ctx(client)
        repos_entry = collector._repositories(ctx, client, REGION)

        lifecycle = collector._lifecycle_policies(ctx, client, REGION, repos_entry)

        stub.assert_no_pending_responses()
        assert lifecycle.status is CollectionStatus.error
        assert lifecycle.error_code == "DependencyNotCollected"


SCANNING_CONFIG = {
    "scanType": "ENHANCED",
    "rules": [
        {
            "scanFrequency": "CONTINUOUS_SCAN",
            "repositoryFilters": [{"filter": "*", "filterType": "WILDCARD"}],
        }
    ],
}


class TestRegistryScanning:
    def test_scanning_configuration_is_normalized(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub.add_response(
            "get_registry_scanning_configuration",
            {"registryId": ACCOUNT, "scanningConfiguration": SCANNING_CONFIG},
            {},
        )

        entry = EcrCollector()._registry_scanning(make_ctx(client), client, REGION)

        stub.assert_no_pending_responses()
        assert entry.key == "ecr/registry_scanning_configuration"
        assert entry.status is CollectionStatus.collected
        assert entry.api_calls == ("ecr:GetRegistryScanningConfiguration",)
        data = thaw(entry.data)
        assert data["ScanType"] == "ENHANCED"
        assert data["Rules"] == [
            {
                "ScanFrequency": "CONTINUOUS_SCAN",
                "RepositoryFilters": [{"filter": "*", "filterType": "WILDCARD"}],
            }
        ]

    def test_feature_disabled_is_collected_as_basic(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub.add_client_error(
            "get_registry_scanning_configuration",
            service_error_code="ValidationException",
            service_message=(
                "GetRegistryScanningConfiguration operation: This feature is disabled"
            ),
        )

        entry = EcrCollector()._registry_scanning(make_ctx(client), client, REGION)

        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        assert thaw(entry.data) == {"ScanType": "BASIC", "Rules": []}

    def test_scanning_access_denied_classifies_the_entry(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub.add_client_error(
            "get_registry_scanning_configuration",
            service_error_code="AccessDeniedException",
            service_message="denied",
        )

        entry = EcrCollector()._registry_scanning(make_ctx(client), client, REGION)

        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.access_denied
        assert entry.data is None
        assert entry.error_code == "AccessDeniedException"

    def test_missing_scanning_configuration_is_an_explicit_error(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub.add_response("get_registry_scanning_configuration", {"registryId": ACCOUNT}, {})

        entry = EcrCollector()._registry_scanning(make_ctx(client), client, REGION)

        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.error
        assert entry.error_code == "MissingResultKey"

    def test_scanning_is_independent_of_the_inventory_failure(self, session):
        client, stub = stubbed_client(session, "ecr", REGION)
        stub.add_client_error(
            "describe_repositories",
            service_error_code="AccessDeniedException",
            service_message="denied",
        )
        stub.add_response(
            "get_registry_scanning_configuration",
            {"registryId": ACCOUNT, "scanningConfiguration": SCANNING_CONFIG},
            {},
        )

        entries = collect_all(client)

        stub.assert_no_pending_responses()
        assert entries["ecr/repositories"].status is CollectionStatus.access_denied
        assert entries["ecr/repository_policies"].error_code == "DependencyNotCollected"
        assert entries["ecr/lifecycle_policies"].error_code == "DependencyNotCollected"
        assert entries["ecr/registry_scanning_configuration"].status is CollectionStatus.collected


class TestRegistration:
    def test_registered_in_default_collectors(self):
        from drystone.collect.aws import default_collectors

        collectors = list(default_collectors())
        assert any(isinstance(collector, EcrCollector) for collector in collectors)
        keys = {key for collector in collectors for key in collector.produces}
        assert {
            "ecr/repositories",
            "ecr/repository_policies",
            "ecr/lifecycle_policies",
            "ecr/registry_scanning_configuration",
            "ecr/images",
            "ecr/image_scan_findings",
        } <= keys

    def test_run_collectors_produces_six_entries_per_region(self, session):
        from drystone.collect.base import run_collectors

        west, west_stub = stubbed_client(session, "ecr", "eu-west-1")
        stub_describe_repositories(west_stub, [repository()])
        west_stub.add_response(
            "get_repository_policy",
            {"policyText": json.dumps(POLICY_DOC), "repositoryName": REPO_1},
            {"repositoryName": REPO_1},
        )
        west_stub.add_client_error(
            "get_lifecycle_policy",
            service_error_code="LifecyclePolicyNotFoundException",
            service_message="none",
            expected_params={"repositoryName": REPO_1},
        )
        west_stub.add_response(
            "get_registry_scanning_configuration",
            {"registryId": ACCOUNT, "scanningConfiguration": SCANNING_CONFIG},
            {},
        )
        stub_images(west_stub)
        east, east_stub = stubbed_client(session, "ecr", "us-east-1")
        stub_describe_repositories(east_stub, [])
        east_stub.add_response(
            "get_registry_scanning_configuration",
            {"registryId": ACCOUNT, "scanningConfiguration": {"scanType": "BASIC", "rules": []}},
            {},
        )

        ctx = CollectionContext(
            session=RoutingSession({"eu-west-1": west, "us-east-1": east}),
            account_id=ACCOUNT,
            partition="aws",
            regions=("eu-west-1", "us-east-1"),
            clock=lambda: FIXED_TIME,
        )
        snapshot = run_collectors(ctx, [EcrCollector()])

        west_stub.assert_no_pending_responses()
        east_stub.assert_no_pending_responses()
        by_pair = {(entry.key, entry.region): entry for entry in snapshot.entries}
        expected_keys = {
            "ecr/repositories",
            "ecr/repository_policies",
            "ecr/lifecycle_policies",
            "ecr/registry_scanning_configuration",
            "ecr/images",
            "ecr/image_scan_findings",
        }
        assert set(by_pair) == {(key, region) for key in expected_keys for region in ctx.regions}
        assert all(entry.status is CollectionStatus.collected for entry in by_pair.values())
        west_repos = [dict(record) for record in by_pair[("ecr/repositories", "eu-west-1")].data]
        assert [record["RepositoryName"] for record in west_repos] == [REPO_1]
        west_lifecycle = dict(next(iter(by_pair[("ecr/lifecycle_policies", "eu-west-1")].data)))
        assert west_lifecycle["Status"] == "not_found"
        assert list(by_pair[("ecr/repositories", "us-east-1")].data) == []
        assert thaw(by_pair[("ecr/registry_scanning_configuration", "us-east-1")].data) == {
            "ScanType": "BASIC",
            "Rules": [],
        }
