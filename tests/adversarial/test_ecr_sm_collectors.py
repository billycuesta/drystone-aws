"""Adversarial ECR/SecretsManager collection boundaries (synthetic Stubber only)."""

import hashlib
import inspect
import json

import boto3
import pytest

from drystone.collect.aws import secretsmanager as sm_module
from drystone.collect.aws.ecr import EcrCollector
from drystone.collect.aws.secretsmanager import SecretsManagerCollector
from drystone.core.evidence import CollectionStatus
from tests.collect.aws.test_ecr import (
    ARN_2 as ECR_ARN_2,
)
from tests.collect.aws.test_ecr import (
    REGION,
    REPO_1,
    REPO_2,
    repository,
    stub_describe_repositories,
)
from tests.collect.aws.test_ecr import (
    make_ctx as ecr_ctx,
)
from tests.collect.aws.test_secretsmanager import (
    ARN_1 as SECRET_ARN,
)
from tests.collect.aws.test_secretsmanager import (
    NAME_1,
    secret,
    stub_list_secrets,
    thaw,
)
from tests.collect.aws.test_secretsmanager import (
    make_ctx as sm_ctx,
)
from tests.collect.conftest import stubbed_client


@pytest.fixture()
def session():
    return boto3.Session(
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )


@pytest.mark.parametrize(
    ("service", "operation", "first_page", "expected_params", "collector", "context", "key"),
    [
        (
            "ecr",
            "describe_repositories",
            {"repositories": [repository()], "nextToken": "page-2"},
            {"nextToken": "page-2"},
            EcrCollector,
            ecr_ctx,
            "ecr/repositories",
        ),
        (
            "secretsmanager",
            "list_secrets",
            {"SecretList": [secret()], "NextToken": "page-2"},
            {"IncludePlannedDeletion": True, "NextToken": "page-2"},
            SecretsManagerCollector,
            sm_ctx,
            "secretsmanager/secrets",
        ),
    ],
)
@pytest.mark.parametrize(
    ("error_code", "status"),
    [
        ("AccessDeniedException", CollectionStatus.access_denied),
        ("ThrottlingException", CollectionStatus.error),
    ],
)
def test_second_page_failure_discards_first_page_and_preserves_error(
    session,
    service,
    operation,
    first_page,
    expected_params,
    collector,
    context,
    key,
    error_code,
    status,
):
    client, stub = stubbed_client(session, service, REGION)
    first_page_params = {"IncludePlannedDeletion": True} if service == "secretsmanager" else {}
    stub.add_response(operation, first_page, first_page_params)
    stub.add_client_error(
        operation,
        service_error_code=error_code,
        service_message="page 2 failed",
        expected_params=expected_params,
    )
    ctx = context(client)
    instance = collector()
    inventory = (
        instance._repositories(ctx, client, REGION)
        if service == "ecr"
        else instance._secrets(ctx, client, REGION)
    )
    stub.assert_no_pending_responses()
    assert inventory.key == key
    assert inventory.status is status
    assert inventory.data is None  # no partial evidence, even after successful first page
    assert inventory.error_code == error_code
    assert "page 2 failed" in inventory.error_message
    assert inventory.api_calls == instance.produces[key]
    assert inventory.region == REGION


@pytest.mark.parametrize("service", ["ecr", "secretsmanager"])
def test_failed_inventory_poisoned_dependencies_but_not_independent_scanning(session, service):
    client, stub = stubbed_client(session, service, REGION)
    if service == "ecr":
        stub.add_client_error("describe_repositories", service_error_code="AccessDeniedException")
        stub.add_response(
            "get_registry_scanning_configuration",
            {"scanningConfiguration": {"scanType": "BASIC", "rules": []}},
            {},
        )
        entries = {e.key: e for e in EcrCollector().collect(ecr_ctx(client))}
        inventory_key = "ecr/repositories"
        dependencies = (
            "repository_policies",
            "lifecycle_policies",
            "images",
            "image_scan_findings",
        )
    else:
        stub.add_client_error(
            "list_secrets",
            service_error_code="AccessDeniedException",
            expected_params={"IncludePlannedDeletion": True},
        )
        entries = {e.key: e for e in SecretsManagerCollector().collect(sm_ctx(client))}
        inventory_key = "secretsmanager/secrets"
        dependencies = ("secret_details", "resource_policies")
    stub.assert_no_pending_responses()
    assert entries[inventory_key].status is CollectionStatus.access_denied
    prefix = inventory_key.split("/")[0]
    for suffix in dependencies:
        dependent = entries[f"{prefix}/{suffix}"]
        assert dependent.status is CollectionStatus.error
        assert dependent.data is None
        assert dependent.error_code == "DependencyNotCollected"
    if service == "ecr":
        assert entries["ecr/registry_scanning_configuration"].status is CollectionStatus.collected


@pytest.mark.parametrize(
    ("operation", "error_code", "expected_status"),
    [
        ("get_repository_policy", "RepositoryNotFoundException", "not_found"),
        ("get_lifecycle_policy", "LifecyclePolicyNotFoundException", "not_found"),
        ("get_repository_policy", "AccessDeniedException", "access_denied"),
        ("get_lifecycle_policy", "ThrottlingException", "error"),
    ],
)
def test_ecr_per_repository_error_mapping(session, operation, error_code, expected_status):
    client, stub = stubbed_client(session, "ecr", REGION)
    stub_describe_repositories(stub, [repository()])
    stub.add_client_error(
        operation,
        service_error_code=error_code,
        service_message="synthetic failure",
        expected_params={"repositoryName": REPO_1},
    )
    collector, ctx = EcrCollector(), ecr_ctx(client)
    inventory = collector._repositories(ctx, client, REGION)
    entry = (
        collector._repository_policies
        if operation == "get_repository_policy"
        else collector._lifecycle_policies
    )(ctx, client, REGION, inventory)
    stub.assert_no_pending_responses()
    assert entry.status is CollectionStatus.collected
    record = thaw(entry.data)[0]
    assert record["RepositoryName"] == REPO_1
    assert record["Status"] == expected_status
    assert record["ErrorCode"] == error_code
    assert "synthetic failure" in record["ErrorMessage"]


@pytest.mark.parametrize("operation", ["describe_secret", "get_resource_policy"])
@pytest.mark.parametrize(
    "error_code,expected_status",
    [
        ("ResourceNotFoundException", "not_found"),
        ("AccessDeniedException", "access_denied"),
        ("ThrottlingException", "error"),
    ],
)
def test_secret_per_arn_error_mapping(session, operation, error_code, expected_status):
    client, stub = stubbed_client(session, "secretsmanager", REGION)
    incomplete = secret()
    incomplete.pop("Description")
    stub_list_secrets(stub, [incomplete])
    stub.add_client_error(
        operation,
        service_error_code=error_code,
        service_message="synthetic failure",
        expected_params={"SecretId": SECRET_ARN},
    )
    collector, ctx = SecretsManagerCollector(), sm_ctx(client)
    inventory = collector._secrets(ctx, client, REGION)
    entry = (
        collector._secret_details
        if operation == "describe_secret"
        else collector._resource_policies
    )(ctx, client, REGION, inventory)
    stub.assert_no_pending_responses()
    assert entry.status is CollectionStatus.collected
    record = thaw(entry.data)[SECRET_ARN]
    assert record["Status"] == expected_status
    assert record["ErrorCode"] == error_code
    assert "synthetic failure" in record["ErrorMessage"]
    assert "Data" not in record and "Document" not in record


def test_large_paginated_catalog_drops_unmodeled_secret_material_and_has_stable_evidence(
    session, monkeypatch
):
    client, stub = stubbed_client(session, "secretsmanager", REGION)
    marker = "CANARY_SECRET_VALUE_DO_NOT_PERSIST"
    # Inject a non-modeled field after Stubber validation to simulate an SDK
    # response extension. It must not enter the whitelisted inventory evidence.
    original_paginator = client.get_paginator

    def paginator(operation):
        delegate = original_paginator(operation)

        class InjectedPaginator:
            def paginate(self, **kwargs):
                for page in delegate.paginate(**kwargs):
                    for item in page["SecretList"]:
                        item["SecretString"] = marker
                    yield page

        return InjectedPaginator()

    monkeypatch.setattr(client, "get_paginator", paginator)
    first = [secret(name=f"synthetic/{i}", arn=f"{SECRET_ARN}-{i}") for i in range(128)]
    stub_list_secrets(stub, first, next_token="more")
    stub_list_secrets(stub, [secret(name=NAME_1, arn=SECRET_ARN)], token="more")
    entry = SecretsManagerCollector()._secrets(sm_ctx(client), client, REGION)
    stub.assert_no_pending_responses()
    assert entry.status is CollectionStatus.collected
    assert len(entry.data) == 129
    assert entry.key == "secretsmanager/secrets"
    assert entry.api_calls == ("secretsmanager:ListSecrets",)
    assert entry.region == REGION
    encoded = json.dumps(entry.model_dump(mode="json"), sort_keys=True)
    assert marker not in encoded
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    assert (
        digest
        == hashlib.sha256(
            json.dumps(entry.model_dump(mode="json"), sort_keys=True).encode()
        ).hexdigest()
    )
    altered = entry.model_dump(mode="json")
    altered["data"][0]["Name"] = "changed"
    assert hashlib.sha256(json.dumps(altered, sort_keys=True).encode()).hexdigest() != digest
    assert set(thaw(entry.data)[0]) <= {
        "ARN",
        "Name",
        "Description",
        "KmsKeyId",
        "CreatedDate",
        "DeletedDate",
        "OwningService",
        "RotationEnabled",
        "RotationRules",
        "RotationLambdaARN",
        "LastRotatedDate",
        "LastChangedDate",
        "LastAccessedDate",
        "Tags",
        "PrimaryRegion",
        "SecretVersionsToStages",
    }


@pytest.mark.parametrize("service", ["ecr", "secretsmanager"])
def test_malformed_second_page_cannot_leave_partial_inventory(session, monkeypatch, service):
    client, stub = stubbed_client(session, service, REGION)
    if service == "ecr":
        stub_describe_repositories(stub, [repository()], next_token="next")
        stub_describe_repositories(stub, [], token="next")
        field = "repositories"
        collector, context = EcrCollector(), ecr_ctx(client)
    else:
        stub_list_secrets(stub, [secret()], next_token="next")
        stub_list_secrets(stub, [], token="next")
        field = "SecretList"
        collector, context = SecretsManagerCollector(), sm_ctx(client)
    original = client.get_paginator

    def paginator(name):
        delegate = original(name)

        class CorruptPage:
            def paginate(self, **kwargs):
                for index, page in enumerate(delegate.paginate(**kwargs)):
                    if index == 1:
                        page[field] = {"unexpected": "object instead of list"}
                    yield page

        return CorruptPage()

    monkeypatch.setattr(client, "get_paginator", paginator)
    ctx = context
    entry = (
        collector._repositories(ctx, client, REGION)
        if service == "ecr"
        else collector._secrets(ctx, client, REGION)
    )
    stub.assert_no_pending_responses()
    assert entry.status is CollectionStatus.error
    assert entry.data is None
    assert entry.error_code == "TypeError"
    assert "must be a list" in entry.error_message


def test_ecr_transient_per_repo_failure_does_not_drop_next_repository(session):
    client, stub = stubbed_client(session, "ecr", REGION)
    stub_describe_repositories(stub, [repository(), repository(REPO_2, ECR_ARN_2)])
    stub.add_client_error(
        "get_repository_policy",
        service_error_code="ThrottlingException",
        expected_params={"repositoryName": REPO_1},
    )
    stub.add_response("get_repository_policy", {"policyText": "{}"}, {"repositoryName": REPO_2})
    collector, ctx = EcrCollector(), ecr_ctx(client)
    inventory = collector._repositories(ctx, client, REGION)
    policies = collector._repository_policies(ctx, client, REGION, inventory)
    stub.assert_no_pending_responses()
    assert [record["Status"] for record in thaw(policies.data)] == ["error", "collected"]
    assert thaw(policies.data)[1]["Document"] == {}


def test_secret_value_apis_are_forbidden_in_collector_source_and_declared_perimeter(session):
    source = inspect.getsource(sm_module).lower()
    assert "client.get_secret_value(" not in source
    assert "client.batch_get_secret_value(" not in source
    client, stub = stubbed_client(session, "secretsmanager", REGION)
    stub_list_secrets(stub, [secret()])
    stub.add_response(
        "get_resource_policy", {"ARN": SECRET_ARN, "Name": NAME_1}, {"SecretId": SECRET_ARN}
    )
    entries = list(SecretsManagerCollector().collect(sm_ctx(client)))
    stub.assert_no_pending_responses()  # any unmodeled API call would fail closed
    assert {e.key for e in entries} == set(SecretsManagerCollector.produces)
    assert {action for e in entries for action in e.api_calls} == {
        "secretsmanager:ListSecrets",
        "secretsmanager:DescribeSecret",
        "secretsmanager:GetResourcePolicy",
    }
    assert all(e.status is CollectionStatus.collected for e in entries)
    assert all("SecretString" not in json.dumps(e.model_dump(mode="json")) for e in entries)


@pytest.mark.parametrize("service", ["ecr", "secretsmanager"])
def test_large_invalid_policy_is_parse_error_not_a_silent_absence(session, service):
    client, stub = stubbed_client(session, service, REGION)
    invalid = "[" + " " * 65536 + "]"  # valid JSON, but not a policy object
    if service == "ecr":
        stub_describe_repositories(stub, [repository()])
        stub.add_response(
            "get_repository_policy", {"policyText": invalid}, {"repositoryName": REPO_1}
        )
        collector, ctx = EcrCollector(), ecr_ctx(client)
        inventory = collector._repositories(ctx, client, REGION)
        entry = collector._repository_policies(ctx, client, REGION, inventory)
        record = thaw(entry.data)[0]
        assert record["RepositoryName"] == REPO_1
    else:
        stub_list_secrets(stub, [secret()])
        stub.add_response(
            "get_resource_policy", {"ResourcePolicy": invalid}, {"SecretId": SECRET_ARN}
        )
        collector, ctx = SecretsManagerCollector(), sm_ctx(client)
        inventory = collector._secrets(ctx, client, REGION)
        entry = collector._resource_policies(ctx, client, REGION, inventory)
        record = thaw(entry.data)[SECRET_ARN]
    stub.assert_no_pending_responses()
    assert entry.status is CollectionStatus.collected
    assert record["Status"] == "parse_error"
    assert record["Raw"] == invalid
    assert record["ParseError"]
    assert "Document" not in record
