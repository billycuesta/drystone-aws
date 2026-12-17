"""8.1/8.2 inventories use saved evidence and sourced declarations only."""

import pytest

from tests.facts.test_exposure import exposure_fixture
from tests.facts.test_network_paths import fixture as network_fixture
from tests.mcp.test_administrative_permissions import BROAD, auth, inline
from tests.mcp.test_data_store_inventory import EAST, buckets, regions, review
from tests.mcp.test_key_policies import EXTERNAL
from tests.mcp.test_reading import call_server_tool, entry, identity_role, identity_user
from tests.mcp.test_segmentation_phase import prepared
from tests.mcp.test_sensitivity_declarations import identity, question, reply
from tests.mcp.test_shared_accounts import EBS, capture, start
from tests.mcp.test_workload_roles import authorization, instance, role_detail


@pytest.mark.parametrize("language", ["en", "es"])
def test_assumed_compromise_is_distinct_from_public_exposure(tmp_path, language):
    function = {
        "FunctionName": "private-function",
        "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:private-function",
        "Role": "arn:aws:iam::123456789012:role/example",
    }
    _, _, tool, _ = review(
        tmp_path,
        language,
        [entry("inventory/lambda_functions", EAST, {"count": 1, "resources": [function]})],
    )
    details = tool(
        "phase_facts", detail=True, item_id="8.1", page=2, resource_type="assumed_compromise"
    )
    assert "private-function" in details
    assert "[[evidence:" in details
    assert ("assumed compromise" if language == "en" else "compromiso supuesto") in details
    function["Role"] = "arn:aws:iam::111111111111:role/foreign"
    _, _, near_miss, _ = review(
        tmp_path / "near-miss",
        language,
        [entry("inventory/lambda_functions", EAST, {"count": 1, "resources": [function]})],
    )
    assert "private-function" not in near_miss(
        "phase_facts", detail=True, item_id="8.1", page=2, resource_type="assumed_compromise"
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_compromised_private_function_reaches_admin_via_attached_role(tmp_path, language):
    function = {
        "FunctionName": "private-function",
        "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:private-function",
        "Role": "arn:aws:iam::123456789012:role/administrator",
        "Environment": {"Variables": {"PASSWORD": "synthetic-secret-value"}},
    }
    role = identity_role(
        "administrator", RoleId="AROAXAMPLE", RolePolicyList=[inline("Admin", BROAD)]
    )
    directory, _, tool, _ = review(
        tmp_path,
        language,
        [
            entry("inventory/lambda_functions", EAST, {"count": 1, "resources": [function]}),
            regions(EAST),
            buckets("example-data"),
        ],
        full=[entry("iam/authorization_details", "global", {**auth(), "RoleDetailList": [role]})],
    )
    summary = tool("phase_facts", detail=True, item_id="8.5")
    assert ("Candidates" if language == "en" else "Candidatas") in summary
    detail = tool("phase_facts", detail=True, item_id="8.5", page=2)
    assert "private-function" in detail and "administrator" in detail
    assert "6" in summary and "3" in summary
    assert ("truncated" if language == "en" else "truncadas") in summary.lower()
    assert "[[evidence:" in detail
    assert "private-function" not in tool(
        "phase_facts", detail=True, item_id="8.5", page=2, resources=["missing-function"]
    )
    assert "[[evidence:" in detail
    assert "attached_role" in detail
    assert "synthetic-secret-value" not in summary + detail
    request = question(directory, 1, language, identity("s3_bucket", "unknown", "example-data"))
    reply(
        directory,
        1,
        request,
        "yes",
        "Data owner",
        sensitivity={
            "store": identity("s3_bucket", "unknown", "example-data"),
            "sensitive": "yes",
        },
    )
    combined = tool("phase_facts", detail=True, item_id="8.5", page=2)
    assert "attached_role" in combined and "store_read" in combined
    assert "example-data" in combined and "administrator" in combined
    assert directory.exists()


@pytest.mark.parametrize("language", ["en", "es"])
def test_component_role_reaches_only_declared_sensitive_store(tmp_path, language):
    function = {
        "FunctionName": "private-function",
        "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:private-function",
        "Role": "arn:aws:iam::123456789012:role/reader",
    }
    role = identity_role(
        "reader",
        RoleId="AROAXAMPLE",
        RolePolicyList=[
            inline(
                "Read",
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:ListBucket"],
                    "Resource": "*",
                },
            )
        ],
    )
    directory, _, tool, _ = review(
        tmp_path,
        language,
        [
            entry("inventory/lambda_functions", EAST, {"count": 1, "resources": [function]}),
            regions(EAST),
            buckets("example-data"),
        ],
        full=[entry("iam/authorization_details", "global", {**auth(), "RoleDetailList": [role]})],
    )
    before = tool("phase_facts", detail=True, item_id="8.5", page=2)
    assert "store_read" not in before
    request = question(directory, 1, language, identity("s3_bucket", "unknown", "example-data"))
    reply(
        directory,
        1,
        request,
        "yes",
        "Data owner",
        sensitivity={
            "store": identity("s3_bucket", "unknown", "example-data"),
            "sensitive": "yes",
        },
    )
    after = tool("phase_facts", detail=True, item_id="8.5", page=2)
    assert "store_read" in after and "example-data" in after
    assert "[[evidence:" in after


@pytest.mark.parametrize("language", ["en", "es"])
def test_exposed_component_uses_same_saved_role_route(tmp_path, language):
    exposure = exposure_fixture()
    observed = instance(1)
    exposure["ec2/network_interfaces"][0]["Attachment"]["InstanceId"] = observed["InstanceId"]
    exposure["inventory/ec2_instances"] = {"count": 1, "resources": [observed]}
    role = role_detail(
        role_arn="arn:aws:iam::123456789012:role/administrator",
        role_id="AROAXAMPLE2",
    )
    role["RolePolicyList"] = [inline("Admin", BROAD)]
    _, _, tool, _ = review(
        tmp_path,
        language,
        [entry("inventory/ec2_instances", EAST, exposure.pop("inventory/ec2_instances"))],
        full=[authorization(role), *(entry(key, EAST, value) for key, value in exposure.items())],
    )
    detail = tool(
        "phase_facts",
        detail=True,
        item_id="8.5",
        page=2,
        resource_type="exposed_component",
        resources=[observed["InstanceId"]],
    )
    assert "exposed_component" in detail and "attached_role" in detail
    assert "[[evidence:" in detail


@pytest.mark.parametrize("language", ["en", "es"])
def test_component_network_path_and_broken_boundaries(tmp_path, language):
    first, second = instance(1), instance(2)
    second["IamInstanceProfile"] = {
        "Arn": "arn:aws:iam::123456789012:instance-profile/admin",
        "Id": "AIPAXAMPLE2",
    }
    role_a = role_detail()
    role_b = role_detail(
        role_arn="arn:aws:iam::123456789012:role/administrator",
        role_id="AROAXAMPLE2",
        arn=second["IamInstanceProfile"]["Arn"],
        id_=second["IamInstanceProfile"]["Id"],
    )
    role_b["RolePolicyList"] = [inline("Admin", BROAD)]
    network = network_fixture()
    network["ec2/network_interfaces"][0]["Attachment"]["InstanceId"] = first["InstanceId"]
    network["ec2/network_interfaces"][1]["Attachment"]["InstanceId"] = second["InstanceId"]

    def scenario(path, entries, auth_entry):
        _, _, tool, _ = review(
            path,
            language,
            [
                entry(
                    "inventory/ec2_instances",
                    EAST,
                    {
                        "count": 2,
                        "resources": [first, second],
                    },
                )
            ],
            full=[auth_entry, *(entry(key, EAST, value) for key, value in entries.items())],
        )
        return tool

    tool = scenario(tmp_path / "reachable", network, authorization(role_a, role_b))
    detail = tool(
        "phase_facts", detail=True, item_id="8.5", page=2, resources=[first["InstanceId"]]
    )
    assert "network_reach" in detail and "attached_role" in detail
    assert "[[evidence:" in detail
    blocked = {
        **network,
        "ec2/security_group_rules": [
            rule for rule in network["ec2/security_group_rules"] if not rule["IsEgress"]
        ],
    }
    disconnected = scenario(tmp_path / "blocked", blocked, authorization(role_a, role_b))
    disconnected_page = disconnected(
        "phase_facts", detail=True, item_id="8.5", page=2, resources=[first["InstanceId"]]
    )
    assert ("No path" if language == "en" else "Sin ruta") in disconnected_page
    assert first["InstanceId"] in disconnected_page and "[[evidence:" in disconnected_page
    assert ("excluded" if language == "en" else "excluido") in disconnected_page.lower()
    missing = scenario(tmp_path / "missing", network, authorization(role_a))
    missing_page = missing(
        "phase_facts", detail=True, item_id="8.5", page=2, resources=[first["InstanceId"]]
    )
    assert ("No path" if language == "en" else "Sin ruta") in missing_page
    assert first["InstanceId"] in missing_page and "[[evidence:" in missing_page


@pytest.mark.parametrize("language", ["en", "es"])
def test_network_only_private_instance_is_excluded_with_reason(tmp_path, language):
    instance = {"InstanceId": "i-0123456789abcdef0"}
    network = [
        {
            "NetworkInterfaceId": "eni-0123456789abcdef0",
            "Attachment": {"InstanceId": instance["InstanceId"]},
        }
    ]
    _, _, tool, _ = review(
        tmp_path,
        language,
        [entry("inventory/ec2_instances", EAST, {"count": 1, "resources": [instance]})],
        full=[entry("ec2/network_interfaces", EAST, network)],
    )
    page = tool(
        "phase_facts", detail=True, item_id="8.1", page=2, resource_type="assumed_compromise"
    )
    assert instance["InstanceId"] in page and "[[evidence:" in page
    assert ("excluded" if language == "en" else "excluido") in page.lower()


@pytest.mark.parametrize("language", ["en", "es"])
def test_objectives_require_a_sourced_yes_declaration(tmp_path, language):
    directory, _, tool, _ = review(tmp_path, language, [regions(EAST), buckets("example-data")])
    script = tool("phase_start", phase_id=8)
    assert ("Attack paths" if language == "en" else "Rutas de ataque") in script
    page = tool("phase_facts", detail=True, item_id="8.2")
    assert "example-data" in page
    assert ("excluded" if language == "en" else "excluido") in page.lower()
    request = question(directory, 1, language, identity("s3_bucket", "unknown", "example-data"))
    reply(
        directory,
        1,
        request,
        "yes",
        "Data owner",
        sensitivity={
            "store": identity("s3_bucket", "unknown", "example-data"),
            "sensitive": "yes",
        },
    )
    page = tool("phase_facts", detail=True, item_id="8.2")
    assert "example-data" in page
    assert ("considered" if language == "en" else "considerado") in page.lower()
    details = tool("phase_facts", detail=True, item_id="8.2", page=2, resource_type="s3_bucket")
    assert "example-data" in details and "[[evidence:" in details
    assert "example-data" not in tool(
        "phase_facts", detail=True, item_id="8.2", page=2, resources=["unlisted-store"]
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_admin_signal_objective_preserves_evaluator_limit_and_citations(tmp_path, language):
    user = identity_user("candidate", UserPolicyList=[inline("BroadReview", BROAD)])
    directory, _, tool, _ = review(
        tmp_path, language, [entry("iam/authorization_details", "global", auth(user))]
    )
    page = tool("phase_facts", detail=True, item_id="8.2")
    assert ("session policies" if language == "en" else "políticas de sesión") in page
    details = tool("phase_facts", detail=True, item_id="8.2", page=2)
    assert "candidate" in details
    assert "[[evidence:" in details
    assert directory.exists()
    starting = tool("phase_facts", detail=True, item_id="8.1", resource_type="identity")
    assert "candidate" in starting
    assert "[[evidence:" in starting


@pytest.mark.parametrize("language", ["en", "es"])
def test_missing_sources_are_limits_not_an_empty_clean_verdict(tmp_path, language):
    _, _, tool, _ = review(tmp_path, language, (), mode="missing")
    for item in ("8.1", "8.2"):
        page = tool("phase_facts", detail=True, item_id=item)
        assert ("excluded" if language == "en" else "excluidos") in page.lower()
        assert ("missing" if language == "en" else "ausente") in page.lower()
        assert "6" in page and "3" in page


@pytest.mark.parametrize("language", ["en", "es"])
def test_private_identity_name_never_leaves_the_phase_eight_read(tmp_path, language):
    email = "person@example.com"
    user = identity_user(email, UserPolicyList=[inline("BroadReview", BROAD)])
    _, _, tool, _ = review(
        tmp_path, language, [entry("iam/authorization_details", "global", auth(user))]
    )
    for item in ("8.1", "8.2"):
        for page in (1, 2):
            output = tool("phase_facts", detail=True, item_id=item, page=page)
            assert email not in output


@pytest.mark.parametrize("language", ["en", "es"])
def test_external_start_displays_only_account_alias_with_citation(tmp_path, language):
    _, _, tool, _ = start(
        tmp_path,
        language,
        [capture(EBS, [{"SnapshotId": "snap-0123456789abcdef0", "Shares": [EXTERNAL]}])],
    )
    page = tool("phase_facts", detail=True, item_id="8.1", resource_type="external_account")
    assert ("external account A" if language == "en" else "cuenta externa A") in page
    assert "[[evidence:" in page


@pytest.mark.parametrize("language", ["en", "es"])
def test_enabled_security_control_is_cited_and_missing_is_excluded(tmp_path, language):
    _, _, tool, _ = review(
        tmp_path,
        language,
        [regions(EAST)],
        full=[entry("guardduty/detectors", EAST, {"detectors": [{"Status": "ENABLED"}]})],
    )
    page = tool("phase_facts", detail=True, item_id="8.2", resource_type="security_control")
    assert "guardduty" in page
    assert ("considered" if language == "en" else "considerado") in page.lower()
    details = tool(
        "phase_facts",
        detail=True,
        item_id="8.2",
        page=2,
        resource_type="security_control",
        resources=["guardduty"],
    )
    assert "guardduty" in details and "[[evidence:" in details


@pytest.mark.parametrize("language", ["en", "es"])
def test_only_effective_exposure_is_a_considered_public_start(tmp_path, language):
    server, _ = prepared(tmp_path, exposure_fixture(), language=language)
    summary = call_server_tool(server, "phase_facts", detail=True, item_id="8.1", region=EAST)
    assert ("considered" if language == "en" else "considerados") in summary.lower()
    details = call_server_tool(
        server, "phase_facts", detail=True, item_id="8.1", page=2, resource_type="public_entry"
    )
    assert "i-a" in details and "[[evidence:" in details
    other, _ = prepared(tmp_path / "near-miss", exposure_fixture(routed=False), language=language)
    not_reached = call_server_tool(
        other, "phase_facts", detail=True, item_id="8.1", page=2, resource_type="public_entry"
    )
    assert ("Excluded" if language == "en" else "Excluido") in not_reached


@pytest.mark.parametrize("language", ["en", "es"])
def test_privilege_change_signal_is_an_identity_start_without_full_admin(tmp_path, language):
    user = identity_user(
        "limited",
        UserPolicyList=[
            inline("Change", {"Effect": "Allow", "Action": "iam:AttachUserPolicy", "Resource": "*"})
        ],
    )
    _, _, tool, _ = review(
        tmp_path, language, [entry("iam/authorization_details", "global", auth(user))]
    )
    details = tool(
        "phase_facts",
        detail=True,
        item_id="8.1",
        page=2,
        resource_type="identity",
        identity=user["Arn"],
    )
    assert "limited" in details and "[[evidence:" in details
