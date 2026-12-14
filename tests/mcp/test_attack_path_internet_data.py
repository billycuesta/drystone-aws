"""Saved-fact item 8.3, both languages and broken network boundary."""

import pytest

from drystone.facts.internet_data import access_actions
from tests.facts.test_exposure import exposure_fixture
from tests.mcp.test_data_store_inventory import EAST, buckets, regions, review, saved
from tests.mcp.test_reading import call_server_tool, entry
from tests.mcp.test_segmentation_phase import prepared
from tests.mcp.test_sensitivity_declarations import identity, question, reply
from tests.mcp.test_workload_roles import authorization, instance, instance_id, role_detail


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("routed", [True, False])
def test_no_path_explains_missing_links(tmp_path, language, routed):
    server, _ = prepared(tmp_path, exposure_fixture(routed=routed), language=language)
    summary = call_server_tool(server, "phase_facts", item_id="8.3")
    detail = call_server_tool(server, "phase_facts", item_id="8.3", page=2)
    assert ("Considered" if language == "en" else "Considerados") in summary
    assert ("No path" if language == "en" else "Sin ruta") in detail
    assert "[[evidence:" in detail
    assert "6" in summary and "3" in summary


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize(
    ("kind", "action", "selector"),
    [
        ("s3_bucket", "s3:GetObject", "arn:aws:s3:::example-data/*"),
        ("s3_bucket", "s3:PutObject", "arn:aws:s3:::example-data/*"),
        (
            "dynamodb_table",
            "dynamodb:Scan",
            "arn:aws:dynamodb:us-east-1:123456789012:table/example-data",
        ),
        (
            "rds_cluster",
            "rds-data:ExecuteStatement",
            "arn:aws:rds:us-east-1:123456789012:cluster:example-data",
        ),
    ],
)
def test_declared_store_read_signal_is_deduced_not_confirmable(
    tmp_path, language, kind, action, selector
):
    exposure = exposure_fixture()
    name = instance_id(1)
    exposure["ec2/network_interfaces"][0]["Attachment"]["InstanceId"] = name
    role = role_detail()
    role["RolePolicyList"] = [
        {
            "PolicyName": "ReadData",
            "PolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": action, "Resource": selector}],
            },
        }
    ]
    store_entries = (
        [buckets("example-data")]
        if kind == "s3_bucket"
        else [
            saved(
                "inventory/dynamodb_tables"
                if kind == "dynamodb_table"
                else "inventory/rds_clusters",
                EAST,
                {
                    "count": 1,
                    "resources": [
                        {
                            "TableName"
                            if kind == "dynamodb_table"
                            else "DBClusterIdentifier": "example-data"
                        }
                    ],
                },
                "dynamodb:ListTables" if kind == "dynamodb_table" else "rds:DescribeDBClusters",
            )
        ]
    )
    directory, _, tool, _ = review(
        tmp_path,
        language,
        [
            regions(EAST),
            *store_entries,
            saved(
                "inventory/ec2_instances",
                EAST,
                {"count": 1, "resources": [instance(1)]},
                "ec2:DescribeInstances",
            ),
        ],
        full=[
            *(
                entry(key, EAST, value)
                for key, value in exposure.items()
                if key != "inventory/ec2_instances"
            ),
            authorization(role),
        ],
    )
    store_identity = identity(kind, "unknown" if kind == "s3_bucket" else EAST, "example-data")
    request = question(directory, 1, language, store_identity)
    reply(
        directory,
        1,
        request,
        "yes",
        "Data owner",
        sensitivity={"store": store_identity, "sensitive": "yes"},
    )
    summary = tool("phase_facts", item_id="8.3")
    detail = tool("phase_facts", item_id="8.3", page=2)
    if action != "s3:PutObject":
        assert "candidates: 1" in summary or "candidatos: 1" in summary, detail
        assert action in detail and "[[evidence:" in detail
        assert "not confirmable" in detail or "no confirmable" in detail
    else:
        assert "No path" in detail or "Sin ruta" in detail


@pytest.mark.parametrize("language", ["en", "es"])
def test_private_inventory_identifier_is_not_returned(tmp_path, language):
    email = "owner@example.invalid"
    address = "192.0.2.15"
    directory, _, tool, _ = review(
        tmp_path,
        language,
        [regions(EAST), buckets(email, address)],
        full=[
            entry(
                "iam/authorization_details",
                "global",
                {
                    "RoleDetailList": [],
                    "UserDetailList": [],
                    "GroupDetailList": [],
                    "Policies": [{"PolicyName": "foreign-account-name-SECRET-DO-NOT-PRINT"}],
                },
            )
        ],
    )
    for page in (1, 2):
        output = tool("phase_facts", item_id="8.3", page=page)
        assert email not in output and address not in output
        assert "foreign-account-name-SECRET-DO-NOT-PRINT" not in output
    assert directory.exists()


def test_exact_store_selectors_reject_cross_store_and_not_resource():
    cases = (
        ("s3_bucket", "example-data", "s3:GetObject", "arn:aws:s3:::example-data/*"),
        (
            "dynamodb_table",
            "example-table",
            "dynamodb:Scan",
            "arn:aws:dynamodb:us-east-1:123456789012:table/example-table",
        ),
        (
            "rds_cluster",
            "example-db",
            "rds-data:ExecuteStatement",
            "arn:aws:rds:us-east-1:123456789012:cluster:example-db",
        ),
    )
    for kind, resource, action, selector in cases:
        statement = {
            "families": ["data store reads"],
            "matched_actions": [action],
            "resource_scope": {"field": "Resource", "values": [selector]},
        }
        scope = {"partition": "aws", "account_id": "123456789012"}
        assert access_actions(kind, EAST, resource, statement, **scope) == (action,)
        assert access_actions(kind, EAST, "other", statement, **scope) == ()
        statement["resource_scope"]["field"] = "NotResource"
        assert access_actions(kind, EAST, resource, statement, **scope) == ()


@pytest.mark.parametrize("language", ["en", "es"])
def test_unsupported_declared_store_is_counted_on_page_one(tmp_path, language):
    directory, _, tool, _ = review(
        tmp_path,
        language,
        [
            regions(EAST),
            saved(
                "inventory/rds_instances",
                EAST,
                {"count": 1, "resources": [{"DBInstanceIdentifier": "example-db"}]},
                "rds:DescribeDBInstances",
            ),
        ],
    )
    request = question(directory, 1, language, identity("rds_instance", EAST, "example-db"))
    reply(
        directory,
        1,
        request,
        "yes",
        "Data owner",
        sensitivity={"store": identity("rds_instance", EAST, "example-db"), "sensitive": "yes"},
    )
    summary = tool("phase_facts", item_id="8.3")
    assert "rds_instance=1" in summary
    assert (
        "access link not modelled" if language == "en" else "enlace de acceso no modelado"
    ) in summary
    detail = tool("phase_facts", item_id="8.3", page=2)
    assert "rds_instance" in detail and "[[evidence:" in detail
