"""Offline acceptance of the Lambda/EC2 block: collect, save, and read through MCP."""

import json
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError
from botocore.hooks import HierarchicalEmitter

from drystone.collect.aws.inventory import GLOBAL_TYPES, REGIONAL_TYPES
from drystone.logbook.citations import SnapshotCitation, read_snapshot_entry
from drystone.logbook.store import append, read_logbook
from drystone.phases.progress import record_resolution
from drystone.project.snapshots import take_snapshot
from drystone.project.store import create_project
from tests.collect.aws.test_inventory import Client, context
from tests.mcp.test_workload_role_context import ADMIN, ALLOW_ALL, BOUNDARY, MANAGED, ORG
from tests.mcp.test_workload_roles import (
    AUTH,
    DENIED,
    EC2,
    INVENTORY_AT,
    KEY,
    NOW,
    OUTSIDE,
    PROFILE_ARN,
    PROFILE_ID,
    REGION,
    ROLE_ARN,
    at,
    authorization,
    call_tool,
    entry,
    function,
    functions,
    instance,
    instances,
    make_project,
    read_roles,
    role_detail,
    save_full_snapshot,
    save_inventory,
)

SECOND = "eu-west-2"
CONFIRMED = (REGION, SECOND, DENIED)
SIX_ITEMS = ("5.1", "5.2", "5.3", "5.5", "5.6", "5.8")
SEVEN_ITEMS = (*SIX_ITEMS[:-1], "5.7", SIX_ITEMS[-1])
CURRENT_ITEMS = (*SIX_ITEMS[:3], "5.4", *SEVEN_ITEMS[3:], "5.9", "5.10")


def _denied(operation):
    return ClientError({"Error": {"Code": "AccessDenied", "Message": "test denial"}}, operation)


def _collect_linkable_inventory(directory):
    regional_services = {service for service, *_ in REGIONAL_TYPES.values()}
    clients = {(s, r): Client() for s in regional_services for r in (*CONFIRMED, OUTSIDE)}
    clients.update({(s, "us-east-1"): Client() for s, *_ in GLOBAL_TYPES.values()})
    clients["ec2", "us-east-1"] = Client(
        {
            "describe_regions": [
                {
                    "Regions": [
                        {"RegionName": region, "OptInStatus": "opt-in-not-required"}
                        for region in (*CONFIRMED, OUTSIDE)
                    ]
                }
            ],
        }
    )
    assigned = function(REGION, "scheduled-job")
    resolved = instance(1)
    unresolved = instance(2, arn=f"{PROFILE_ARN}-unknown", id_=f"{PROFILE_ID[:-1]}B")
    clients["lambda", REGION].responses["list_functions"] = [
        {"Functions": [{**assigned, "Environment": {"Variables": {"EXAMPLE": "fixture-only"}}}]},
        {"Functions": [assigned]},
    ]
    clients["ec2", SECOND].responses["describe_instances"] = [
        {"Reservations": [{"Instances": [{**resolved, "ImageId": "ami-0123456789abcdef0"}]}]},
        {"Reservations": [{"Instances": [unresolved]}]},
    ]
    clients["lambda", OUTSIDE].responses["list_functions"] = [
        {"Functions": [function(OUTSIDE, "not-confirmed")]},
    ]
    clients["lambda", DENIED].errors["list_functions"] = _denied("ListFunctions")
    clients["ec2", DENIED].errors["describe_instances"] = _denied("DescribeInstances")
    for client in clients.values():
        # The page stubs do not issue HTTP calls. Let snapshot setup register its raw hooks.
        client.meta = SimpleNamespace(events=HierarchicalEmitter())
    for region in (*CONFIRMED, OUTSIDE):
        clients["ec2", region].responses["describe_addresses"] = [{"Addresses": []}]
    ctx, session = context(clients, regions=CONFIRMED)
    capture = take_snapshot(directory, replace(ctx, clock=lambda: INVENTORY_AT), kind="inventory")

    normalized = {(e.key, e.region): e for e in capture.snapshot.entries}
    assert normalized[KEY, REGION].model_dump()["data"] == {
        "count": 2,
        "resources": [assigned, assigned],
    }
    assert normalized[EC2, SECOND].model_dump()["data"] == {
        "count": 2,
        "resources": [{**resolved, "ImageId": "ami-0123456789abcdef0"}, unresolved],
    }
    assert normalized[KEY, REGION].api_calls == ("lambda:ListFunctions",)
    assert normalized[EC2, SECOND].api_calls == ("ec2:DescribeInstances",)
    for region in (*CONFIRMED, OUTSIDE):
        lam = clients["lambda", region]
        assert session.calls.count(("lambda", region)) == 1
        assert lam.calls == lam.paginator_calls == ["list_functions"]
        assert not lam.direct_calls
        ec2 = clients["ec2", region]
        assert ec2.paginator_calls.count("describe_instances") == 1
        assert ec2.direct_calls == ["describe_addresses"]
        assert sorted(ec2.calls) == sorted(
            op for service, op, *_ in REGIONAL_TYPES.values() if service == "ec2"
        )
    return capture.name


@pytest.mark.parametrize(
    ("language", "title"),
    [("en", "Compute and service roles"), ("es", "Roles de cómputo y servicios")],
)
def test_workload_review_from_stubbed_inventory_to_localized_checklist(tmp_path, language, title):
    project = make_project(language=language, regions=CONFIRMED)
    directory = create_project(project, base=tmp_path)
    inventory = _collect_linkable_inventory(directory)
    role = {
        **role_detail(),
        "AttachedManagedPolicies": [{"PolicyArn": ADMIN}],
        "PermissionsBoundary": {"PermissionsBoundaryArn": BOUNDARY},
    }
    full = save_full_snapshot(
        directory, project, [authorization(role)], inventory_snapshot=inventory
    )
    policy_at = NOW + timedelta(days=1)
    managed = save_full_snapshot(
        directory,
        project,
        [
            at(entry(MANAGED, "global", [{"Arn": ADMIN, "Document": ALLOW_ALL}]), policy_at),
        ],
        kind="complement",
        parent=full,
        started_at=policy_at,
    )
    limits_at = NOW + timedelta(days=2)
    limits = save_full_snapshot(
        directory,
        project,
        [
            at(
                entry(ORG, "global", {"organization_id": None, "management_account_id": None}),
                limits_at,
            ),
        ],
        kind="complement",
        parent=full,
        started_at=limits_at,
    )
    unrelated_at = NOW + timedelta(days=3)
    save_full_snapshot(
        directory,
        project,
        [
            at(functions(REGION, function(REGION, "new-unrelated")), unrelated_at),
        ],
        kind="inventory",
        started_at=unrelated_at,
    )

    started = call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    assert "5.7 | Compute and service roles | required | pending" in started
    state_path = directory / "mcp" / "ui_state.json"
    state = json.loads(state_path.read_text())
    assert state["project"]["language"] == language
    assert state["phase"]["total"] == 10
    assert [(row["id"], row["required"], row["state"]) for row in state["phase"]["items"]] == [
        (item, True, "pending") for item in CURRENT_ITEMS
    ]
    assert next(row for row in state["phase"]["items"] if row["id"] == "5.7")["title"] == title
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()

    body, rows, tokens = read_roles(tmp_path, project.slug)

    assert "ECS task and task execution role configuration" in body
    assert "actual use or effective permissions" in body
    assert "not-confirmed" not in body and "new-unrelated" not in body
    (sharing,) = [row for row in rows if row.get("observation") == "role_sharing"]
    assert (sharing["role_arn"], sharing["observed_workloads"]) == (ROLE_ARN, 2)
    assert sharing["sharing"] == "shared among observed workloads"
    assert {r["region"] for r in rows if r.get("assignment") == "observed"} == {REGION, SECOND}
    assert len([r for r in rows if r.get("assignment") == "role_unresolved"]) == 1
    assert {
        r["key"] for r in rows if r.get("region") == DENIED and r.get("status") == "access_denied"
    } == {KEY, EC2}
    assignment = next(r for r in rows if r.get("point") == "5.2")
    assert (assignment["role_arn"], assignment["policy"], assignment["document_status"]) == (
        ROLE_ARN,
        ADMIN,
        "readable",
    )
    grant = next(r for r in rows if r.get("point") == "5.1")
    assert (grant["role_arn"], grant["observation"]) == (ROLE_ARN, "readable administrative grant")
    broad = next(r for r in rows if r.get("point") == "5.3")
    assert (broad["role_arn"], broad["scope_observation"]) == (ROLE_ARN, "wildcard")
    boundary = next(r for r in rows if r.get("policy_arn") == BOUNDARY)
    assert (boundary["attachment"], boundary["document_status"]) == ("attached", "unavailable")
    scp = next(r for r in rows if r.get("observation") == "account_scp_context")
    assert scp["applicability"] == "not applicable"
    for snapshot, key, region, date in (
        (inventory, KEY, REGION, INVENTORY_AT),
        (inventory, EC2, SECOND, INVENTORY_AT),
        (full, AUTH, "global", NOW),
        (managed, MANAGED, "global", policy_at),
        (limits, ORG, "global", limits_at),
    ):
        assert f"[[evidence:{snapshot}/{key}@{region}]]" in tokens
        cited = read_snapshot_entry(
            directory, SnapshotCitation(snapshot=snapshot, key=key, region=region)
        )
        assert cited.collected_at == date
        assert date.isoformat() in body
    assert logbook.read_bytes() == before  # no automatic treatments or findings


def test_legacy_six_item_closure_and_older_inventory_survive_current_review(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    legacy = save_inventory(
        directory,
        project,
        functions(REGION, {"FunctionName": "legacy-function"}),
        instances(REGION, {"InstanceId": instance(1)["InstanceId"]}),
    )
    save_full_snapshot(directory, project, (), inventory_snapshot=legacy)
    append(directory, {"type": "phase_started", "phase_id": "phase-5"})
    for item in SIX_ITEMS[:-1]:
        record_resolution(
            directory,
            "phase-5",
            item,
            "reviewed",
            basis="auditor_declaration",
            conclusion="Historical review",
        )
    append(
        directory, {"type": "phase_closed", "phase_id": "phase-5", "declared_limitations": ["5.8"]}
    )
    logbook = directory / "logbook.jsonl"
    historical = logbook.read_bytes()

    status = call_tool(tmp_path, project.slug, "phase_status", phase_id="phase-5")
    assert "Status: closed" in status and "Last closure — declared limitations: 5.8" in status
    _, rows, tokens = read_roles(tmp_path, project.slug)
    assert [row["assignment"] for row in rows if "assignment" in row] == [
        "unverified",
        "unverified",
    ]
    assert not any(row.get("observation") == "role_sharing" for row in rows)
    assert tokens == {f"[[evidence:{legacy}/{key}@{REGION}]]" for key in (KEY, EC2)}
    assert logbook.read_bytes() == historical

    assert (
        call_tool(tmp_path, project.slug, "phase_reopen", phase_id="phase-5") == "phase-5 reopened"
    )
    reopened = logbook.read_bytes()
    assert reopened.startswith(historical)
    (event,) = reopened[len(historical) :].splitlines()
    event = json.loads(event)
    assert (event["type"], event["phase_id"]) == ("phase_reopened", "phase-5")
    (closure,) = read_logbook(directory).by_type("phase_closed")
    assert closure.entry.declared_limitations == ("5.8",)
    status = call_tool(tmp_path, project.slug, "phase_status", phase_id="phase-5")
    assert "Status: in_progress" in status and "Required open: 5.4, 5.7, 5.8, 5.9, 5.10" in status
    assert "5.7 | Compute and service roles | required | pending" in status
    assert logbook.read_bytes() == reopened
