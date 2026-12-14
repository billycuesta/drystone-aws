from datetime import timedelta

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, read_snapshot_entry
from drystone.project.store import create_project
from tests.mcp.test_workload_roles import (
    AUTH,
    DENIED,
    EMPTY,
    KEY,
    NOW,
    OUTSIDE,
    REGION,
    ROLE_ARN,
    at,
    authorization,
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

MANAGED = "iam/managed_policy_documents"
ORG = "organizations/organization"
SCPS = "organizations/effective_scps"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
BOUNDARY = "arn:aws:iam::aws:policy/Boundary"
LOOKALIKE = ROLE_ARN.replace("jobs/", "other/")
FOREIGN = ROLE_ARN.replace("123456789012", "987654321098")
ALLOW_ALL = {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}
SCOPED = {"Statement": {"Effect": "Allow", "Action": "iam:GetRole", "Resource": ROLE_ARN}}


def test_sharing_counts_distinct_verified_workloads_only(tmp_path):
    project = make_project(regions=(REGION, EMPTY, DENIED))
    directory = create_project(project, base=tmp_path)
    shared = function(REGION, "shared")
    single = function(REGION, "other", "other/processor")
    disputed = function(REGION, "disputed")
    inconsistent = function(REGION, "inconsistent")
    linked = save_inventory(
        directory,
        project,
        functions(
            REGION,
            shared,
            shared,
            single,
            single,
            disputed,
            {**disputed, "Role": LOOKALIKE},
            inconsistent,
            {**inconsistent, "FunctionName": "wrong-name"},
            {**function(REGION, "foreign"), "Role": FOREIGN},
        ),
        functions(EMPTY),
        entry(KEY, DENIED, None, CollectionStatus.access_denied),
        functions(OUTSIDE, function(OUTSIDE, "outside")),
        instances(EMPTY, instance(1), instance(1), instance(2, id_=None)),
        instances(REGION, instance(3), {"InstanceId": instance(3)["InstanceId"]}),
    )
    save_full_snapshot(
        directory, project, [authorization(role_detail())], inventory_snapshot=linked
    )
    before = (directory / "logbook.jsonl").read_bytes()

    body, rows, _ = read_roles(tmp_path, project.slug)

    groups = {row["role_arn"]: row for row in rows if row.get("observation") == "role_sharing"}
    assert {arn: row["observed_workloads"] for arn, row in groups.items()} == {
        ROLE_ARN: 2,
        LOOKALIKE: 1,
        FOREIGN.replace("987654321098", "external-account-a"): 1,
    }
    assert groups[ROLE_ARN]["sharing"] == "shared among observed workloads"
    assert groups[LOOKALIKE]["sharing"] == "one observed workload"
    assert "does not establish exclusive use" in body
    assert "outside" not in body
    assert sum(row.get("function_name") == "shared" for row in rows) == 1
    assert sum(row.get("instance_id") == instance(1)["InstanceId"] for row in rows) == 1
    assert any(row.get("assignment") == "role_unresolved" for row in rows)
    assert sum(row.get("assignment") == "conflicting_records" for row in rows) == 3
    assert {row["status"] for row in rows if row.get("key") == KEY and "status" in row} == {
        "collected",
        "collected_empty",
        "access_denied",
    }
    assert (directory / "logbook.jsonl").read_bytes() == before


def test_declared_context_tracks_exact_ownership_attachment_and_independent_sources(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    role = {
        **role_detail(),
        "RolePolicyList": [
            {"PolicyName": "SamePolicyName", "PolicyDocument": SCOPED},
            {"PolicyName": "Broken", "PolicyDocument": {"Statement": "invalid"}},
        ],
        "AttachedManagedPolicies": [{"PolicyArn": ADMIN}, {"PolicyArn": f"{ADMIN}-missing"}],
        "PermissionsBoundary": {"PermissionsBoundaryArn": BOUNDARY},
    }
    auth = authorization(role)
    # The same inline name on another principal must not be interpreted as this role's grant.
    auth = auth.model_copy(
        update={
            "data": {
                **auth.data,
                "UserDetailList": [
                    {
                        "UserName": "other",
                        "UserPolicyList": [
                            {"PolicyName": "SamePolicyName", "PolicyDocument": ALLOW_ALL}
                        ],
                    }
                ],
            }
        }
    )
    linked = save_inventory(
        directory,
        project,
        functions(
            REGION, function(REGION, "matching"), function(REGION, "nonmatching", "other/processor")
        ),
        instances(REGION, instance(1)),
    )
    full = save_full_snapshot(directory, project, [auth], inventory_snapshot=linked)
    managed_at = NOW + timedelta(days=1)
    managed = save_full_snapshot(
        directory,
        project,
        [
            at(
                entry(
                    MANAGED,
                    "global",
                    [
                        {"Arn": ADMIN, "Document": ALLOW_ALL},
                        {"Arn": BOUNDARY, "Document": SCOPED},
                        {"Arn": f"{ADMIN}-unattached", "Document": ALLOW_ALL},
                    ],
                ),
                managed_at,
            )
        ],
        kind="complement",
        parent=full,
        started_at=managed_at,
    )
    org_at = NOW + timedelta(days=2)
    org = entry(
        ORG,
        "global",
        {
            "organization_id": "o-example123",
            "management_account_id": "111111111111",
        },
    )
    organization = save_full_snapshot(
        directory,
        project,
        [at(org, org_at)],
        kind="complement",
        parent=full,
        started_at=org_at,
    )
    chain = entry(
        SCPS,
        "global",
        {
            "account_id": project.account_id,
            "management_account_id": "111111111111",
            "chain": [
                {"Type": "ACCOUNT", "TargetId": project.account_id, "Policies": []},
                {
                    "Type": "ROOT",
                    "TargetId": "r-example",
                    "Policies": [{"Id": "p-bounded", "Content": ALLOW_ALL}],
                },
            ],
        },
    )
    scp_at = NOW + timedelta(days=3)
    limits = save_full_snapshot(
        directory,
        project,
        [at(chain, scp_at)],
        kind="complement",
        parent=full,
        started_at=scp_at,
    )

    body, rows, _ = read_roles(tmp_path, project.slug)

    declared = [row for row in rows if "point" in row]
    assert {row["point"] for row in declared} == {"5.1", "5.2", "5.3", "5.8"}
    assert all(row.get("role_arn", ROLE_ARN) == ROLE_ARN for row in declared)
    assert f"{ADMIN}-unattached" not in body
    grants = [row for row in declared if row["point"] == "5.1"]
    assert [row["policy"] for row in grants] == [ADMIN]
    assignments = {row["policy"]: row for row in declared if row["point"] == "5.2"}
    assert assignments[ADMIN]["document_status"] == "readable"
    assert assignments[f"{ADMIN}-missing"]["document_status"] == "unavailable"
    assert assignments["Broken"]["document_status"] == "malformed"
    broad = {row["policy"]: row for row in declared if row["point"] == "5.3"}
    assert broad["SamePolicyName"]["scope_observation"] == "scoped"
    assert broad[ADMIN]["scope_observation"] == "wildcard"
    boundary = next(row for row in declared if row.get("policy_arn") == BOUNDARY)
    assert boundary["attachment"] == "attached"
    scp = next(row for row in declared if row.get("policy_id") == "p-bounded")
    assert scp["applicability"] == "applicable"
    for row, field, snapshot, key, date in (
        (assignments[ADMIN], "assignment", full, AUTH, NOW),
        (broad[ADMIN], "policy_document", managed, MANAGED, managed_at),
        (boundary, "boundary_document", managed, MANAGED, managed_at),
        (scp, "scp_chain", limits, SCPS, scp_at),
        (scp, "organization", organization, ORG, org_at),
    ):
        assert row["sources"][field] == {
            "snapshot": snapshot,
            "key": key,
            "region": "global",
            "collected_at": date.isoformat(),
        }
        assert (
            read_snapshot_entry(
                directory, SnapshotCitation(snapshot=snapshot, key=key, region="global")
            ).collected_at
            == date
        )


@pytest.mark.parametrize("case", ["denied", "malformed", "missing_role", "foreign_manifest"])
def test_known_mapping_keeps_unknown_iam_context(tmp_path, case):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    linked = save_inventory(
        directory, project, functions(REGION, function(REGION, "still-visible"))
    )
    auth = {
        "denied": entry(AUTH, "global", None, CollectionStatus.access_denied),
        "malformed": entry(AUTH, "global", {"RoleDetailList": "broken"}),
        "missing_role": authorization(role_detail(role_arn=LOOKALIKE)),
        "foreign_manifest": authorization(role_detail()),
    }[case]
    full_project = (
        project.model_copy(update={"account_id": "987654321098"})
        if case == "foreign_manifest"
        else project
    )
    if case == "foreign_manifest":
        # Keep linked workload scope valid; put the foreign IAM evidence in a retry instead.
        full = save_full_snapshot(directory, project, (), inventory_snapshot=linked)
        later = NOW + timedelta(days=1)
        save_full_snapshot(
            directory,
            full_project,
            [at(auth, later)],
            kind="complement",
            parent=full,
            started_at=later,
        )
    else:
        save_full_snapshot(directory, full_project, [auth], inventory_snapshot=linked)

    _, rows, _ = read_roles(tmp_path, project.slug)

    assert (
        next(row for row in rows if row.get("function_name") == "still-visible")["role_arn"]
        == ROLE_ARN
    )
    context = next(row for row in rows if row.get("observation") == "role_context")
    assert context["role_arn"] == ROLE_ARN
    assert context["context"] == "unavailable"
    assert not any(row.get("point") in {"5.1", "5.2", "5.3"} for row in rows)


def test_unreadable_policy_context_does_not_hide_resolved_ec2_configuration(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    linked = save_inventory(directory, project, instances(REGION, instance(1)))
    role = {
        **role_detail(),
        "RolePolicyList": [
            {"PolicyName": "Unreadable", "PolicyDocument": "[" * 10000 + "]" * 10000}
        ],
    }
    full = save_full_snapshot(directory, project, [authorization(role)], inventory_snapshot=linked)

    body, rows, _ = read_roles(tmp_path, project.slug)

    workload = next(row for row in rows if "instance_id" in row)
    assert workload["role_arn"] == ROLE_ARN
    assert workload["role_resolution"]["snapshot"] == full
    assert "Saved IAM declarations could not be read" in body


def test_managed_body_from_wrong_capture_cannot_upgrade_a_verified_attachment(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    linked = save_inventory(directory, project, functions(REGION, function(REGION, "assigned")))
    role = {**role_detail(), "AttachedManagedPolicies": [{"PolicyArn": BOUNDARY}]}
    del role["RoleId"]  # The exact ARN suffices for declaration ownership, not EC2 resolution.
    full = save_full_snapshot(directory, project, [authorization(role)], inventory_snapshot=linked)
    later = NOW + timedelta(days=1)
    foreign = project.model_copy(update={"account_id": "987654321098"})
    retry = save_full_snapshot(
        directory,
        foreign,
        [at(entry(MANAGED, "global", [{"Arn": BOUNDARY, "Document": ALLOW_ALL}]), later)],
        kind="complement",
        parent=full,
        started_at=later,
    )

    _, rows, tokens = read_roles(tmp_path, project.slug)

    assert not any(row.get("point") == "5.1" for row in rows)
    for point in ("5.2", "5.3"):
        row = next(row for row in rows if row.get("point") == point)
        assert row["policy"] == BOUNDARY
        assert row["document_status"] == "unavailable"
        assert set(row["sources"]) == {"assignment"}
    assert f"[[evidence:{retry}/{MANAGED}@global]]" not in tokens
