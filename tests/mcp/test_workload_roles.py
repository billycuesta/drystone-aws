import json
from datetime import timedelta

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, read_snapshot_entry
from drystone.logbook.store import append
from drystone.phases.progress import record_resolution
from drystone.project.store import create_project
from tests.mcp.test_reading import (
    NOW,
    call_tool,
    entry,
    evidence_footer,
    make_project,
    save_full_snapshot,
    untrusted_payload,
    without_long_read_notice,
)

KEY = "inventory/lambda_functions"
AUTH = "iam/authorization_details"
EC2 = "inventory/ec2_instances"
PROFILE_ARN = "arn:aws:iam::123456789012:instance-profile/compute/service-profile"
PROFILE_ID = "AIPAXXXXXXXXXXXXXXXXX"
ROLE_ARN = "arn:aws:iam::123456789012:role/jobs/processor"
ROLE_ID = "AROAXXXXXXXXXXXXXXXXX"
REGION = "eu-west-1"
EMPTY = "eu-west-2"
DENIED = "eu-west-3"
MISSING = "eu-central-1"
MALFORMED = "eu-central-2"
OUTSIDE = "us-west-2"
INVENTORY_AT = NOW - timedelta(days=1)


def at(item, date):
    return item.model_copy(update={"collected_at": date})


def function(region, name, role="jobs/processor"):
    return {
        "FunctionName": name,
        "FunctionArn": f"arn:aws:lambda:{region}:123456789012:function:{name}",
        "Role": f"arn:aws:iam::123456789012:role/{role}",
    }


def functions(region, *rows):
    return entry(KEY, region, {"count": len(rows), "resources": list(rows)}).model_copy(
        update={"api_calls": ("lambda:ListFunctions",)}
    )


def read_roles(base, slug, **kwargs):
    body_parts, records, tokens = [], [], set()
    page = total = 1
    while page <= total:
        output = without_long_read_notice(
            call_tool(
                base, slug, "phase_facts", item_id="5.7", page=page, **{"detail": True, **kwargs}
            )
        )
        assert "Item 5.7 | Evidence status and facts" in output, output
        assert len(output) <= 4096
        payload, *footer = evidence_footer(output)
        header, block = payload.split("\n", 1)
        total = int(header.rsplit(" ", 1)[1])
        body = untrusted_payload(block)
        body_parts.append(body)
        for line in body.splitlines():
            if line.startswith("{"):
                record = json.loads(line)
                records.append(record)
                for source in (
                    record,
                    record.get("role_resolution", {}),
                    *record.get("sources", {}).values(),
                ):
                    if snapshot := source.get("snapshot"):
                        assert (
                            f"[[evidence:{snapshot}/{source['key']}@{source['region']}]]" in footer
                        )
        tokens.update(footer)
        page += 1
    return "\n".join(body_parts), records, tokens


@pytest.mark.parametrize("iam", ["missing", "denied", "malformed"])
def test_workload_roles_use_only_the_linked_inventory_in_full_manifest_regions(tmp_path, iam):
    enabled = (REGION, EMPTY, DENIED, MISSING, MALFORMED, OUTSIDE)
    project = make_project(language="es", regions=enabled)
    directory = create_project(project, base=tmp_path)
    assigned = function(REGION, "linked-assignment")
    inventory_entries = (
        functions(REGION, assigned, {"FunctionName": "legacy"}, function(REGION, "broken", "*")),
        functions(EMPTY),
        entry(KEY, DENIED, None, CollectionStatus.access_denied),
        entry(KEY, MALFORMED, {"count": 0}),
        functions(OUTSIDE, function(OUTSIDE, "outside-full")),
    )
    linked = save_full_snapshot(
        directory,
        project,
        [at(item, INVENTORY_AT + timedelta(seconds=1)) for item in inventory_entries],
        kind="inventory",
        started_at=INVENTORY_AT,
    )
    iam_entries = {
        "missing": [],
        "denied": [entry(AUTH, "global", None, CollectionStatus.access_denied)],
        "malformed": [entry(AUTH, "global", {"RoleDetailList": "invalid"})],
    }[iam]
    full = save_full_snapshot(
        directory,
        project.model_copy(update={"regions": enabled[:-1]}),
        [*iam_entries, functions(REGION, function(REGION, "in-full-not-inventory"))],
        inventory_snapshot=linked,
    )
    later = NOW + timedelta(days=1)
    for kind, name in (("inventory", "unlinked-newer"), ("complement", "in-complement")):
        save_full_snapshot(
            directory,
            project,
            [at(functions(REGION, function(REGION, name)), later)],
            kind=kind,
            parent=full if kind == "complement" else None,
            started_at=later,
        )
        later += timedelta(days=1)
    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()

    body, records, tokens = read_roles(tmp_path, project.slug)

    assert "Partial service coverage: Lambda and EC2" in body
    assert "ECS task and task execution role configuration" in body
    assert not any(
        excluded in body
        for excluded in ("outside-full", "in-full-not-inventory", "unlinked-newer", "in-complement")
    )
    assert {r["region"]: r["status"] for r in records if "status" in r and r["key"] == KEY} == {
        REGION: "collected",
        EMPTY: "collected_empty",
        DENIED: "access_denied",
        MISSING: "not_collected",
        MALFORMED: "malformed",
    }
    observations = {r["function_name"]: r for r in records if "function_name" in r}
    assert set(observations) == {"linked-assignment", "legacy", "broken"}
    observation = observations["linked-assignment"]
    assert observation["assignment"] == "observed"
    assert observation["function_arn"] == assigned["FunctionArn"]
    assert observation["role_arn"] == assigned["Role"]
    assert observation["collected_at"] == (INVENTORY_AT + timedelta(seconds=1)).isoformat()
    for name in ("legacy", "broken"):
        assert observations[name]["assignment"] == "unverified"
        assert "role_arn" not in observations[name]
    cited_regions = (REGION, EMPTY, DENIED, MALFORMED)
    assert tokens == {f"[[evidence:{linked}/{KEY}@{region}]]" for region in cited_regions}
    for region in cited_regions:
        assert read_snapshot_entry(
            directory, SnapshotCitation(snapshot=linked, key=KEY, region=region)
        ) in [at(item, INVENTORY_AT + timedelta(seconds=1)) for item in inventory_entries]
    assert logbook.read_bytes() == before


def test_current_older_full_without_link_does_not_use_a_saved_inventory(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    linked = save_full_snapshot(
        directory,
        project,
        [at(functions(REGION, function(REGION, "prior-link")), INVENTORY_AT)],
        kind="inventory",
        started_at=INVENTORY_AT,
    )
    prior = NOW - timedelta(hours=1)
    save_full_snapshot(directory, project, (), inventory_snapshot=linked, started_at=prior)
    save_full_snapshot(directory, project, [functions(REGION, function(REGION, "full-only"))])
    later = NOW + timedelta(days=1)
    save_full_snapshot(
        directory,
        project,
        [at(functions(REGION, function(REGION, "unlinked")), later)],
        kind="inventory",
        started_at=later,
    )
    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")

    body, records, tokens = read_roles(tmp_path, project.slug)

    assert "No inventory is linked to the current full snapshot" in body
    assert not any(name in body for name in ("full-only", "unlinked", "prior-link"))
    assert [r["status"] for r in records if r.get("observation") == "ecs_region"] == [
        "not_collected"
    ]
    assert not tokens


def test_unverified_regional_source_does_not_hide_other_assignments(tmp_path):
    project = make_project(regions=(REGION, DENIED))
    directory = create_project(project, base=tmp_path)
    retained = [function(REGION, f"retained-{i}") for i in range(32)]
    linked = save_full_snapshot(
        directory,
        project,
        [
            at(functions(REGION, *retained, None), INVENTORY_AT),
            at(functions(DENIED, function(DENIED, "misplaced")), INVENTORY_AT),
        ],
        kind="inventory",
        started_at=INVENTORY_AT,
    )
    full = save_full_snapshot(
        directory, project, [entry(AUTH, "global", {})], inventory_snapshot=linked
    )
    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    root = directory / "snapshots"
    (root / full / "evidence" / AUTH / "global.json").write_text("{", encoding="utf-8")
    origin = root / linked / "evidence" / KEY
    (origin / f"{DENIED}.json").write_bytes((origin / f"{REGION}.json").read_bytes())

    _, records, tokens = read_roles(tmp_path, project.slug)

    assert {r["region"]: r["status"] for r in records if "status" in r and r["key"] == KEY} == {
        REGION: "malformed",
        DENIED: "unverified_source",
    }
    assert [r["function_arn"] for r in records if r.get("assignment") == "observed"] == [
        row["FunctionArn"] for row in retained
    ]
    assert tokens == {f"[[evidence:{linked}/{KEY}@{REGION}]]"}


def instances(region, *rows):
    return entry(EC2, region, {"count": len(rows), "resources": list(rows)}).model_copy(
        update={"api_calls": ("ec2:DescribeInstances",)}
    )


def instance_id(n):
    return f"i-{n:017x}"


def instance(n, *, arn=PROFILE_ARN, id_=PROFILE_ID):
    return {"InstanceId": instance_id(n), "IamInstanceProfile": {"Arn": arn, "Id": id_}}


def role_detail(*, role_arn=ROLE_ARN, role_id=ROLE_ID, arn=PROFILE_ARN, id_=PROFILE_ID):
    role = {
        "Arn": role_arn,
        "RoleId": role_id,
        "RoleName": role_arn.rsplit("/", 1)[-1],
        "Path": "/" + role_arn.split("role/", 1)[1].rsplit("/", 1)[0] + "/",
        "CreateDate": NOW.isoformat(),
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": []},
    }
    return {
        **role,
        "InstanceProfileList": [
            {
                "Arn": arn,
                "InstanceProfileId": id_,
                "InstanceProfileName": arn.rsplit("/", 1)[-1],
                "Path": "/" + arn.split("instance-profile/", 1)[1].rsplit("/", 1)[0] + "/",
                "CreateDate": NOW.isoformat(),
                "Roles": [role],
            }
        ],
    }


def authorization(*roles):
    return entry(
        AUTH,
        "global",
        {
            "RoleDetailList": list(roles),
            "UserDetailList": [],
            "GroupDetailList": [],
            "Policies": [],
        },
    ).model_copy(update={"api_calls": ("iam:GetAccountAuthorizationDetails",)})


def save_inventory(directory, project, *entries):
    return save_full_snapshot(
        directory,
        project,
        [at(item, INVENTORY_AT) for item in entries],
        kind="inventory",
        started_at=INVENTORY_AT,
    )


def test_ec2_role_traces_use_distinct_scoped_sources_and_keep_profile_states(tmp_path):
    project = make_project(regions=(REGION, EMPTY, DENIED, MISSING, MALFORMED))
    directory = create_project(project, base=tmp_path)
    inventory = save_inventory(
        directory,
        project,
        functions(REGION, function(REGION, "related-function")),
        instances(
            REGION,
            instance(1),
            {"InstanceId": instance_id(2), "IamInstanceProfile": None},
            {"InstanceId": instance_id(3)},
            {"InstanceId": instance_id(4), "IamInstanceProfile": {"Arn": []}},
            instance(5, arn=PROFILE_ARN.replace("123456789012", "987654321098")),
            instance(6, id_=None),
        ),
        instances(EMPTY),
        entry(EC2, DENIED, None, CollectionStatus.access_denied),
        entry(
            EC2,
            MALFORMED,
            {"count": 0, "resources": [{"InstanceId": instance_id(7), "IamInstanceProfile": None}]},
        ),
        instances(OUTSIDE, instance(10)),
    )
    full = save_full_snapshot(
        directory,
        project,
        [authorization(role_detail()), instances(REGION, instance(8))],
        inventory_snapshot=inventory,
    )
    later = NOW + timedelta(days=1)
    save_full_snapshot(
        directory,
        project,
        [at(instances(REGION, instance(9)), later)],
        kind="inventory",
        started_at=later,
    )
    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()

    _, records, tokens = read_roles(tmp_path, project.slug)

    assert {r["region"]: r["status"] for r in records if "status" in r and r["key"] == EC2} == {
        REGION: "collected",
        EMPTY: "collected_empty",
        DENIED: "access_denied",
        MISSING: "not_collected",
        MALFORMED: "malformed",
    }
    ec2 = {r["instance_id"]: r for r in records if "instance_id" in r}
    assert {key: row["assignment"] for key, row in ec2.items()} == {
        instance_id(1): "observed",
        instance_id(2): "no_profile",
        instance_id(3): "unverified",
        instance_id(4): "unverified",
        instance_id(5): "role_unresolved",
        instance_id(6): "role_unresolved",
        instance_id(7): "unverified",
    }
    traced = ec2[instance_id(1)]
    assert traced["account_id"] == project.account_id
    assert traced["profile_arn"] == PROFILE_ARN
    assert traced["profile_id"] == PROFILE_ID
    assert traced["role_arn"] == ROLE_ARN
    assert traced["snapshot"] == inventory
    assert traced["collected_at"] == INVENTORY_AT.isoformat()
    assert traced["role_resolution"] == {
        "snapshot": full,
        "key": AUTH,
        "region": "global",
        "collected_at": NOW.isoformat(),
    }
    for n in range(2, 8):
        assert "role_arn" not in ec2[instance_id(n)]
        assert "role_resolution" not in ec2[instance_id(n)]
    for snapshot, key, region, date in (
        (inventory, EC2, REGION, INVENTORY_AT),
        (full, AUTH, "global", NOW),
    ):
        assert f"[[evidence:{snapshot}/{key}@{region}]]" in tokens
        cited = read_snapshot_entry(
            directory, SnapshotCitation(snapshot=snapshot, key=key, region=region)
        )
        assert cited.collected_at == date
    assert logbook.read_bytes() == before


def test_ec2_role_trace_survives_unrelated_role_without_instance_profile_list(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    inventory = save_inventory(directory, project, instances(REGION, instance(1)))
    unrelated = role_detail(role_arn=f"{ROLE_ARN}-other", role_id=ROLE_ID[:-1] + "B")
    del unrelated["InstanceProfileList"]
    full = save_full_snapshot(
        directory,
        project,
        [authorization(role_detail(), unrelated)],
        inventory_snapshot=inventory,
    )
    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")

    _, records, tokens = read_roles(tmp_path, project.slug)

    (traced,) = [record for record in records if "instance_id" in record]
    assert traced["instance_id"] == instance_id(1)
    assert traced["assignment"] == "observed"
    assert traced["profile_arn"] == PROFILE_ARN
    assert traced["profile_id"] == PROFILE_ID
    assert traced["role_arn"] == ROLE_ARN
    assert traced["snapshot"] == inventory
    assert traced["collected_at"] == INVENTORY_AT.isoformat()
    assert traced["role_resolution"] == {
        "snapshot": full,
        "key": AUTH,
        "region": "global",
        "collected_at": NOW.isoformat(),
    }
    assert tokens == {
        f"[[evidence:{inventory}/{EC2}@{REGION}]]",
        f"[[evidence:{full}/{AUTH}@global]]",
    }


@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "denied",
        "bad_role_list",
        "unmapped",
        "same_name",
        "recreated_profile",
        "competing_roles",
        "conflicting_profile_id",
        "conflicting_nested_role",
        "foreign_role_arn",
        "corrupt_file",
        "foreign_origin",
        "wrong_partition",
        "wrong_timestamp",
        "wrong_entry_region",
        "unrelated_auth",
        "verified_retry",
        "conflicting_retry",
        "retry_wrong_parent",
    ],
)
def test_ec2_profile_resolution_uses_only_verified_unique_iam_evidence(tmp_path, case):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    linked = save_inventory(
        directory,
        project,
        instances(REGION, instance(1)),
        functions(REGION, function(REGION, "independent")),
    )
    role = role_detail()
    another_role_id, another_profile_id = ROLE_ID[:-1] + "B", PROFILE_ID[:-1] + "B"
    if case == "conflicting_nested_role":
        role["InstanceProfileList"][0]["Roles"][0]["RoleId"] = another_role_id
    good = authorization(role)
    candidates = {
        "missing": [],
        "denied": [entry(AUTH, "global", None, CollectionStatus.access_denied)],
        "bad_role_list": [entry(AUTH, "global", {"RoleDetailList": {}})],
        "unmapped": [authorization({**role, "InstanceProfileList": []})],
        "same_name": [
            authorization(
                role_detail(arn=PROFILE_ARN.replace("compute", "other"), id_=another_profile_id)
            )
        ],
        "recreated_profile": [authorization(role_detail(id_=another_profile_id))],
        "competing_roles": [
            authorization(role, role_detail(role_arn=ROLE_ARN + "-other", role_id=another_role_id))
        ],
        "conflicting_profile_id": [authorization(role, role_detail(arn=PROFILE_ARN + "-other"))],
        "foreign_role_arn": [
            authorization(role_detail(role_arn=ROLE_ARN.replace("123456789012", "987654321098")))
        ],
        "unrelated_auth": [],
        "verified_retry": [entry(AUTH, "global", None, CollectionStatus.access_denied)],
    }.get(case, [good])
    full = save_full_snapshot(directory, project, candidates, inventory_snapshot=linked)
    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    root = directory / "snapshots" / full
    if case == "corrupt_file":
        (root / "evidence" / AUTH / "global.json").write_text("{", encoding="utf-8")
    elif case in {"wrong_entry_region", "wrong_timestamp"}:
        changes = (
            {"region": REGION} if case == "wrong_entry_region" else {"collected_at": INVENTORY_AT}
        )
        (root / "evidence" / AUTH / "global.json").write_text(
            good.model_copy(update=changes).model_dump_json(), encoding="utf-8"
        )
    elif case in {
        "foreign_origin",
        "wrong_partition",
        "verified_retry",
        "conflicting_retry",
        "retry_wrong_parent",
    }:
        later = NOW + timedelta(days=1)
        retry_data = (
            authorization(role_detail(role_arn=ROLE_ARN + "-other", role_id=another_role_id))
            if case == "conflicting_retry"
            else good
        )
        retry = save_full_snapshot(
            directory,
            project,
            [at(retry_data, later), at(entry("iam/password_policy", "global", {}), later)],
            kind="complement",
            parent=full,
            started_at=later,
        )
        path = directory / "snapshots" / retry / "manifest.json"
        manifest = json.loads(path.read_text())
        if case == "foreign_origin":
            manifest["account_id"] = "987654321098"
        elif case == "wrong_partition":
            manifest["partition"] = "aws-cn"
        elif case == "retry_wrong_parent":
            manifest["parameters"]["parent"] = "older-full"
        elif case == "verified_retry":
            (path.parent / "evidence/iam/password_policy/global.json").write_text("{")
        path.write_text(json.dumps(manifest), encoding="utf-8")
    elif case == "unrelated_auth":
        later = NOW + timedelta(days=1)
        for kind, parent in (("inventory", None), ("complement", "older-full")):
            save_full_snapshot(
                directory, project, [at(good, later)], kind=kind, parent=parent, started_at=later
            )
            later += timedelta(days=1)

    _, records, tokens = read_roles(tmp_path, project.slug)

    profile = next(r for r in records if "instance_id" in r)
    assert profile["profile_arn"] == PROFILE_ARN
    assert profile["profile_id"] == PROFILE_ID
    observed_lambda = next(r for r in records if r.get("function_name") == "independent")
    assert observed_lambda["role_arn"] == ROLE_ARN
    expected_tokens = {f"[[evidence:{linked}/{key}@{REGION}]]" for key in (KEY, EC2)}
    if case == "verified_retry":
        assert profile["assignment"] == "observed"
        assert profile["role_arn"] == ROLE_ARN
        assert profile["role_resolution"]["snapshot"] == retry
        assert profile["role_resolution"]["collected_at"] == later.isoformat()
        expected_tokens.add(f"[[evidence:{retry}/{AUTH}@global]]")
    else:
        assert profile["assignment"] == "role_unresolved"
        assert "role_arn" not in profile
        assert "role_resolution" not in profile
        context = next(r for r in records if r.get("observation") == "role_context")
        if case in {
            "unmapped",
            "same_name",
            "recreated_profile",
            "competing_roles",
            "conflicting_nested_role",
        }:
            # IAM can describe the Lambda role even when it does not resolve the EC2 profile.
            assert context["sources"]["role"]["snapshot"] == full
            expected_tokens.add(f"[[evidence:{full}/{AUTH}@global]]")
        else:
            assert context["context"] == "unavailable"
    assert tokens == expected_tokens


def test_historical_six_point_closure_is_not_rewritten_or_reopened(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, ())
    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    for item_id in ("5.1", "5.2", "5.3", "5.5", "5.6"):
        record_resolution(
            directory,
            "phase-5",
            item_id,
            "reviewed",
            basis="auditor_declaration",
            conclusion="Historical review",
        )
    append(
        directory, {"type": "phase_closed", "phase_id": "phase-5", "declared_limitations": ["5.8"]}
    )
    path = directory / "logbook.jsonl"
    historical = path.read_bytes()

    status = call_tool(tmp_path, project.slug, "phase_status")
    assert "Status: closed" in status
    assert "Last closure — declared limitations: 5.8" in status
    read_roles(tmp_path, project.slug)
    assert path.read_bytes() == historical

    assert (
        call_tool(tmp_path, project.slug, "phase_reopen", phase_id="phase-5") == "phase-5 reopened"
    )
    status = call_tool(tmp_path, project.slug, "phase_status")
    assert "Status: in_progress" in status
    assert "Required progress: 5/10" in status
    assert "Required open: 5.4, 5.7, 5.8, 5.9, 5.10" in status
    assert "Last closure — declared limitations: 5.8" in status
    assert path.read_bytes().startswith(historical)
