from datetime import timedelta

import pytest

from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.mcp.test_administrative_permissions import (
    ORG,
    OWNER,
    SCPS,
    auth,
    document,
    inline,
    org,
    scp,
)
from tests.mcp.test_ecs_workload_roles import (
    DEFINITIONS,
    arn,
    cluster,
    definition,
    definitions,
    ecs,
    task,
)
from tests.mcp.test_reading import (
    NOW,
    call_server_tool,
    clean_read,
    entry,
    identity_user,
    make_project,
    save_full_snapshot,
)
from tests.mcp.test_workload_inventory import data_rows, pages
from tests.mcp.test_workload_roles import (
    AUTH,
    EC2,
    EMPTY,
    REGION,
    ROLE_ARN,
    function,
    functions,
    instance,
    instances,
)
from tests.mcp.test_workload_roles import KEY as LAMBDA

ACCOUNT = "123456789012"
UPDATE = "lambda:UpdateFunctionCode"
CONFIG = "lambda:UpdateFunctionConfiguration"
PASS = "iam:PassRole"
REPOS = "ecr/repositories"
POLICIES = "ecr/repository_policies"


def statement(action, resource="*", effect="Allow", **fields):
    return {"Action": action, "Resource": resource, "Effect": effect, **fields}


def editor(name, *statements, **fields):
    return identity_user(name, UserPolicyList=[inline("Workload", *statements)], **fields)


def linked_inventory(directory, project, *sources):
    return save_full_snapshot(
        directory, project, sources, kind="inventory", started_at=NOW - timedelta(days=1)
    )


def citation(snapshot, source, region="global"):
    return f"[[evidence:{snapshot}/{source}@{region}]]"


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_4_pages_cited_grants_and_distinguishes_limits(tmp_path, language):
    es = language == "es"
    project = make_project(language=language, regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    jobs = [function(REGION, f"job-{i:02}") for i in range(24)]
    scope = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:job-*"
    exact = jobs[0]["FunctionArn"]
    boundary = f"arn:aws:iam::{ACCOUNT}:policy/ReadOnly"
    linked = linked_inventory(
        directory, project, functions(REGION, *jobs), functions(EMPTY, function(EMPTY, "outside"))
    )
    chain = scp(statement("*"))
    chain["chain"][0]["Policies"].append(
        {
            "Id": "p-DenyEditor",
            "Content": document(
                statement(
                    UPDATE,
                    exact,
                    "Deny",
                    Condition={
                        "ArnEquals": {
                            "aws:PrincipalArn": f"arn:aws:iam::{ACCOUNT}:user/scp-limited"
                        }
                    },
                )
            ),
        }
    )
    full = save_full_snapshot(
        directory,
        project,
        [
            entry(
                AUTH,
                "global",
                auth(
                    editor("editor", statement(UPDATE, scope)),
                    editor("with-pass", statement(CONFIG, exact), statement(PASS, ROLE_ARN)),
                    editor("missing-pass", statement(CONFIG, exact)),
                    editor(
                        "explicit-deny", statement(UPDATE, exact), statement(UPDATE, exact, "Deny")
                    ),
                    editor(
                        "boundary-limited",
                        statement(UPDATE, exact),
                        PermissionsBoundary={"PermissionsBoundaryArn": boundary},
                    ),
                    editor("scp-limited", statement(UPDATE, exact)),
                    editor(
                        "unknown-pass",
                        statement(CONFIG, exact),
                        statement(PASS, ROLE_ARN),
                        statement(PASS, f"arn:aws:iam::{ACCOUNT}:role/${{aws:username}}", "Deny"),
                    ),
                    editor(
                        "unknown-scope",
                        statement(UPDATE, exact),
                        statement(UPDATE, f"arn:aws:lambda:{REGION}:{ACCOUNT}", "Deny"),
                    ),
                    policies=[
                        {
                            "Arn": boundary,
                            "DefaultVersionId": "v1",
                            "PolicyVersionList": [
                                {"VersionId": "v1", "Document": document(statement("lambda:Get*"))}
                            ],
                        }
                    ],
                ),
            ),
            entry(ORG, "global", org(OWNER)),
            entry(SCPS, "global", chain),
            ecs(REGION, cluster(REGION, "active", [task(REGION, "active", 1, "RUNNING")])),
        ],
        inventory_snapshot=linked,
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    script = call_server_tool(server, "phase_start", phase_id=6)

    def read(**kwargs):
        return clean_read(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.4", **kwargs)
        )

    report = pages(read)
    first, detail = report[0], "\n".join(report[1:])
    assert (
        "Filtros: region, identity, resources" if es else "Filters: region, identity, resources"
    ) in first
    assert (
        "Identidades con permisos observados: 2" if es else "Identities with observed grants: 2"
    ) in first
    assert ("Límites de permisos" if es else "Permissions boundaries") in first
    assert "SCP" in first and "ecs:UpdateService" in first
    section = script.split("6.4 |", 1)[1].split("6.5 |", 1)[0]
    assert "phase_facts" in section and PASS in section
    assert "Later policy evaluation" not in section and "Más adelante" not in section
    label = "Permiso observado" if es else "Observed grant"
    grants = data_rows(detail, label)
    assert len(report) >= 3 and len(grants) == 25
    assert sum(UPDATE in row for row in grants) == 24
    (passed,) = [row for row in grants if CONFIG in row]
    assert "with-pass" in passed and ("satisfecho" if es else "satisfied") in passed
    for row in grants:
        assert citation(full, AUTH) in row and citation(full, SCPS) in row
        assert citation(linked, LAMBDA, REGION) in row
    assert all(
        name not in row
        for row in grants
        for name in (
            "missing-pass",
            "explicit-deny",
            "boundary-limited",
            "unknown-pass",
            "scp-limited",
            "unknown-scope",
        )
    )
    assert any(
        "unknown-pass" in row and PASS in row and citation(full, AUTH) in row
        for row in detail.splitlines()
    )
    assert "unknown-scope" in detail
    assert "missing-pass" not in detail
    assert not data_rows("\n".join(pages(read, identity="edit")[1:]), label)
    narrowed = pages(read, identity="user/editor", region=REGION, resources=["job-01"])
    assert data_rows("\n".join(narrowed[1:]), label) == [row for row in grants if "job-01" in row]
    assert not data_rows("\n".join(pages(read, region=EMPTY, identity="editor")[1:]), label)


def test_6_4_declares_legacy_snapshot_without_iam_or_linked_inventory(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, [functions(REGION, function(REGION, "full-only"))])
    server = build_server(project.slug, base=tmp_path)
    report = pages(
        lambda **args: clean_read(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.4", **args)
        )
    )
    assert "No inventory is linked to the current full snapshot." in report[0]
    assert "IAM authorization details unavailable" in report[0]
    assert all("full-only" not in page and "cannot change" not in page for page in report)


def test_6_4_uses_concrete_service_targets_and_reports_unread_repository_policy(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    code = function(REGION, "processor")
    layer = f"arn:aws:lambda:{REGION}:{ACCOUNT}:layer:shared"
    code["Layers"] = [{"Arn": layer + ":3"}]
    vm = instance(1)
    instance_arn = f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/{vm['InstanceId']}"
    linked = linked_inventory(directory, project, functions(REGION, code), instances(REGION, vm))
    running = task(REGION, "active", 1, "RUNNING")
    revision = running["taskDefinitionArn"]
    repo_base = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/"
    full = save_full_snapshot(
        directory,
        project,
        [
            entry(
                AUTH,
                "global",
                auth(
                    editor(
                        "operator",
                        statement("lambda:PublishLayerVersion", layer),
                        statement(
                            "ec2:ModifyInstanceAttribute",
                            instance_arn,
                            Condition={"StringEquals": {"ec2:Attribute": "userData"}},
                        ),
                        statement("ecs:ExecuteCommand", running["taskArn"]),
                        statement("ecs:RunTask", revision),
                        statement(
                            PASS,
                            ROLE_ARN,
                            Condition={
                                "StringEquals": {"iam:PassedToService": "ecs-tasks.amazonaws.com"}
                            },
                        ),
                        statement("ecs:UpdateService", arn(REGION, "service/active/example")),
                        statement(["ecr:PutImage", "ecr:CompleteLayerUpload"], repo_base + "*"),
                    )
                ),
            ),
            entry(ORG, "global", {"organization_id": None, "management_account_id": None}),
            ecs(REGION, cluster(REGION, "active", [running])),
            definitions(REGION, definition(revision, taskRoleArn=ROLE_ARN)),
            entry(
                REPOS,
                REGION,
                [
                    {"RepositoryName": name, "RepositoryArn": repo_base + name}
                    for name in ("visible", "unread")
                ],
            ),
            entry(
                POLICIES,
                REGION,
                [
                    {"RepositoryName": "visible", "Status": "not_found"},
                    {"RepositoryName": "unread", "Status": "access_denied"},
                ],
            ),
        ],
        inventory_snapshot=linked,
    )
    server = build_server(project.slug, base=tmp_path)
    report = pages(
        lambda **args: clean_read(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.4", **args)
        )
    )
    detail = "\n".join(report[1:])
    grants = data_rows(detail, "Observed grant")
    assert len(grants) == 4
    assert any(
        "lambda:PublishLayerVersion" in row
        and layer in row
        and citation(linked, LAMBDA, REGION) in row
        for row in grants
    )
    assert any(
        "ec2:ModifyInstanceAttribute" in row
        and vm["InstanceId"] in row
        and citation(linked, EC2, REGION) in row
        for row in grants
    )
    assert any(
        "ecs:ExecuteCommand" in row
        and "ecs:RunTask" in row
        and citation(full, DEFINITIONS, REGION) in row
        for row in grants
    )
    assert all("ecs:UpdateService" not in row for row in grants)
    assert any(
        "visible" in row
        and "ecr:PutImage" in row
        and "ecr:CompleteLayerUpload" in row
        and citation(full, POLICIES, REGION) in row
        for row in grants
    )
    assert all("unread" not in row for row in grants)
    assert any(
        "unread" in row and citation(full, POLICIES, REGION) in row
        for row in data_rows(detail, "Unresolved")
    )


def test_6_4_keeps_unresolved_saved_policy_layers_out_of_grants(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    code = function(REGION, "processor")
    linked = linked_inventory(directory, project, functions(REGION, code))
    full = save_full_snapshot(
        directory,
        project,
        [
            entry(
                AUTH,
                "global",
                auth(
                    editor("unverified-org", statement(UPDATE, code["FunctionArn"])),
                    editor(
                        "unread-boundary",
                        statement(UPDATE, code["FunctionArn"]),
                        PermissionsBoundary={
                            "PermissionsBoundaryArn": f"arn:aws:iam::{ACCOUNT}:policy/NotSaved"
                        },
                    ),
                ),
            ),
            entry(ORG, "global", org(OWNER)),
        ],
        inventory_snapshot=linked,
    )
    server = build_server(project.slug, base=tmp_path)
    report = pages(
        lambda **args: clean_read(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.4", **args)
        )
    )
    detail = "\n".join(report[1:])
    assert "Identities with observed grants: 0" in report[0]
    assert "Permissions boundaries" in report[0] and "SCP" in report[0]
    assert not data_rows(detail, "Observed grant")
    assert any(
        "unread-boundary" in row
        and "permissions boundary unresolved" in row
        and citation(full, AUTH) in row
        and citation(linked, LAMBDA, REGION) in row
        for row in data_rows(detail, "Unresolved")
    )
    assert any(
        "unverified-org" in row and "SCP applicability" in row and citation(full, ORG) in row
        for row in data_rows(detail, "Unresolved")
    )


def test_6_4_repository_deny_can_invalidate_an_identity_allow(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    arn = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/example"
    put = statement("ecr:PutImage", arn)
    boundary = f"arn:aws:iam::{ACCOUNT}:policy/BoundedPush"
    full = save_full_snapshot(
        directory,
        project,
        [
            entry(
                AUTH,
                "global",
                auth(
                    editor(
                        "bounded", put, PermissionsBoundary={"PermissionsBoundaryArn": boundary}
                    ),
                    editor("unbounded", put),
                    policies=[
                        {
                            "Arn": boundary,
                            "DefaultVersionId": "v1",
                            "PolicyVersionList": [
                                {"VersionId": "v1", "Document": document(put)},
                            ],
                        }
                    ],
                ),
            ),
            entry(ORG, "global", {"organization_id": None, "management_account_id": None}),
            entry(REPOS, REGION, [{"RepositoryName": "example", "RepositoryArn": arn}]),
            entry(
                POLICIES,
                REGION,
                [
                    {
                        "RepositoryName": "example",
                        "Status": "collected",
                        "Document": document(
                            statement(
                                "ecr:PutImage",
                                arn,
                                "Deny",
                                NotPrincipal={"AWS": f"arn:aws:iam::{ACCOUNT}:user/bounded"},
                            ),
                        ),
                    }
                ],
            ),
        ],
    )
    server = build_server(project.slug, base=tmp_path)
    report = pages(
        lambda **args: clean_read(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.4", **args)
        )
    )
    detail = "\n".join(report[1:])
    assert not data_rows(detail, "Observed grant")
    (denied,) = data_rows(detail, "Restricted in saved policies")
    assert "user/unbounded" in denied and citation(full, POLICIES, REGION) in denied
    (unresolved,) = data_rows(detail, "Unresolved")
    assert "user/bounded" in unresolved and "NotPrincipal" in unresolved
    assert citation(full, POLICIES, REGION) in unresolved


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_4_checks_execute_command_on_the_observed_task_and_its_cluster(tmp_path, language):
    project = make_project(language=language, regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    running = task(REGION, "active", 1, "RUNNING")
    other = task(REGION, "other", 2, "RUNNING")
    execute = "ecs:ExecuteCommand"
    boundary = f"arn:aws:iam::{ACCOUNT}:policy/NoActiveClusterExec"
    full = save_full_snapshot(
        directory,
        project,
        [
            entry(
                AUTH,
                "global",
                auth(
                    editor("on-cluster", statement(execute, running["clusterArn"])),
                    editor("on-tasks", statement(execute, arn(REGION, "task/active/*"))),
                    editor("other-cluster", statement(execute, other["clusterArn"])),
                    editor("other-tasks", statement(execute, arn(REGION, "task/other/*"))),
                    editor(
                        "denied-on-task",
                        statement(execute, running["clusterArn"]),
                        statement(execute, running["taskArn"], "Deny"),
                    ),
                    editor(
                        "bounded-on-cluster",
                        statement(execute, running["taskArn"]),
                        PermissionsBoundary={"PermissionsBoundaryArn": boundary},
                    ),
                    policies=[
                        {
                            "Arn": boundary,
                            "DefaultVersionId": "v1",
                            "PolicyVersionList": [
                                {
                                    "VersionId": "v1",
                                    "Document": document(
                                        statement(execute),
                                        statement(execute, running["clusterArn"], "Deny"),
                                    ),
                                }
                            ],
                        }
                    ],
                ),
            ),
            entry(ORG, "global", {"organization_id": None, "management_account_id": None}),
            ecs(REGION, cluster(REGION, "active", [running]), cluster(REGION, "other", [other])),
        ],
    )
    server = build_server(project.slug, base=tmp_path)
    report = pages(
        lambda **args: clean_read(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.4", **args)
        ),
        region=REGION,
        resources=[running["taskArn"]],
    )
    detail = "\n".join(report[1:])
    es = language == "es"
    grants = data_rows(detail, "Permiso observado" if es else "Observed grant")
    assert {row.split(" | ")[1] for row in grants} == {"user/on-cluster", "user/on-tasks"}
    for row in grants:
        assert execute in row and running["taskArn"] in row
        assert citation(full, AUTH) in row and citation(full, "ecs/tasks", REGION) in row
    assert any(f"{execute} ({running['clusterArn']})" in row for row in grants)
    restricted = data_rows(
        detail, "Restringido en las políticas guardadas" if es else "Restricted in saved policies"
    )
    assert {row.split(" | ")[1] for row in restricted} == {
        "user/denied-on-task",
        "user/bounded-on-cluster",
    }
    assert all(execute in row and citation(full, AUTH) in row for row in restricted)


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_4_declares_layer_publication_scope_for_a_function_without_saved_layers(
    tmp_path, language
):
    project = make_project(language=language, regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    linked = linked_inventory(directory, project, functions(REGION, function(REGION, "bare")))
    publish = "lambda:PublishLayerVersion"
    save_full_snapshot(
        directory,
        project,
        [
            entry(AUTH, "global", auth(editor("publisher", statement(publish)))),
            entry(ORG, "global", {"organization_id": None, "management_account_id": None}),
        ],
        inventory_snapshot=linked,
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    script = call_server_tool(server, "phase_start", phase_id=6)
    report = pages(
        lambda **args: clean_read(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.4", **args)
        ),
        identity="user/publisher",
        resources=["bare"],
    )
    detail = "\n".join(report[1:])
    es = language == "es"
    label = "Límites detectados:" if es else "Limits found:"
    assert any(label in row and publish in row for row in report[0].splitlines())
    assert publish in script.split("6.4 |", 1)[1].split("6.5 |", 1)[0]
    scope = "solo se evalúa para" if es else "is evaluated only for"
    assert any(
        publish in row and scope in row and citation(linked, LAMBDA, REGION) in row
        for row in detail.splitlines()
    )
    assert not data_rows(detail, "Permiso observado" if es else "Observed grant")
