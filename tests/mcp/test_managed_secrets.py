"""Read item 7.6 through MCP over saved synthetic snapshots."""

from datetime import timedelta

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.mcp.test_data_store_inventory import EAST, WEST, regions, saved
from tests.mcp.test_reading import NOW, call_server_tool, make_project, save_full_snapshot, unalias
from tests.mcp.test_workload_inventory import data_rows, pages

ACCOUNT, FOREIGN, KNOWN = "000000000000", "111111111111", "222222222222"
SECRETS = "secretsmanager/secrets"
DETAILS = "secretsmanager/secret_details"
POLICIES = "secretsmanager/resource_policies"
PARAMETERS = "ssm/parameters"
ORG = "organizations/organization"
ACTIONS = {
    SECRETS: "secretsmanager:ListSecrets",
    DETAILS: "secretsmanager:DescribeSecret",
    POLICIES: "secretsmanager:GetResourcePolicy",
    PARAMETERS: "ssm:DescribeParameters",
    ORG: "organizations:DescribeOrganization",
}
HIDDEN = "OMIT_SYNTHETIC_CLIENT_TEXT"
KEY = f"arn:aws:kms:{EAST}:{FOREIGN}:key/00000000-0000-4000-8000-000000000001"
FUNCTION = f"arn:aws:lambda:{EAST}:{ACCOUNT}:function:example-rotate"


def ago(days):
    return (NOW - timedelta(days=days)).isoformat()


def arn(name):
    return f"arn:aws:secretsmanager:{EAST}:{ACCOUNT}:secret:{name}-aaaaaa"


def secret(name, **fields):
    return {"Name": name, "ARN": arn(name), **fields}


def saved_read(key, rows, *, region=EAST, status="collected"):
    return saved(key, region, rows, ACTIONS[key], status)


def open_project(tmp_path, language, full, *, enabled=(EAST,), legacy=False):
    project = make_project(account_id=ACCOUNT, language=language, regions=(EAST,))
    directory = create_project(project, base=tmp_path)
    if legacy:
        name = save_full_snapshot(directory, project, [regions(*enabled), *full])
    else:
        linked = save_full_snapshot(
            directory,
            project,
            [regions(*enabled)],
            kind="inventory",
            started_at=NOW - timedelta(days=1),
        )
        name = save_full_snapshot(directory, project, full, inventory_snapshot=linked)
    server = build_server(project.slug, base=tmp_path)

    def tool(name, **kwargs):
        return unalias(call_server_tool(server, name, **kwargs), ACCOUNT)

    def read(**kwargs):
        return tool("phase_facts", detail=True, item_id="7.6", **kwargs)

    tool("phase_start", phase_id="phase-1")
    return directory, name, tool, read


def statement(principal, *, effect="Allow", action="secretsmanager:GetSecretValue", **other):
    return {"Effect": effect, "Principal": principal, "Action": action, "Resource": "*", **other}


def policy(*statements):
    return {"Status": "collected", "Document": {"Statement": list(statements)}}


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_6_cited_pages_and_provisional_findings_without_legacy_text(tmp_path, language):
    es = language == "es"
    inventory = [
        secret("open", RotationEnabled=False, Description=HIDDEN, Tags=[{"Value": HIDDEN}]),
        secret("late", RotationEnabled=True, LastRotatedDate=ago(40), LastAccessedDate=ago(110)),
        secret("recent", RotationEnabled=True, LastRotatedDate=ago(1)),
        secret("unknown", RotationEnabled="false", KmsKeyId=HIDDEN),
        secret("replica", RotationEnabled=False, PrimaryRegion=WEST),
        *[secret(f"example-{n}", RotationEnabled=False, OwningService="rds") for n in range(25)],
    ]
    policies = {row["ARN"]: {"Status": "absent"} for row in inventory}
    policies.update(
        {
            arn("open"): policy(statement("*", Sid=HIDDEN)),
            arn("late"): policy(
                statement({"AWS": [f"arn:aws:iam::{FOREIGN}:role/example", KNOWN]}),
                statement("*", effect="Deny", action="secretsmanager:PutSecretValue"),
            ),
            arn("recent"): policy(
                statement("*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-abc123def4"}}),
                statement({"AWS": FOREIGN}, action="secretsmanager:PutSecretValue"),
                statement({"AWS": FOREIGN}, effect="Deny", action="secretsmanager:PutSecretValue"),
            ),
            arn("unknown"): {"Status": "parse_error", "Raw": HIDDEN, "ParseError": HIDDEN},
        }
    )
    directory, name, tool, read = open_project(
        tmp_path,
        language,
        [
            saved_read(SECRETS, inventory),
            saved_read(
                DETAILS,
                {
                    arn("late"): {
                        "Status": "collected",
                        "Data": {
                            "RotationRules": {"AutomaticallyAfterDays": 30},
                            "RotationLambdaARN": FUNCTION,
                            "KmsKeyId": KEY,
                            "Description": HIDDEN,
                        },
                    },
                    arn("unknown"): {"Status": "access_denied", "ErrorMessage": HIDDEN},
                },
            ),
            saved_read(POLICIES, policies),
            saved_read(
                PARAMETERS,
                [
                    {"Name": "/example/plain", "Type": "String", "Value": HIDDEN},
                    {"Name": "/example/secure", "Type": "SecureString", "Description": HIDDEN},
                    {"Name": "/example/list", "Type": "StringList"},
                ],
            ),
            saved_read(
                ORG,
                {"organization_id": "o-abc123def4", "management_account_id": KNOWN},
                region="global",
            ),
        ],
    )
    script = tool("phase_start", phase_id=7)
    assert ("confirme la relación" if es else "confirm the relationship") in script
    first, *rest = pages(read)
    assert len(rest) > 2
    assert ("Resumen: 30 secretos" if es else "Summary: 30 secrets") in first
    for label in (
        ("Filtros:", "Límites:", "evidencia antigua", "provisional", "30 secretos", "2 de texto")
        if es
        else ("Filters:", "Limits:", "legacy evidence", "provisional", "30 secrets", "2 plaintext")
    ):
        assert label in first
    assert HIDDEN not in "\n".join([script, first, *rest])
    assert POLICIES in first and DETAILS in first
    detail = "\n".join(rest)
    secrets = data_rows(detail, "Secreto" if es else "Secret")
    parameters = data_rows(detail, "Parámetro" if es else "Parameter")
    assert len(secrets) == 30 and len(parameters) == 3
    assert all(f"[[evidence:{name}/{SECRETS}@{EAST}]]" in row for row in secrets)
    assert all(f"[[evidence:{name}/{PARAMETERS}@{EAST}]]" in row for row in parameters)
    late = next(row for row in secrets if "late-aaaaaa" in row)
    assert f"[[evidence:{name}/{DETAILS}@{EAST}]]" in late
    assert KEY.replace(FOREIGN, "external-account-a") in late
    assert ("cuenta externa A" if es else "external account A") in late
    assert ago(110)[:10] in late
    assert ("sin acceso reciente" if es else "no recent access") in late
    assert FUNCTION in detail
    assert "arn:aws:iam::external-account-a:role/example" in detail
    assert "secretsmanager:GetSecretValue" in detail
    for exact in ("late", "late-aaaaaa", arn("late"), KEY):
        matched = "\n".join(pages(read, region=EAST, resource_type="secret", resources=[exact]))
        assert "late-aaaaaa" in matched and "open-aaaaaa" not in matched
        assert "/example/plain" not in matched and "secretsmanager:GetSecretValue" in matched
    parameter_arn = f"arn:aws:ssm:{EAST}:{ACCOUNT}:parameter/example/secure"
    assert parameter_arn in "\n".join(pages(read, resource_type="parameter"))
    for exact in ("/example/secure", parameter_arn):
        matched = "\n".join(pages(read, resources=[exact]))
        assert parameter_arn in matched and "/example/plain" not in matched
    for filters in ({"region": "us-east"}, {"resources": ["lat"]}, {"resource_type": "sec"}):
        result = "\n".join(pages(read, **filters))
        assert "late-aaaaaa" not in result and "/example/secure" not in result
    assert ("Filtros:" if es else "Filters:") in read(identity="example")
    for page in (0, 100):
        assert ("fuera de rango" if es else "out of range") in read(page=page)
    tool("phase_start", phase_id=7)
    findings = [r.entry for r in read_logbook(directory).by_type("proposed_finding")]
    assert sorted(f.severity for f in findings) == ["critical", "medium", "medium", "medium"]
    assert all(f.item_id == "7.6" and HIDDEN not in f.description for f in findings)
    public = next(f for f in findings if f.severity == "critical")
    assert "open-aaaaaa" in public.description
    assert {citation.key for citation in public.citations} == {SECRETS, POLICIES}
    external = next(
        f for f in findings if ("cuenta externa A" if es else "external account A") in f.description
    )
    assert KNOWN not in external.description and "late-aaaaaa" in external.description
    assert ("relación" if es else "relationship") in external.description
    assert not any("recent-aaaaaa" in f.description or KEY in f.description for f in findings)
    assert not any(HIDDEN in f.title for f in findings)


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("case", ["empty", "failed", "legacy", "missing", "malformed", "scope"])
def test_7_6_only_complete_empty_coverage_proposes_not_applicable(tmp_path, language, case):
    es = language == "es"
    reads = [saved_read(SECRETS, [])]
    if case == "failed":
        reads.append(saved_read(PARAMETERS, None, status="access_denied"))
    elif case != "legacy":
        reads.append(saved_read(PARAMETERS, [{}] if case == "malformed" else []))
    if case == "missing":
        reads = []
    _, _, _, read = open_project(
        tmp_path,
        language,
        reads,
        enabled=(EAST, WEST) if case == "scope" else (EAST,),
        legacy=case == "legacy",
    )
    first, *_ = pages(read)
    na = "Propuesta de no aplicabilidad" if es else "Proposed not applicable"
    assert (na in first) == (case == "empty")
    assert na not in read(region=EAST)
    assert ("Límites:" if es else "Limits:") in first
    if case != "empty":
        assert PARAMETERS in first
    if case == "failed":
        assert ("Acceso denegado" if es else "Access denied") in first


def test_7_6_policy_and_rotation_limits_do_not_promote_ambiguous_evidence(tmp_path):
    inventory = [
        secret("not-configured"),
        secret("never-rotated", RotationEnabled=True, CreatedDate=ago(3), LastRotatedDate=None),
        secret("recent", RotationEnabled=True, LastRotatedDate=ago(1)),
        secret("failed", RotationEnabled=None, CreatedDate=ago(900)),
        secret("bad-schedule", RotationEnabled=True, LastRotatedDate=ago(100)),
        secret("excluded", RotationEnabled=False, DeletedDate=ago(-1)),
    ]
    policies = {
        arn("not-configured"): policy(statement("*", effect="Deny")),
        arn("never-rotated"): policy(
            statement("*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-abc123def4"}}),
        ),
        arn("recent"): policy(
            statement("*", Condition={"StringEquals": {"aws:PrincipalTag/team": HIDDEN}}),
            statement(
                "*",
                action="secretsmanager:DescribeSecret",
                Condition={"StringEqualsIfExists": {"aws:PrincipalAccount": FOREIGN}},
            ),
            statement({"AWS": FOREIGN}, Sid=HIDDEN),
            statement({"AWS": FOREIGN}, effect="Deny"),
        ),
        arn("failed"): {"Status": "access_denied", "ErrorMessage": HIDDEN},
        arn("bad-schedule"): {
            "Status": "collected",
            "Document": {"Statement": {"Description": HIDDEN}},
        },
    }
    details = {
        arn("not-configured"): {"Status": "collected", "Data": {"RotationEnabled": None}},
        arn("never-rotated"): {
            "Status": "collected",
            "Data": {"RotationRules": {"ScheduleExpression": "rate(12 hours)"}},
        },
        arn("recent"): {
            "Status": "collected",
            "Data": {"RotationRules": {"ScheduleExpression": "rate(2 days)"}},
        },
        arn("failed"): {"Status": "error", "ErrorMessage": HIDDEN},
        arn("bad-schedule"): {
            "Status": "collected",
            "Data": {"RotationRules": {"ScheduleExpression": HIDDEN, "AutomaticallyAfterDays": 30}},
        },
    }
    directory, name, tool, read = open_project(
        tmp_path,
        "en",
        [
            saved_read(SECRETS, inventory),
            saved_read(POLICIES, policies),
            saved_read(DETAILS, details),
            saved_read(PARAMETERS, [{"Name": "unclear-type", "Type": HIDDEN}]),
            saved_read(
                ORG,
                {"organization_id": "o-qrs123def4", "management_account_id": KNOWN},
                region="global",
            ),
        ],
    )
    first, *rest = pages(read)
    detail = "\n".join(rest)
    assert "uncertain policy scope 2" in first
    assert "Access denied" in first and "Partial evidence" in first
    assert HIDDEN not in first + detail
    assert "manual review required" in detail
    assert "0.5 days" in detail and "2 days" in detail
    assert "AWS-managed default" in detail and "Unknown type" in detail
    assert f"[[evidence:{name}/{POLICIES}@{EAST}]]" in detail
    tool("phase_start", phase_id=7)
    findings = [r.entry for r in read_logbook(directory).by_type("proposed_finding")]
    assert len(findings) == 2 and all(f.severity == "medium" for f in findings)
    assert {f.description.splitlines()[-1].split()[-1] for f in findings} == {
        "not-configured-aaaaaa",
        "never-rotated-aaaaaa",
    }
