"""Review closed KMS declarations over saved projects in both languages."""

import pytest

from drystone.logbook.store import read_logbook
from tests.mcp.test_data_store_inventory import EAST, WEST, saved
from tests.mcp.test_key_inventory import ACCOUNT, arn, key, key_id, keys, open_project
from tests.mcp.test_workload_inventory import data_rows, pages

POLICIES, GRANTS = "kms/key_policies", "kms/grants"
AUTH, ORG = "iam/authorization_details", "organizations/organization"
ADMIN = f"arn:aws:iam::{ACCOUNT}:role/example-admin"
MANAGER, EXTERNAL = "111111111111", "222222222222"
STALE = "AROA00000000000000000"
PRESENT = "AROA11111111111111111"
SENTINEL = "synthetic-unrelated-text-must-not-leak"
GRANT_ID = "a" * 64


def inventory(source, region, rows, status="collected"):
    actions = {
        POLICIES: ("kms:ListKeyPolicies", "kms:GetKeyPolicy"),
        GRANTS: ("kms:ListGrants",),
    }[source]
    return saved(source, region, rows, actions[0], status).model_copy(update={"api_calls": actions})


def stmt(principal, actions, **fields):
    return {
        "Effect": "Allow",
        "Principal": principal,
        "Action": actions,
        "Resource": "*",
        "Sid": SENTINEL,
        **fields,
    }


def policy(i, *statements):
    return {
        "KeyId": key_id(i),
        "Status": "collected",
        "Policies": [
            {
                "Status": "collected",
                "PolicyName": SENTINEL,
                "Document": {"Id": SENTINEL, "Statement": list(statements)},
            }
        ],
    }


def grants(i, *rows):
    return {"KeyId": key_id(i), "Status": "collected", "Grants": list(rows)}


def auth():
    return saved(
        AUTH,
        "global",
        {"UserDetailList": [], "RoleDetailList": [{"Arn": ADMIN, "RoleId": PRESENT}]},
        "iam:GetAccountAuthorizationDetails",
    )


def org():
    return saved(
        ORG,
        "global",
        {"organization_id": "o-0000000000", "management_account_id": MANAGER},
        "organizations:DescribeOrganization",
    )


def open_review(tmp_path, language, full, **kwargs):
    directory, name, tool, _ = open_project(tmp_path, language, full, **kwargs)

    def read(**filters):
        return tool("phase_facts", detail=True, item_id="7.4", **filters)

    return directory, name, tool, read


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_4_review_declarations_only_with_safe_paged_details_and_two_findings(tmp_path, language):
    es = language == "es"
    grant = {
        "KeyId": key_id(1),
        "GrantId": GRANT_ID,
        "GranteePrincipal": ADMIN,
        "RetiringPrincipal": f"arn:aws:iam::{ACCOUNT}:role/example-retiring",
        "IssuingAccount": f"arn:aws:iam::{ACCOUNT}:root",
        "Operations": ["CreateGrant", "Decrypt", "GenerateDataKey"],
        "Constraints": {"EncryptionContextEquals": {SENTINEL: SENTINEL}},
        "CreationDate": "2026-02-01T00:00:00+00:00",
        "Name": SENTINEL,
    }
    directory, name, tool, read = open_review(
        tmp_path,
        language,
        [
            keys(EAST, [key(1, Origin="EXTERNAL"), *[key(i) for i in range(2, 25)]]),
            keys(WEST, []),
            inventory(
                POLICIES,
                EAST,
                [
                    policy(
                        1,
                        stmt({"AWS": ADMIN}, ["kms:PutKeyPolicy", "kms:DeleteImportedKeyMaterial"]),
                        stmt(
                            {"AWS": [f"arn:aws:iam::{ACCOUNT}:root", STALE, PRESENT]},
                            "kms:DescribeKey",
                        ),
                        stmt({"AWS": EXTERNAL}, "kms:Encrypt"),
                        stmt({"AWS": MANAGER}, "kms:Encrypt"),
                    ),
                    policy(2, stmt({"AWS": ["*"]}, "kms:Decrypt")),
                    policy(
                        3,
                        stmt(
                            "*",
                            "kms:Decrypt",
                            Condition={
                                "StringEquals": {
                                    "kms:CallerAccount": ACCOUNT,
                                    "kms:EncryptionContext:synthetic": SENTINEL,
                                }
                            },
                        ),
                    ),
                    policy(4, stmt("*", "kms:Decrypt"), stmt("*", "kms:Decrypt", Effect="Deny")),
                    *[policy(i, stmt({"AWS": ADMIN}, "kms:Decrypt")) for i in range(5, 25)],
                ],
            ),
            inventory(POLICIES, WEST, []),
            inventory(GRANTS, EAST, [grants(1, grant), *[grants(i) for i in range(2, 25)]]),
            inventory(GRANTS, WEST, []),
            auth(),
            org(),
        ],
        enabled=(EAST, WEST),
    )
    script = tool("phase_start", phase_id=7)
    assert ("texto heredado" if es else "legacy text") in script
    first, *rest = pages(read)
    assert len(rest) > 2
    assert ("Resumen: 24 claves" if es else "Summary: 24 keys") in first
    assert ("Filtros:" if es else "Filters:") in first
    assert ("evidencia antigua" if es else "legacy evidence") in first
    assert ("acceso efectivo" if es else "effective access") in first
    detail = "\n".join(rest)
    policy_label, grant_label, key_label = (
        ("Política", "Concesión", "Clave") if es else ("Policy", "Grant", "Key")
    )
    policy_rows, grant_rows = data_rows(detail, policy_label), data_rows(detail, grant_label)
    assert len(data_rows(detail, key_label)) == 24
    assert len(policy_rows) == 30
    assert len(grant_rows) == 1 and GRANT_ID in grant_rows[0]
    assert f"[[evidence:{name}/{GRANTS}@{EAST}]]" in grant_rows[0]
    assert all(f"[[evidence:{name}/{POLICIES}@{EAST}]]" in row for row in policy_rows)
    assert data_rows(first, key_label)
    assert "EncryptionContextEquals" in grant_rows[0] and "2026-02-01" in grant_rows[0]
    assert ("operaciones sensibles" if es else "sensitive operations") in grant_rows[0]
    assert ("revisar delegación" if es else "review delegation") in grant_rows[0]
    assert ("material importado" if es else "imported material") in detail
    assert ("permisos destructivos" if es else "destructive permissions") in detail
    assert ("administración sin condiciones" if es else "unrestricted administration") in detail
    assert ("Funciones combinadas" if es else "Overlapping duties") in detail
    stale = next(row for row in policy_rows if STALE in row)
    assert ("posiblemente obsoleto" if es else "possibly stale") in stale
    assert f"/{AUTH}@global]]" in stale
    assert ("identidad local guardada" if es else "saved local identity") in next(
        row for row in policy_rows if PRESENT in row
    )
    related = next(
        row
        for row in policy_rows
        if f": {'cuenta de gestión' if es else 'management account'} |" in row
    )
    assert f"/{ORG}@global]]" in related
    assert ("confirmar relación" if es else "confirm relationship") in next(
        row for row in policy_rows if ("cuenta externa A" if es else "external account A") in row
    )
    assert all(SENTINEL not in page for page in [script, first, *rest])
    fact = "drystone.facts.key_policies:key_policies"
    for number, body in enumerate([first, *rest], 1):
        alternate = tool("read_evidence", detail=True, fact=fact, page=number)
        assert [line for line in alternate.splitlines() if "drystone-untrusted" not in line] == [
            line for line in body.splitlines() if "drystone-untrusted" not in line
        ]
    for exact in (key_id(1), arn(1)):
        _, *filtered = pages(
            read, region=EAST, resources=[exact], identity=ADMIN, resource_type="grant"
        )
        assert data_rows("\n".join(filtered), grant_label) == grant_rows
        assert not data_rows("\n".join(filtered), policy_label)
    for filters in (
        {"identity": ADMIN[:-1]},
        {"region": "us-east"},
        {"resources": [arn(1)[:-1]]},
        {"resource_type": "gran"},
    ):
        _, *filtered = pages(read, **filters)
        assert not data_rows("\n".join(filtered), policy_label)
        assert not data_rows("\n".join(filtered), grant_label)
    for page in (0, 100):
        assert ("fuera de rango" if es else "out of range") in read(page=page)
    for bad_topic in ("kms/key_policies", "kms/grants"):
        assert SENTINEL not in read(topic=bad_topic)
    tool("phase_start", phase_id=7)
    findings = [r.entry for r in read_logbook(directory).by_type("proposed_finding")]
    assert {f.severity for f in findings} == {"critical", "medium"} and len(findings) == 2
    critical = next(f for f in findings if f.severity == "critical")
    medium = next(f for f in findings if f.severity == "medium")
    assert critical.item_id == medium.item_id == "7.4"
    assert ("cualquier principal" if es else "any principal") in critical.title
    assert arn(2) in critical.description and all(
        arn(i) not in critical.description for i in (1, 3, 4)
    )
    assert ("cuentas externas" if es else "external accounts") in medium.title
    assert EXTERNAL in medium.description and MANAGER not in medium.description
    assert {citation.key for citation in critical.citations} == {POLICIES, "kms/keys"}
    assert SENTINEL not in (directory / "logbook.jsonl").read_text()


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("case", ["empty", "legacy", "failed", "malformed", "scope"])
def test_7_4_declares_coverage_gaps_and_only_verified_absence_is_na(tmp_path, language, case):
    es = language == "es"
    full = [keys(EAST, [key(1)] if case in ("legacy", "failed", "malformed") else [])]
    if case == "failed":
        full.append(
            inventory(
                POLICIES,
                EAST,
                [{"KeyId": key_id(1), "Status": "access_denied", "ErrorMessage": SENTINEL}],
            )
        )
        full.append(inventory(GRANTS, EAST, None, "access_denied"))
    elif case == "malformed":
        full.append(
            inventory(
                POLICIES,
                EAST,
                [
                    {
                        "KeyId": key_id(1),
                        "Status": "collected",
                        "Policies": [{"Status": "parse_error", "Raw": SENTINEL}],
                    }
                ],
            )
        )
        full.append(inventory(GRANTS, EAST, [grants(1, {"GrantId": {"bad": SENTINEL}})]))
    elif case != "legacy":
        full.extend(inventory(source, EAST, []) for source in (POLICIES, GRANTS))
    directory, _, tool, read = open_review(
        tmp_path,
        language,
        full,
        legacy=case == "legacy",
        enabled=(EAST, WEST) if case == "scope" else (EAST,),
    )
    first, *details = pages(read)
    na = "Propuesta de no aplicabilidad" if es else "Proposed not applicable"
    assert (na in first) == (case == "empty")
    assert na not in read(region=EAST)
    assert SENTINEL not in "\n".join([first, *details])
    if case in ("legacy", "failed", "malformed", "scope"):
        assert all(source in first for source in (POLICIES, GRANTS))
    if case == "failed":
        assert ("Acceso denegado" if es else "Access denied") in first
    if case == "scope":
        assert ("cobertura regional" if es else "regional coverage") in first
    tool("phase_start", phase_id=7)
    assert not [
        r for r in read_logbook(directory).by_type("proposed_finding") if r.entry.item_id == "7.4"
    ]
