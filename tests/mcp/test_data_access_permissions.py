"""Review declared data access using saved archives through the in-memory MCP client."""

import json
import re

import pytest
from mcp.types import ElicitResult

from drystone.core.evidence import CollectionStatus
from drystone.facts.iam.data_access_permissions import data_access_permissions
from drystone.logbook.citations import SnapshotCitation, check_citation
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.mcp.test_confirm import call_text
from tests.mcp.test_permissions_limits import AWS, ORG, SCPS, boundary, org
from tests.mcp.test_privilege_change import authorization, boundary_entry, governance_chain, inline
from tests.mcp.test_reading import (
    AUTH,
    entry,
    evidence_footer,
    identity_role,
    identity_user,
    make_project,
    save_full_snapshot,
    unalias,
    untrusted_payload,
    without_long_read_notice,
)
from tests.mcp.test_reading import (
    call_server_tool as _raw_call_server_tool,
)

POINT = "5.10"
FACT = "drystone.facts.iam.data_access_permissions:data_access_permissions"
REGION = "eu-west-1"
SECRET_READS = "secret reads"
DECRYPTION = "decryption"
STORES = "data store reads"
TITLE = "Data and secret access"
TITLE_ES = "Acceso a datos y secretos"
CONDITION = {"StringEquals": {"aws:PrincipalTag/Team": "review"}}
KEYS = "kms/keys"
KEY_POLICIES = "kms/key_policies"
GRANTS = "kms/grants"
SECRETS = "secretsmanager/secrets"
SECRET_POLICIES = "secretsmanager/resource_policies"
KEY = "example-key"
BUCKET_POLICIES = "s3/bucket_policies"


def call_server_tool(server, name, **arguments):
    """Reply as the auditor reads it: own-account alias resolved and long-read notice dropped."""
    return without_long_read_notice(unalias(_raw_call_server_tool(server, name, **arguments)))


def allow(action, **fields):
    return {"Effect": "Allow", "Action": action, **({"Resource": "*"} | fields)}


def _authorization():
    not_action = {
        "Effect": "Allow",
        "NotAction": ["iam:*"],
        "NotResource": "arn:aws:s3:::example/private/*",
        "Condition": CONDITION,
    }
    return authorization(
        identity_user(
            "direct",
            PermissionsBoundary=boundary(AWS),
            UserPolicyList=[inline("DataReview", allow("*", Condition=CONDITION), not_action)],
        ),
        identity_user("member", GroupList=["reviewers"]),
        groups=(
            {
                "GroupName": "reviewers",
                "GroupPolicyList": [inline("StoreReview", allow("s3:Get*"))],
            },
        ),
        roles=(
            identity_role(
                "role-review",
                RolePolicyList=[
                    inline(
                        "ServiceReview",
                        allow(["kms:ReEncryptFrom", "ssm:GetParametersByPath"]),
                        allow(
                            [
                                "sqs:*",
                                "elasticfilesystem:*",
                                "rds:CopyDBSnapshot",
                                "ec2:ModifySnapshotAttribute",
                                "kms:GenerateDataKey*",
                                "s3:GetBucketPolicy",
                                "secretsmanager:BatchGetSecretValue",
                            ]
                        ),
                        {**allow("kms:Decrypt"), "Effect": "Deny"},
                    )
                ],
            ),
        ),
    )


def _setup(tmp_path, language, *, evidence=True, extra_entries=()):
    project = make_project(language=language, regions=[REGION])
    directory = create_project(project, base=tmp_path)
    secret = f"arn:aws:secretsmanager:{REGION}:{project.account_id}:secret:example-AbCdEf"
    missing = f"{secret}-absent"
    denied = f"{secret}-denied"
    key_policy = allow("kms:*", Principal="*", Condition=CONDITION)
    secret_policy = allow("secretsmanager:GetSecretValue", Principal={"AWS": "*"})
    grant = {
        "KeyId": KEY,
        "GrantId": "example-grant",
        "GranteePrincipal": f"arn:aws:iam::{project.account_id}:role/external-review",
        "Operations": ["Decrypt", "GenerateDataKey"],
        "Constraints": {"EncryptionContextEquals": {"Purpose": "review"}},
    }
    entries = (
        (
            entry(AUTH, "global", _authorization()),
            boundary_entry(allow("kms:*")),
            entry(ORG, "global", org()),
            entry(SCPS, "global", governance_chain()),
            entry(KEYS, REGION, [{"KeyId": KEY, "Status": "collected"}]),
            entry(
                KEY_POLICIES,
                REGION,
                [
                    {
                        "KeyId": KEY,
                        "Status": "collected",
                        "Policies": [
                            {
                                "PolicyName": "default",
                                "Status": "collected",
                                "Document": {
                                    "Statement": [
                                        key_policy,
                                        allow("kms:GenerateDataKey*", Principal="*"),
                                        {**key_policy, "Effect": "Deny"},
                                    ]
                                },
                            },
                        ],
                    }
                ],
            ),
            entry(GRANTS, REGION, [{"KeyId": KEY, "Status": "collected", "Grants": [grant]}]),
            entry(SECRETS, REGION, [{"ARN": arn} for arn in (secret, missing, denied)]),
            entry(
                SECRET_POLICIES,
                REGION,
                {
                    secret: {"Status": "collected", "Document": {"Statement": secret_policy}},
                    missing: {"Status": "absent"},
                    denied: {"Status": "access_denied"},
                },
            ),
            entry(GRANTS, "us-east-1", None, CollectionStatus.access_denied),
        )
        if evidence
        else ()
    )
    snapshot = save_full_snapshot(directory, project, (*entries, *extra_entries))
    server = build_server(project.slug, base=tmp_path)
    return directory, snapshot, lambda name, **args: call_server_tool(server, name, **args)


def _pages(call, tool, **args):
    page = total = 1
    while page <= total:
        text = call(tool, page=page, **args)
        assert len(text) <= 4096
        payload, *footer = evidence_footer(text)
        header, block = payload.split("\n", 1)
        assert header.startswith(f"Page {page} of "), text
        total = int(header.rsplit(" ", 1)[-1])
        yield untrusted_payload(block), footer
        page += 1
    assert "Page out of range" in call(tool, page=page, **args)


def _fact(call, detail=False):
    chunks = [
        chunk
        for body, _ in _pages(call, "phase_facts", item_id=POINT, detail=detail)
        for chunk in re.split(r"\nFact data_access_permissions \(part \d+\):\n", body)[1:]
    ]
    return json.loads("".join(chunks))


@pytest.mark.parametrize("language,title", [("en", TITLE), ("es", TITLE_ES)])
def test_data_access_item_summary_filters_and_localization(tmp_path, language, title):
    directory, _, call = _setup(tmp_path, language)
    started = call("phase_start", phase_id="phase-5")
    assert f"{POINT} | {TITLE} | required | pending | -" in started
    assert "Required progress: 0/10" in started
    state = json.loads((directory / "mcp" / "ui_state.json").read_text())
    assert state["phase"]["items"][-1] == {
        "id": POINT,
        "required": True,
        "state": "pending",
        "title": title,
    }
    pages = list(_pages(call, "phase_facts", item_id=POINT, detail=True))
    first, _ = pages[0]
    assert "Permissions summary" in first
    assert "data store reads=2, decryption=2, secret reads=2" in first
    assert 'Identity "user/direct" | signals=3' in first
    assert 'Identity "user/member" | signals=1' in first
    assert "Details start on page" in first
    assert "not proof of effective access" in first
    assert "Parameter Store" in first
    assert not any(line.startswith("5.10") and "finding" in line for line in started.splitlines())

    filtered = call(
        "phase_facts",
        item_id=POINT,
        detail=True,
        identity="user/direct",
        policy="DataReview",
        family=DECRYPTION,
    )
    assert '"decryption":' in filtered and '"secret reads":' not in filtered
    assert '"resource_declarations"' not in filtered
    assert "No matching rows" in call(
        "phase_facts", item_id=POINT, detail=True, identity="member", family=DECRYPTION
    )
    for arg in ("family", "policy", "identity"):
        assert f"Unknown {arg}" in call("phase_facts", item_id=POINT, detail=True, **{arg: "typo"})


def test_saved_declarations_are_cited_separately_and_coverage_is_bounded(tmp_path):
    directory, snapshot, call = _setup(tmp_path, "en")
    call("phase_start", phase_id="phase-5")
    fact = _fact(call, detail=True)
    via_read = json.loads(
        "".join(body for body, _ in _pages(call, "read_evidence", fact=FACT, detail=True))
    )
    via_read.pop("name_disclosure", None)
    assert via_read == fact
    assert "findings" not in fact
    assigned = {row["identity"]: row for row in fact["assignments"]}
    direct = assigned["direct"]
    assert direct["route"] == "direct" and set(direct["signals"]) == {
        SECRET_READS,
        DECRYPTION,
        STORES,
    }
    assert direct["signals"][DECRYPTION] == [1]
    (direct_policy,) = (
        policy
        for policy in fact["matching_statements"]
        if policy["policy"] == "DataReview" and policy["owner"] == "user/direct"
    )
    (statement,) = direct_policy["statements"]
    assert statement["statement"] == 1 and statement["condition"] == CONDITION
    (gap,) = direct["statement_gaps"]
    assert gap["action_scope"] == {"field": "NotAction", "values": ["iam:*"]}
    assert gap["resource_scope"]["field"] == "NotResource" and gap["condition"] == CONDITION
    assert (assigned["member"]["route"], assigned["member"]["via_group"]) == ("group", "reviewers")
    assert set(assigned["member"]["signals"]) == {STORES}
    assert assigned["role-review"]["route"] == "role"
    assert set(assigned["role-review"]["signals"]) == {SECRET_READS, DECRYPTION}
    assert all(
        len(signals) == 1 for row in assigned.values() for signals in row["signals"].values()
    )
    assert {row["identity"] for row in fact["permissions_boundaries"]} == set(assigned)
    assert fact["service_control_policies"]["applicability"] == "applicable"

    resources = fact["resource_declarations"]
    (key,) = resources["kms_key_policies"]
    (policy,) = key["policies"]
    (declaration,) = policy["declarations"]
    assert declaration["declaration"] == allow("kms:*", Principal="*", Condition=CONDITION)
    (grant,) = resources["kms_grants"][0]["declarations"]
    assert grant["Operations"] == ["Decrypt", "GenerateDataKey"]
    assert grant["Constraints"] == {"EncryptionContextEquals": {"Purpose": "review"}}
    assert "identity" not in grant and "identity" not in declaration
    secrets = resources["secrets_manager_policies"]
    assert {row["status"] for row in secrets} == {"readable", "verified absence", "access_denied"}
    (secret,) = (row for row in secrets if row["status"] == "readable")
    assert secret["declarations"][0]["declaration"]["Principal"] == {"AWS": "*"}
    for row in (key, resources["kms_grants"][0], *secrets):
        assert row["source"].startswith(f"[[evidence:{snapshot}/")
        origin, region = row["source"].removeprefix("[[evidence:").removesuffix("]]").rsplit("@", 1)
        origin_snapshot, key = origin.split("/", 1)
        assert check_citation(
            directory,
            SnapshotCitation(
                snapshot=origin_snapshot,
                key=key,
                region=region,
            ),
        ).exists
    assert {name: row["status"] for name, row in fact["family_coverage"].items()} == {
        SECRET_READS: "partial",
        DECRYPTION: "partial",
        STORES: "partial",
    }
    assert "S3" in fact["family_coverage"][STORES]["reason"]


@pytest.mark.parametrize("gap", [None, "dynamodb", "ssm", "rds"])
def test_metadata_and_dynamodb_context_with_complete_or_partial_coverage(tmp_path, gap):
    ssm = "ssm/parameters"
    dynamo = "dynamodb/resource_policies"
    instances = "rds/instance_iam_authentication"
    clusters = "rds/cluster_iam_authentication"
    absent, allowed = (
        f"arn:aws:dynamodb:{REGION}:123456789012:table/{name}" for name in ("absent", "allowed")
    )
    read = allow("dynamodb:Qu*", Principal={"AWS": "*"}, Condition=CONDITION)
    flag = "IAMDatabaseAuthenticationEnabled"
    rows = [
        entry(
            AUTH,
            "global",
            authorization(
                identity_user("db", UserPolicyList=[inline("Connect", allow("rds-db:connect"))])
            ),
        ),
        entry(KEYS, REGION, []),
        entry(KEY_POLICIES, REGION, []),
        entry(GRANTS, REGION, []),
        entry(SECRETS, REGION, []),
        entry(SECRET_POLICIES, REGION, {}),
        entry(BUCKET_POLICIES, "global", []),
        entry(
            dynamo,
            REGION,
            {
                absent: {"status": "verified absence"},
                allowed: {"status": "unreadable", "error_code": "AccessDeniedException"}
                if gap == "dynamodb"
                else {
                    "status": "readable",
                    "Policy": {
                        "Statement": [
                            allow("dynamodb:PutItem", Principal="*"),
                            read,
                            {**read, "Effect": "Deny"},
                        ]
                    },
                },
            },
        ),
        entry(
            instances,
            REGION,
            [
                {"DBInstanceIdentifier": "enabled-db", flag: True},
                {"DBInstanceIdentifier": "other-db", **({} if gap == "rds" else {flag: False})},
            ],
        ),
        entry(clusters, REGION, [{"DBClusterIdentifier": "enabled-cluster", flag: True}]),
    ]
    if gap != "ssm":
        rows.append(
            entry(
                ssm,
                REGION,
                [
                    {"Name": "secure", "Type": "SecureString", "KeyId": "alias/example"},
                    {"Name": "/plain", "Type": "String"},
                ],
            )
        )
    _, snapshot, call = _setup(tmp_path, "en", evidence=False, extra_entries=rows)
    call("phase_start", phase_id="phase-5")
    fact = _fact(call, detail=True)
    assert {family: row["status"] for family, row in fact["family_coverage"].items()} == {
        SECRET_READS: "partial" if gap == "ssm" else "complete",
        STORES: "partial" if gap in {"dynamodb", "rds"} else "complete",
        DECRYPTION: "complete",
    }
    # The RDS resources are context only, separate from the assigned connect signal.
    (assignment,) = fact["assignments"]
    assert assignment["identity"] == "db"
    context = fact["resource_context"]
    assert context["secure_string_parameters"] == (
        []
        if gap == "ssm"
        else [
            {
                "region": REGION,
                "name": "secure",
                "key": "alias/example",
                "source": f"[[evidence:{snapshot}/{ssm}@{REGION}]]",
            }
        ]
    )
    assert context["rds_iam_authentication_enabled"] == [
        {
            "region": REGION,
            "kind": kind,
            "resource": resource,
            "source": f"[[evidence:{snapshot}/{key}@{REGION}]]",
        }
        for kind, resource, key in (
            ("instance", "enabled-db", instances),
            ("cluster", "enabled-cluster", clusters),
        )
    ]
    policies = {
        row["resource"]: row for row in fact["resource_declarations"]["dynamodb_resource_policies"]
    }
    assert policies[absent]["status"] == "verified absence"
    assert policies[allowed]["status"] == ("unreadable" if gap == "dynamodb" else "readable")
    assert policies[allowed]["declarations"] == (
        [] if gap == "dynamodb" else [{"statement": 2, "declaration": read}]
    )
    assert all(
        row["source"] == f"[[evidence:{snapshot}/{dynamo}@{REGION}]]" and "identity" not in row
        for row in policies.values()
    )
    via_read = json.loads(
        "".join(body for body, _ in _pages(call, "read_evidence", fact=FACT, detail=True))
    )
    via_read.pop("name_disclosure", None)
    assert via_read == fact


@pytest.mark.parametrize("denied", [False, True])
def test_bucket_policy_citations_and_s3_coverage(tmp_path, denied):
    object_read = allow("s3:GetObject", Principal={"AWS": "*"}, Condition=CONDITION)
    versions = allow("s3:GetObjectVersion", Principal="*")
    wildcard = allow("s3:Get*", Principal={"Service": "example.amazonaws.com"})
    not_action = {"Effect": "Allow", "NotAction": "s3:Put*", "Principal": "*", "Resource": "*"}
    rows = [
        {
            "bucket": "data-bucket",
            "region": REGION,
            "status": "readable",
            "location": {"status": "readable"},
            "policy": {
                "status": "readable",
                "Policy": {
                    "Statement": [
                        object_read,
                        allow("s3:GetBucketPolicy", Principal="*"),
                        versions,
                        {**object_read, "Effect": "Deny"},
                        wildcard,
                        not_action,
                    ]
                },
            },
        },
        {
            "bucket": "absent-bucket",
            "region": REGION,
            "status": "readable",
            "location": {"status": "readable"},
            "policy": {"status": "verified absence"},
        },
        {
            "bucket": "outside-bucket",
            "region": "ap-south-1",
            "status": "outside confirmed regions",
            "location": {"status": "readable"},
        },
    ]
    if denied:
        rows.append({**rows[1], "bucket": "denied-bucket", "policy": {"status": "denied"}})
    _, snapshot, call = _setup(
        tmp_path, "en", extra_entries=(entry(BUCKET_POLICIES, "global", rows),)
    )
    call("phase_start", phase_id="phase-5")
    fact = _fact(call, detail=True)
    declarations = {
        row["resource"]: row for row in fact["resource_declarations"]["s3_bucket_policies"]
    }
    assert declarations["data-bucket"]["declarations"] == [
        {"statement": number, "declaration": statement}
        for number, statement in ((1, object_read), (3, versions), (5, wildcard))
    ]
    (gap,) = declarations["data-bucket"]["statement_gaps"]
    assert gap["statement"] == 6 and gap["declaration"] == not_action
    assert declarations["data-bucket"]["read_status"] == "readable"
    assert declarations["absent-bucket"]["status"] == "verified absence"
    assert declarations["outside-bucket"]["status"] == "outside confirmed regions"
    assert declarations["outside-bucket"]["declarations"] == []
    if denied:
        assert declarations["denied-bucket"]["status"] == "denied"
    for bucket in declarations.values():
        assert "identity" not in bucket
        assert bucket["source"] == f"[[evidence:{snapshot}/{BUCKET_POLICIES}@global]]"
    assert fact["family_coverage"][STORES]["status"] == "partial"
    s3 = next(row for row in fact["resource_coverage"] if row["region"] == "global")
    assert s3["sources"][BUCKET_POLICIES]["status"] == ("partial" if denied else "complete")
    first, _ = next(_pages(call, "phase_facts", item_id=POINT))
    assert f"S3 bucket policy coverage is {'partial' if denied else 'complete'}" in first


@pytest.mark.parametrize(
    "actions,family",
    [
        (
            (
                "secretsmanager:GetSecretValue",
                "ssm:GetParameter",
                "ssm:GetParameters",
                "ssm:GetParametersByPath",
            ),
            SECRET_READS,
        ),
        (("kms:Decrypt", "kms:ReEncryptFrom"), DECRYPTION),
        (
            (
                "s3:GetObject",
                "s3:GetObjectVersion",
                "dynamodb:GetItem",
                "dynamodb:BatchGetItem",
                "dynamodb:Query",
                "dynamodb:Scan",
                "dynamodb:ExportTableToPointInTime",
                "rds-db:connect",
                "rds-data:ExecuteStatement",
            ),
            STORES,
        ),
    ],
)
def test_each_vocabulary_action_is_a_signal_in_its_family(actions, family):
    auth = authorization(
        identity_user("reader", UserPolicyList=[inline("DataReads", *map(allow, actions))])
    )
    fact = data_access_permissions({AUTH: entry(AUTH, "global", auth)})
    (assignment,) = fact["assignments"]
    assert set(assignment["signals"]) == {family}
    (policy,) = fact["matching_statements"]
    assert assignment["signals"][family] == list(range(1, len(actions) + 1))
    assert [(row["statement"], row["matched_actions"]) for row in policy["statements"]] == [
        (number, [action]) for number, action in enumerate(actions, 1)
    ]


@pytest.mark.parametrize("list_grants", [True, False])
def test_readable_empty_grants_differ_from_missing_key_record(tmp_path, list_grants):
    project = make_project(language="es", regions=[REGION])
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(
        directory,
        project,
        (
            entry(AUTH, "global", authorization()),
            entry(KEYS, REGION, [{"KeyId": KEY, "Status": "collected"}]),
            entry(
                KEY_POLICIES,
                REGION,
                [
                    {
                        "KeyId": KEY,
                        "Status": "collected",
                        "Policies": [
                            {
                                "PolicyName": "default",
                                "Status": "collected",
                                "Document": {"Statement": allow("kms:DescribeKey", Principal="*")},
                            }
                        ],
                    }
                ],
            ),
            entry(
                GRANTS,
                REGION,
                [{"KeyId": KEY, "Status": "collected", "Grants": []}] if list_grants else [],
            ),
            entry(SECRETS, REGION, []),
            entry(SECRET_POLICIES, REGION, {}),
        ),
    )
    server = build_server(project.slug, base=tmp_path)

    def call(name, **args):
        return call_server_tool(server, name, **args)

    call("phase_start", phase_id="phase-5")
    fact = _fact(call)
    assert fact["assignments"] == []
    assert fact["family_coverage"][DECRYPTION]["status"] == (
        "complete" if list_grants else "partial"
    )
    assert fact["family_coverage"][SECRET_READS]["status"] == "partial"
    assert fact["family_coverage"][STORES]["status"] == "partial"
    (grant,) = fact["resource_declarations"]["kms_grants"]
    assert grant["status"] == ("verified absence" if list_grants else "not_collected")


@pytest.mark.parametrize("language,phase_title", [("en", "Permissions"), ("es", "Permisos")])
def test_open_data_item_can_be_declared_a_limitation(tmp_path, language, phase_title):
    directory, _, call = _setup(tmp_path, language, evidence=False)
    call("phase_start", phase_id="phase-5")

    async def confirm(_context, params):
        assert phase_title in params.message and POINT in params.message
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    server = build_server(directory.name, base=tmp_path)
    assert "phase-5 closed" in call_text(server, "phase_close", callback=confirm)
    (closure,) = read_logbook(directory).by_type("phase_closed")
    assert closure.entry.declared_limitations == tuple(f"5.{n}" for n in range(1, 11))
    assert closure.entry.undecided_proposals == ()


def test_missing_sources_are_coverage_gaps_not_verified_absence(tmp_path):
    _, _, call = _setup(tmp_path, "en", evidence=False)
    call("phase_start", phase_id="phase-5")
    fact = _fact(call)
    assert {coverage["status"] for coverage in fact["family_coverage"].values()} == {"gap"}
    assert all(not rows for rows in fact["resource_declarations"].values())
    assert '"verified absence"' not in json.dumps(fact)
