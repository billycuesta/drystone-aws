"""Accept 5.10 through MCP against synthetic saved evidence, without AWS or a live model."""

import json
import re

import pytest
from mcp.types import ElicitResult

from drystone.logbook.citations import SnapshotCitation, read_snapshot_entry
from drystone.logbook.store import read_logbook
from drystone.mcp.scribe.extract import extract_pending
from drystone.mcp.server import build_server
from drystone.phases.progress import record_resolution
from drystone.project.store import create_project
from tests.mcp.test_confirm import call_text
from tests.mcp.test_permissions_limits import AWS, ORG, SCPS, boundary, org, scp_chain
from tests.mcp.test_privilege_change import attachment, authorization, inline
from tests.mcp.test_reading import (
    AUTH,
    MANAGED,
    call_server_tool,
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
from tests.mcp.test_scribe_extract import _archive, _backend

PHASE = "phase-5"
ITEM = "5.10"
FACT = "drystone.facts.iam.data_access_permissions:data_access_permissions"
TITLE = "Data and secret access"
REGION, OUTSIDE = "eu-west-1", "ap-south-1"
SSM, BUCKETS, TABLES = "ssm/parameters", "s3/bucket_policies", "dynamodb/resource_policies"
INSTANCES, CLUSTERS = "rds/instance_iam_authentication", "rds/cluster_iam_authentication"
KEYS, KEY_POLICIES, GRANTS = "kms/keys", "kms/key_policies", "kms/grants"
SECRETS, SECRET_POLICIES = "secretsmanager/secrets", "secretsmanager/resource_policies"
SECRET_READS, DECRYPTION, STORES = "secret reads", "decryption", "data store reads"
FAMILIES = (SECRET_READS, DECRYPTION, STORES)
ACCOUNT = "123456789012"
SECRET = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:billing-example-AbCdEf"
# MCP masks the secret identifier in text; the evidence citation points to the original.
MASKED_SECRET = SECRET.rsplit(":", 1)[0] + ":<secret: 22 chars, looks like a secret field>"
TABLE = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/Billing"
PRINCIPAL = f"arn:aws:iam::{ACCOUNT}:user/direct-reader"
POLICY = "arn:aws:iam::aws:policy/ExampleSecretReview"
PARAMETER = {"Name": "billing-parameter", "Type": "SecureString", "KeyId": "alias/billing"}
PLAIN = {"Name": "report-format", "Type": "String"}
PARAMETER_VALUE = "sentinel-parameter-must-not-leave-fixture"
SECRET_VALUE = "sentinel-secret-must-not-leave-fixture"
CONDITION = {"StringEquals": {"aws:PrincipalTag/Team": "billing"}}
FLAG = "IAMDatabaseAuthenticationEnabled"
TOKEN = re.compile(r"\[\[evidence:([^/]+)/([a-z0-9_/-]+)@([a-z0-9-]+)\]\]")
ASSERTION = re.compile(
    r"\b(?:can|may) (?:read|decrypt|access|connect)\b"
    r"|\b(?:puede[n]?|podr[ií]a[n]?) (?:leer|descifrar|acceder|conectarse)\b"
    r"|\b(?:has|have) effective access\b"
    r"|\b(?:publicly (?:accessible|exposed|readable)|(?:is|are) public)\b"
    r"|\bexpuest[oa]s? al p[uú]blico\b"
    r"|\b(?:sensitive data|data (?:is|are) sensitive|datos sensibles)\b"
    r'|"(?:public_exposure|data_sensitivity|effective_access|verdict|severity|findings?)"\s*:'
    r'|"effective_scope"\s*:\s*"(?!unconfirmed")',
    re.IGNORECASE,
)


def _allow(actions, resource="*", **fields):
    return {"Effect": "Allow", "Action": actions, "Resource": resource, **fields}


SECRET_READ = _allow(
    [
        "secretsmanager:GetSecretValue",
        "ssm:GetParameter",
        "ssm:GetParameters",
        "ssm:GetParametersByPath",
    ],
    [SECRET, f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter/billing-parameter"],
    Condition=CONDITION,
)
S3_WILD = _allow("s3:*", "arn:aws:s3:::billing-docs/*")
S3_PREFIX = _allow("s3:Get*", "arn:aws:s3:::billing-docs/reports/*")
STORE_READ = _allow(
    [
        "s3:GetObject",
        "s3:GetObjectVersion",
        "dynamodb:GetItem",
        "dynamodb:BatchGetItem",
        "dynamodb:Query",
        "dynamodb:Scan",
        "dynamodb:ExportTableToPointInTime",
        "rds-db:connect",
        "rds-data:ExecuteStatement",
    ]
)
KEY_READ = _allow("kms:Decrypt")
MULTI = _allow(
    ["kms:ReEncryptFrom", "ssm:GetParametersByPath", "dynamodb:Query"], Condition=CONDITION
)
ALL = _allow("*")
LIMIT = {**_allow("kms:Decrypt", Condition=CONDITION), "Effect": "Deny"}
EXCLUDED = _allow(["sqs:*", "elasticfilesystem:*", "rds:CopyDBSnapshot", "kms:GenerateDataKey*"])
NOT_ACTION = {
    "Effect": "Allow",
    "NotAction": ["iam:*"],
    "NotResource": ["arn:aws:s3:::billing-docs/private/*"],
    "Condition": CONDITION,
}
KMS_DECLARATION = _allow("kms:Decrypt", Principal={"AWS": PRINCIPAL}, Condition=CONDITION)
KMS_GRANT = {
    "GrantId": "billing-grant",
    "GranteePrincipal": PRINCIPAL,
    "Operations": ["Decrypt"],
    "Constraints": {"EncryptionContextEquals": {"Purpose": "billing"}},
}
SECRET_DECLARATION = _allow("secretsmanager:GetSecretValue", SECRET, Principal={"AWS": PRINCIPAL})
BUCKET_DECLARATION = _allow("s3:GetObject", "arn:aws:s3:::billing-docs/*", Principal="*")
TABLE_DECLARATION = _allow("dynamodb:Qu*", TABLE, Principal={"AWS": PRINCIPAL}, Condition=CONDITION)


def _policy(statement):
    return {"Statement": [statement]}


def _bucket(name, *, status="readable", region=REGION, **fields):
    return {
        "bucket": name,
        "region": region,
        "status": status,
        "location": {"status": "readable"},
        **fields,
    }


def _capture(mode, *, inject_values=True):
    if mode == "gap":
        return []
    role_statements = [KEY_READ, MULTI, EXCLUDED, LIMIT]
    if mode == "selectors":
        role_statements.append(NOT_ACTION)
    auth = authorization(
        identity_user(
            "direct-reader",
            AttachedManagedPolicies=[attachment(POLICY)],
            PermissionsBoundary=boundary(AWS),
        ),
        identity_user("group-reader", GroupList=["billing-team"]),
        identity_user("wildcard-reader", UserPolicyList=[inline("WildcardReview", ALL)]),
        identity_user("metadata-only", UserPolicyList=[inline("Excluded", EXCLUDED)]),
        groups=[
            {
                "GroupName": "billing-team",
                "GroupPolicyList": [inline("StoreReview", S3_WILD, S3_PREFIX, STORE_READ)],
            }
        ],
        roles=[identity_role("data-job", RolePolicyList=[inline("JobReview", *role_statements)])],
    )
    scps = scp_chain()
    scps["chain"][1]["Policies"][0]["Content"] = _policy(LIMIT)
    secret = {"ARN": SECRET, **({"SecretString": SECRET_VALUE} if inject_values else {})}
    entries = [
        entry(AUTH, "global", auth),
        entry(
            MANAGED,
            "global",
            [
                {"Arn": POLICY, "Document": _policy(SECRET_READ)},
                {"Arn": AWS, "Document": _policy(LIMIT)},
            ],
        ),
        entry(ORG, "global", org()),
        entry(SCPS, "global", scps),
        entry(KEYS, REGION, [{"KeyId": "billing-key", "Status": "collected"}]),
        entry(
            KEY_POLICIES,
            REGION,
            [
                {
                    "KeyId": "billing-key",
                    "Status": "collected",
                    "Policies": [
                        {
                            "PolicyName": "default",
                            "Status": "collected",
                            "Document": _policy(KMS_DECLARATION),
                        }
                    ],
                }
            ],
        ),
        entry(
            GRANTS, REGION, [{"KeyId": "billing-key", "Status": "collected", "Grants": [KMS_GRANT]}]
        ),
        entry(SECRETS, REGION, [secret]),
        entry(
            SECRET_POLICIES,
            REGION,
            {SECRET: {"Status": "collected", "Document": _policy(SECRET_DECLARATION)}},
        ),
    ]
    if mode == "block1":
        return entries
    parameter = {**PARAMETER, **({"Value": PARAMETER_VALUE} if inject_values else {})}
    buckets = [
        _bucket(
            "billing-docs", policy={"status": "readable", "Policy": _policy(BUCKET_DECLARATION)}
        ),
        _bucket("no-policy", policy={"status": "verified absence"}),
        _bucket("out-of-scope", status="outside confirmed regions", region=OUTSIDE),
    ]
    tables = {
        TABLE: {"status": "readable", "Policy": _policy(TABLE_DECLARATION)},
        TABLE + "Absent": {"status": "verified absence"},
    }
    if mode == "unreadable":
        buckets.append(_bucket("denied-bucket", policy={"status": "denied"}))
        tables[TABLE + "Denied"] = {"status": "unreadable", "error_code": "AccessDeniedException"}
    return [
        *entries,
        entry(BUCKETS, "global", buckets),
        entry(SSM, REGION, [parameter, PLAIN]),
        entry(TABLES, REGION, tables),
        entry(
            INSTANCES,
            REGION,
            [
                {"DBInstanceIdentifier": "billing-db", FLAG: True},
                {"DBInstanceIdentifier": "legacy-db", FLAG: False},
            ],
        ),
        entry(CLUSTERS, REGION, [{"DBClusterIdentifier": "billing-cluster", FLAG: True}]),
    ]


def _assert_bounded_claims(text):
    assert PARAMETER_VALUE not in text and SECRET_VALUE not in text
    claim = ASSERTION.search(text)
    assert claim is None, claim


@pytest.fixture(params=["en", "es"])
def review(tmp_path, request):
    def make(mode, *, inject_values=True):
        project = make_project(language=request.param, regions=[REGION])
        directory = create_project(project, base=tmp_path)
        snapshot = save_full_snapshot(
            directory, project, _capture(mode, inject_values=inject_values)
        )
        server = build_server(project.slug, base=tmp_path)

        def tool(name, **args):
            if name in ("phase_facts", "read_evidence"):
                args.setdefault("detail", True)
            output = unalias(call_server_tool(server, name, **args))
            _assert_bounded_claims(output)
            return output

        return directory, snapshot, server, tool

    return request.param, make


def _token(snapshot, key, region=REGION):
    return f"[[evidence:{snapshot}/{key}@{region}]]"


def _pages(call, tool, **args):
    page = total = 1
    while page <= total:
        output = call(tool, page=page, **args)
        assert len(output) <= 4096
        payload, *footer = evidence_footer(without_long_read_notice(output))
        header, block = payload.split("\n", 1)
        if not block.startswith("<drystone-untrusted"):  # a names notice sits before the block
            _, block = block.split("\n", 1)
        match = re.fullmatch(rf"Page {page} of (\d+)", header)
        assert match, output
        if page == 1:
            total = int(match[1])
            assert total >= 1
        assert int(match[1]) == total
        yield untrusted_payload(block), footer
        page += 1
    assert "Page out of range" in call(tool, page=page, **args)


def _join_fact(parts):
    text = "".join(parts)
    _assert_bounded_claims(text)
    if not text.startswith("{"):  # the names notice line that precedes the JSON
        text = text.split("\n", 1)[1]
    fact = json.loads(text)
    fact.pop("name_disclosure", None)
    return fact


def _item_fact(call, **arguments):
    pages = list(_pages(call, "phase_facts", item_id=ITEM, **arguments))
    assert all(body.startswith(f"Item {ITEM} | Evidence status and facts\n") for body, _ in pages)
    parts = [
        part
        for body, _ in pages
        for part in re.split(r"\nFact data_access_permissions \(part \d+\):\n", body)[1:]
    ]
    return _join_fact(parts), pages


def _scope(number, action_field, action, resource_field, resource, **extra):
    return {
        "statement": number,
        "action_scope": {
            "field": action_field,
            "values": action if isinstance(action, list) else [action],
        },
        "resource_scope": {
            "field": resource_field,
            "values": resource if isinstance(resource, list) else [resource],
        },
        **extra,
    }


def _signal(number, statement):
    return _scope(
        number,
        "Action",
        statement["Action"],
        "Resource",
        statement["Resource"],
        **({"condition": statement["Condition"]} if "Condition" in statement else {}),
    )


def _assert_identity_signals(fact):
    expected = {
        "direct-reader": (
            POLICY,
            "direct",
            MANAGED,
            {SECRET_READS: [1]},
        ),
        "group-reader": (
            "StoreReview",
            "group",
            AUTH,
            {STORES: [1, 2, 3]},
        ),
        "data-job": (
            "JobReview",
            "role",
            AUTH,
            {
                SECRET_READS: [2],
                DECRYPTION: [1, 2],
                STORES: [2],
            },
        ),
        "wildcard-reader": (
            "WildcardReview",
            "direct",
            AUTH,
            {family: [1] for family in FAMILIES},
        ),
    }
    rows = {row["identity"]: row for row in fact["assignments"]}
    assert set(rows) == set(expected) | {"metadata-only"}
    assert rows["metadata-only"]["signals"] == {}
    assert rows["metadata-only"]["observation"] == "not observed in the reviewed evidence"
    assert rows["group-reader"]["via_group"] == "billing-team"
    assert rows["direct-reader"]["identity_arn"] == PRINCIPAL
    for identity, (policy, route, key, signals) in expected.items():
        row = rows[identity]
        assert (row["policy"], row["route"], row["assignment_evidence"]) == (policy, route, AUTH)
        assert row["document"] == {"status": "readable", "evidence_key": key}
        assert row["signals"] == signals and row["statement_gaps"] == []
        assert row["effective_scope"] == "unconfirmed"
        assert row["observation"] == "data access signal observed"
    assert {row["identity"] for row in fact["permissions_boundaries"]} == set(expected)
    bound = next(
        row for row in fact["permissions_boundaries"] if row["identity"] == "direct-reader"
    )
    assert (bound["policy_arn"], bound["attachment_evidence"]) == (AWS, AUTH)
    assert bound["document"] == {"status": "readable", "evidence_key": MANAGED}
    deny = {**_signal(1, LIMIT), "effect": "Deny"}
    assert bound["statements"] == [deny]
    scps = fact["service_control_policies"]
    assert (scps["applicability"], scps["coverage"]) == ("applicable", "complete")
    assert set(scps["context_evidence"]) == {ORG, SCPS}
    scp = next(row for row in scps["policies"] if row["policy_id"] == "p-restrict1")
    assert scp["document"] == {"status": "readable", "evidence_key": SCPS}
    assert scp["statements"] == [deny]
    assert all(
        not (
            {"permissions_boundaries", "service_control_policies", "resource_declarations"}
            & row.keys()
        )
        for row in rows.values()
    )


def _assert_matching_statements(fact):
    expected = (
        (
            POLICY,
            "",
            "user",
            "direct-reader",
            "direct",
            "",
            [
                (
                    {**SECRET_READ, "Resource": [MASKED_SECRET, SECRET_READ["Resource"][1]]},
                    [SECRET_READS],
                )
            ],
        ),
        (
            "StoreReview",
            "group/billing-team",
            "user",
            "group-reader",
            "group",
            "billing-team",
            [(statement, [STORES]) for statement in (S3_WILD, S3_PREFIX, STORE_READ)],
        ),
        (
            "WildcardReview",
            "user/wildcard-reader",
            "user",
            "wildcard-reader",
            "direct",
            "",
            [(ALL, list(FAMILIES))],
        ),
        (
            "JobReview",
            "role/data-job",
            "role",
            "data-job",
            "role",
            "",
            [(KEY_READ, [DECRYPTION]), (MULTI, list(FAMILIES))],
        ),
    )
    indexed = {(row["policy"], row.get("owner", "")): row for row in fact["matching_statements"]}
    assert set(indexed) == {(policy, owner) for policy, owner, *_ in expected}
    for policy, owner, kind, identity, route, group, statements in expected:
        wanted = []
        for number, (raw, families) in enumerate(statements, 1):
            scope = _signal(number, raw)
            actions = scope.pop("action_scope")["values"]
            wanted.append(
                {
                    **scope,
                    "families": families,
                    "matched_actions": actions,
                    "omitted_actions": 0,
                    "assignees": [
                        {
                            "identity_kind": kind,
                            "identity": identity,
                            "route": route,
                            **({"via_group": group} if group else {}),
                        }
                    ],
                }
            )
        assert indexed[policy, owner] == {
            "policy": policy,
            **({"owner": owner} if owner else {}),
            "evidence_key": AUTH if owner else MANAGED,
            "statements": wanted,
        }


def _assert_resource_declarations(fact, snapshot):
    resources = fact["resource_declarations"]
    assert set(resources) == {
        "kms_key_policies",
        "kms_grants",
        "secrets_manager_policies",
        "s3_bucket_policies",
        "dynamodb_resource_policies",
    }
    (key,) = resources["kms_key_policies"]
    (grant,) = resources["kms_grants"]
    (secret,) = resources["secrets_manager_policies"]
    (policy,) = key["policies"]
    assert policy["policy"] == "default" and policy["status"] == "readable"
    assert key["resource"] == grant["resource"] == "billing-key"
    assert key["source"] == _token(snapshot, KEY_POLICIES)
    assert grant["source"] == _token(snapshot, GRANTS)
    assert grant["declarations"] == [KMS_GRANT]
    buckets = {row["resource"]: row for row in resources["s3_bucket_policies"]}
    tables = {row["resource"]: row for row in resources["dynamodb_resource_policies"]}
    assert set(buckets) == {"billing-docs", "no-policy", "out-of-scope"}
    assert set(tables) == {TABLE, TABLE + "Absent"}
    assert secret["resource"] == MASKED_SECRET
    for row, statement, source in (
        (
            secret,
            {**SECRET_DECLARATION, "Resource": MASKED_SECRET},
            _token(snapshot, SECRET_POLICIES),
        ),
        (buckets["billing-docs"], BUCKET_DECLARATION, _token(snapshot, BUCKETS, "global")),
        (tables[TABLE], TABLE_DECLARATION, _token(snapshot, TABLES)),
        ({**policy, "source": key["source"]}, KMS_DECLARATION, _token(snapshot, KEY_POLICIES)),
    ):
        assert row["status"] == "readable" and row["source"] == source
        assert row["declarations"] == [{"statement": 1, "declaration": statement}]
    for row in (buckets["no-policy"], tables[TABLE + "Absent"]):
        assert row["status"] == "verified absence" and row["declarations"] == []
    assert buckets["out-of-scope"] == {
        "resource": "out-of-scope",
        "status": "outside confirmed regions",
        "region": OUTSIDE,
        "declarations": [],
        "source": _token(snapshot, BUCKETS, "global"),
    }
    for rows in resources.values():
        for row in rows:
            assert not ({"identity", "route", "signals", "assignment_evidence"} & row.keys())
    assert fact["resource_context"] == {
        "secure_string_parameters": [
            {
                "region": REGION,
                "name": PARAMETER["Name"],
                "key": PARAMETER["KeyId"],
                "source": _token(snapshot, SSM),
            }
        ],
        "rds_iam_authentication_enabled": [
            {"region": REGION, "kind": kind, "resource": resource, "source": _token(snapshot, key)}
            for kind, resource, key in (
                ("instance", "billing-db", INSTANCES),
                ("cluster", "billing-cluster", CLUSTERS),
            )
        ],
    }


def _filtered_rows(call, snapshot, **filters):
    pages = list(_pages(call, "phase_facts", item_id=ITEM, detail=bool(filters), **filters))
    text = "\n".join(body.split("\n", 1)[1] for body, _ in pages)
    assert "Filtered IAM observations | Coverage (unfiltered): complete" in text
    assert "Read the unfiltered summary and index for coverage gaps and other context." in text
    footers = {token for _, footer in pages for token in footer}
    assert footers == {
        _token(snapshot, key, "global")
        for key in ((AUTH, MANAGED) if "direct-reader" in text else (AUTH,))
    }
    parts = [
        part
        for body, _ in pages
        for part in re.split(r"\nFact data_access_permissions \(part \d+\):\n", body)[1:]
    ]
    return {row["identity"]: row for row in _join_fact(parts)["assignments"]}


def test_complete_capture_answers_the_review_without_access_verdicts(review):
    language, make = review
    directory, snapshot, _, tool = make("complete")
    started = tool("phase_start", phase_id=PHASE)
    assert f"{ITEM} | {TITLE} | required | pending | -" in started
    state = json.loads((directory / "mcp" / "ui_state.json").read_bytes())
    assert state["project"]["language"] == language
    assert state["phase"]["items"][-1] == {
        "id": ITEM,
        "required": True,
        "state": "pending",
        "title": TITLE if language == "en" else "Acceso a datos y secretos",
    }
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()
    # The sealed test capture really contains both tripwires. This is intentionally
    # stronger than relying on the collectors to omit the fields before fact rendering.
    for key, field, value in (
        (SSM, "Value", PARAMETER_VALUE),
        (SECRETS, "SecretString", SECRET_VALUE),
    ):
        citation = SnapshotCitation(snapshot=snapshot, key=key, region=REGION)
        assert read_snapshot_entry(directory, citation).data[0][field] == value
    overview = tool("phase_facts", phase_id=PHASE)
    assert "Read phase_facts for item 5.10 for the cited data access review." in overview
    fact, pages = _item_fact(tool)
    by_name = list(_pages(tool, "read_evidence", fact=FACT))
    assert _join_fact(body for body, _ in by_name) == fact
    assert fact["coverage"] == "complete"
    assert {
        key: value["status"] for key, value in fact["family_coverage"].items()
    } == dict.fromkeys(FAMILIES, "complete")
    assert "not proof of effective access" in fact["scope"]
    assert "Selectors and conditions are not evaluated" in fact["scope"]
    assert "context only, not evidence that an rds-db:connect signal grants access" in fact["scope"]
    _assert_identity_signals(fact)
    _assert_matching_statements(fact)
    _assert_resource_declarations(fact, snapshot)

    summary, _ = pages[0]
    assert "Permissions summary" in summary
    assert "Families: data store reads=5, decryption=3, secret reads=3" in summary
    assert (
        "Totals: identities=5 | policies=5 | signals=11 | row gaps=0 | coverage gaps=0" in summary
    )
    details_start = int(re.search(r"Details start on page (\d+)", summary)[1])
    assert 1 < details_start <= len(pages)
    assert all("Fact data_access_permissions" not in body for body, _ in pages[: details_start - 1])
    assert any(
        "Fact data_access_permissions (part 1):" in body for body, _ in pages[details_start - 1 :]
    )
    for identity, count in (
        ("user/direct-reader", 1),
        ("user/group-reader", 3),
        ("role/data-job", 4),
        ("user/wildcard-reader", 3),
        ("user/metadata-only", 0),
    ):
        assert f'Identity "{identity}" | signals={count} | gaps=0 | pages=' in summary
    assert '"assignments":' not in summary

    expected_sources = {
        _token(snapshot, source.key, source.region) for source in _capture("complete")
    }
    iam_sources = {_token(snapshot, key, "global") for key in (AUTH, MANAGED, ORG, SCPS)}
    for output_pages in (pages, by_name):
        tokens = {token for _, footer in output_pages for token in footer}
        assert iam_sources <= tokens
        tokens.update(match[0] for body, _ in output_pages for match in TOKEN.finditer(body))
        assert tokens == expected_sources
        for token in tokens:
            origin, key, region = TOKEN.fullmatch(token).groups()
            assert (
                read_snapshot_entry(
                    directory, SnapshotCitation(snapshot=origin, key=key, region=region)
                )
                is not None
            )

    assignments = {row["identity"]: row for row in fact["assignments"]}
    assert _filtered_rows(tool, snapshot, identity="user/group-reader") == {
        "group-reader": assignments["group-reader"],
    }
    assert _filtered_rows(tool, snapshot, policy=POLICY) == {
        "direct-reader": assignments["direct-reader"]
    }
    assert _filtered_rows(tool, snapshot, family=DECRYPTION) == {
        name: {
            **{k: v for k, v in assignments[name].items() if k != "statement_gaps"},
            "signals": {DECRYPTION: assignments[name]["signals"][DECRYPTION]},
        }
        for name in ("data-job", "wildcard-reader")
    }
    assert "No matching rows" in tool(
        "phase_facts", item_id=ITEM, detail=True, identity="group-reader", family=DECRYPTION
    )
    for selector in ("identity", "policy", "family"):
        assert f"Unknown {selector}" in tool("phase_facts", item_id=ITEM, **{selector: "typo"})
    assert f"{ITEM} | {TITLE} | required | pending | -" in tool("phase_status", phase_id=PHASE)
    assert logbook.read_bytes() == before
    assert not any(
        row.entry.phase_id == PHASE and row.entry.item_id == ITEM
        for row in read_logbook(directory).by_type("proposed_finding")
    )


@pytest.mark.parametrize(
    "mode,expected",
    [
        ("block1", ("partial", "complete", "partial")),
        ("unreadable", ("complete", "complete", "partial")),
        ("gap", ("gap", "gap", "gap")),
        ("selectors", ("partial", "partial", "partial")),
    ],
)
def test_coverage_and_unexpanded_selectors_are_visible(review, mode, expected):
    _, make = review
    _, snapshot, _, tool = make(mode)
    tool("phase_start", phase_id=PHASE)
    fact, pages = _item_fact(tool)
    coverage = fact["family_coverage"]
    for family, status in zip(FAMILIES, expected, strict=True):
        assert coverage[family]["status"] == status
        assert f"{family}: {status}." in pages[0][0]
    sources = {row["region"]: row["sources"] for row in fact["resource_coverage"]}
    resources = fact["resource_declarations"]
    if mode == "block1":
        assert "Parameter Store metadata" in coverage[SECRET_READS]["reason"]
        for service in (
            "S3 bucket policy",
            "DynamoDB resource policy",
            "RDS IAM database authentication",
        ):
            assert service in coverage[STORES]["reason"]
        assert sources["global"][BUCKETS] == {"status": "gap", "listing": "not_collected"}
        assert all(
            sources[REGION][key]["status"] == "not_collected"
            for key in (SSM, TABLES, INSTANCES, CLUSTERS)
        )
        assert resources["s3_bucket_policies"] == resources["dynamodb_resource_policies"] == []
    elif mode == "unreadable":
        assert (
            sources["global"][BUCKETS]["status"] == sources[REGION][TABLES]["status"] == "partial"
        )
        for group, key, region, states in (
            (
                "s3_bucket_policies",
                BUCKETS,
                "global",
                {"denied-bucket": "denied", "no-policy": "verified absence"},
            ),
            (
                "dynamodb_resource_policies",
                TABLES,
                REGION,
                {TABLE + "Denied": "unreadable", TABLE + "Absent": "verified absence"},
            ),
        ):
            rows = {row["resource"]: row for row in resources[group]}
            for name, state in states.items():
                assert rows[name]["status"] == state and rows[name]["declarations"] == []
                assert rows[name]["source"] == _token(snapshot, key, region)
    elif mode == "gap":
        assert not fact["assignments"] and not any(resources.values())
        assert '"verified absence"' not in json.dumps(fact)
    else:
        role = next(row for row in fact["assignments"] if row["identity"] == "data-job")
        (gap,) = role["statement_gaps"]
        assert gap["declaration"] == NOT_ACTION and "not expanded" in gap["reason"]
        assert {k: v for k, v in gap.items() if k not in {"declaration", "reason"}} == _scope(
            5,
            "NotAction",
            NOT_ACTION["NotAction"],
            "NotResource",
            NOT_ACTION["NotResource"],
            condition=CONDITION,
        )
        assert {number for refs in role["signals"].values() for number in refs} == {1, 2}


def test_new_evidence_is_readable_without_running_the_510_fact(review):
    _, make = review
    _, snapshot, _, tool = make("complete", inject_values=False)
    # The catalog for phase 7 is not shipped. Its consumers can use the same ordinary
    # saved keys even with no active fact, and Parameter Store metadata retains type.
    assert "No active phase." in tool("phase_status")
    for key, region in (
        (BUCKETS, "global"),
        *((key, REGION) for key in (SSM, TABLES, INSTANCES, CLUSTERS)),
    ):
        pages = list(_pages(tool, "read_evidence", key=key, region=region))
        assert {token for _, footer in pages for token in footer} == {_token(snapshot, key, region)}
        saved = _join_fact(body for body, _ in pages)
        assert (saved["key"], saved["region"], saved["status"]) == (key, region, "collected")
        if key == SSM:
            assert saved["data"] == [PARAMETER, PLAIN]


@pytest.mark.parametrize("addressed", [True, False], ids=["evidence", "limitation"])
def test_phase_closure_tracks_whether_510_was_addressed(review, addressed):
    language, make = review
    directory, snapshot, server, tool = make("complete" if addressed else "gap")
    tool("phase_start", phase_id=PHASE)
    # Seed unrelated items; exercise the real 5.10 review and closure paths only.
    for number in range(1, 10):
        record_resolution(
            directory,
            PHASE,
            f"5.{number}",
            "reviewed",
            basis="auditor_declaration",
            conclusion="Reviewed for acceptance fixture.",
        )
    viewed = tool("phase_facts", item_id=ITEM)
    if addressed:
        source = {"snapshot": snapshot, "key": AUTH, "region": "global"}
        assert _token(snapshot, AUTH, "global") in evidence_footer(viewed)[1:]
        conclusion = (
            "Reviewed saved data access signals."
            if language == "en"
            else "Se revisaron las señales guardadas."
        )
        _archive(
            directory, result=viewed, result_tool="mcp__drystone__phase_facts", assistant=conclusion
        )
        extract_pending(
            directory,
            _backend(
                {
                    "kind": "item_addressed",
                    "phase_id": PHASE,
                    "item_id": ITEM,
                    "basis": "evidence",
                    "conclusion": conclusion,
                    "citations": [source],
                }
            ),
        )
        (recorded,) = [
            row.entry
            for row in read_logbook(directory).by_type("item_reviewed")
            if row.entry.item_id == ITEM
        ]
        assert (recorded.basis, recorded.conclusion) == ("evidence", conclusion)
        assert [citation.model_dump() for citation in recorded.citations] == [source]
    status = tool("phase_status", phase_id=PHASE)
    assert f"Required progress: {10 if addressed else 9}/10" in status
    assert f"Required open: {'none' if addressed else ITEM}" in status
    dialogs = []

    async def confirm(_context, params):
        dialogs.append(params.message)
        _assert_bounded_claims(params.message)
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    result = call_text(server, "phase_close", callback=confirm)
    _assert_bounded_claims(result)
    assert "phase-5 closed" in result
    if addressed:
        assert dialogs == []
    else:
        (dialog,) = dialogs
        heading, limitation = (
            ("Close Phase 5 · Permissions?", "Untreated required items (declared limitations)")
            if language == "en"
            else ("¿Cerrar Fase 5 · Permisos?", "Obligatorios sin tratar (limitaciones declaradas)")
        )
        assert dialog.startswith(heading)
        assert f"{limitation}: {ITEM}" in dialog
    (closed,) = read_logbook(directory).by_type("phase_closed")
    assert closed.entry.declared_limitations == (() if addressed else (ITEM,))
    assert closed.entry.undecided_proposals == ()
    status = tool("phase_status", phase_id=PHASE)
    assert "Status: closed" in status
    assert f"Last closure — declared limitations: {'none' if addressed else ITEM}" in status
