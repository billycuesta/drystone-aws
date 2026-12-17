"""Read the sharing review through the saved-project MCP tools."""

import pytest

from drystone.logbook.store import read_logbook
from tests.mcp.test_data_store_inventory import EAST, WEST, saved
from tests.mcp.test_key_inventory import ACCOUNT, arn, key, key_id, keys, open_project
from tests.mcp.test_key_policies import (
    EXTERNAL,
    GRANT_ID,
    GRANTS,
    MANAGER,
    POLICIES,
    SENTINEL,
    grants,
    inventory,
    org,
    policy,
    stmt,
)
from tests.mcp.test_workload_inventory import data_rows, pages

EBS = "ec2/snapshot_sharing"
AMIS = "ec2/image_sharing"
RDS = "rds/snapshot_sharing"
CLUSTERS = "rds/cluster_snapshot_sharing"
BUCKETS = "s3/bucket_policies"
POINTS = "s3/access_points"
POINT_SHARING = "s3/access_point_sharing"
REPLICATION = "s3/bucket_replication"
SECRETS = "secretsmanager/resource_policies"
TABLES = "dynamodb/resource_policies"
ANALYZER = "accessanalyzer/findings"
SECRET_ID = "example-secret-000001"
SECRET = f"arn:aws:secretsmanager:{EAST}:{ACCOUNT}:secret:{SECRET_ID}"
TABLE = f"arn:aws:dynamodb:{EAST}:{ACCOUNT}:table/example-table"
POINT = f"arn:aws:s3:{EAST}:{ACCOUNT}:accesspoint/example-point"
ROLE = f"arn:aws:iam::{EXTERNAL}:role/example-reader"


def capture(key, data, region=EAST, status="collected"):
    actions = {
        EBS: ("ec2:DescribeSnapshots", "ec2:DescribeSnapshotAttribute"),
        AMIS: ("ec2:DescribeImages", "ec2:DescribeImageAttribute"),
        RDS: ("rds:DescribeDBSnapshots", "rds:DescribeDBSnapshotAttributes"),
        CLUSTERS: ("rds:DescribeDBClusterSnapshots", "rds:DescribeDBClusterSnapshotAttributes"),
        BUCKETS: ("s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:GetBucketPolicy"),
        REPLICATION: (
            "s3:ListAllMyBuckets",
            "s3:GetBucketLocation",
            "s3:GetReplicationConfiguration",
        ),
        POINTS: ("s3:ListAccessPoints", "s3:GetAccessPoint"),
        POINT_SHARING: ("s3:ListAccessPoints", "s3:GetAccessPointPolicy"),
        SECRETS: ("secretsmanager:GetResourcePolicy",),
        TABLES: ("dynamodb:ListTables", "dynamodb:GetResourcePolicy"),
        ANALYZER: ("access-analyzer:ListAnalyzers", "access-analyzer:ListFindings"),
    }[key]
    return saved(key, region, data, actions[0], status).model_copy(update={"api_calls": actions})


def document(action, principal=ROLE, **extra):
    return {"Statement": [stmt({"AWS": principal}, action, **extra)], "Id": SENTINEL}


def analyzer(resource, resource_type, **extra):
    return dict(
        resource=resource,
        resourceType=resource_type,
        resourceOwnerAccount=ACCOUNT,
        status="ACTIVE",
        isPublic=False,
        principal={"AWS": EXTERNAL},
        analyzerArn=f"arn:aws:access-analyzer:{EAST}:{ACCOUNT}:analyzer/example",
        **extra,
    )


def start(tmp_path, language, entries, **kwargs):
    directory, name, tool, _ = open_project(tmp_path, language, entries, **kwargs)

    def read(**filters):
        return tool("phase_facts", detail=True, item_id="7.11", **filters)

    return directory, name, tool, read


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_11_joins_named_routes_without_disclosing_public_or_opaque_content(tmp_path, language):
    es = language == "es"
    directory, name, tool, read = start(
        tmp_path,
        language,
        [
            keys(EAST, [key(1)]),
            inventory(
                POLICIES,
                EAST,
                [
                    policy(
                        1,
                        stmt({"AWS": EXTERNAL}, "kms:Decrypt"),
                        stmt({"AWS": MANAGER}, "kms:Decrypt"),
                    )
                ],
            ),
            org(),
            capture(
                EBS,
                [{"SnapshotId": f"snap-{i:017x}", "Shares": [EXTERNAL, ACCOUNT]} for i in range(25)]
                + [{"SnapshotId": "snap-fffffffffffffffff", "Shares": ["all"]}],
            ),
            capture(AMIS, [{"ImageId": "ami-00000000000000000", "Shares": [MANAGER]}]),
            capture(RDS, [{"DBSnapshotIdentifier": "example-snapshot", "Shares": [EXTERNAL]}]),
            capture(
                CLUSTERS,
                [{"DBClusterSnapshotIdentifier": "example-cluster-snapshot", "Shares": [EXTERNAL]}],
            ),
            capture(
                POINTS,
                [
                    {
                        "Name": "example-point",
                        "Bucket": "example-bucket",
                        "NetworkOrigin": "Internet",
                    }
                ],
            ),
            capture(
                POINT_SHARING,
                [
                    {
                        "Name": "example-point",
                        "Bucket": "example-bucket",
                        "BucketAccountId": ACCOUNT,
                        "Principals": [ROLE],
                        "PolicyLimited": False,
                    },
                    {
                        "Name": "example-inbound",
                        "Bucket": "example-external-bucket",
                        "BucketAccountId": EXTERNAL,
                        "Principals": [ROLE],
                        "PolicyLimited": False,
                    },
                ],
            ),
            capture(
                BUCKETS,
                [
                    {
                        "bucket": "example-bucket",
                        "region": EAST,
                        "status": "readable",
                        "policy": {"status": "readable", "Policy": document("s3:GetObject")},
                    }
                ],
                "global",
            ),
            capture(
                REPLICATION,
                [
                    {
                        "Bucket": "example-bucket",
                        "Region": EAST,
                        "Rules": [
                            {
                                "Bucket": "arn:aws:s3:::example-target",
                                "Account": EXTERNAL,
                                "Status": "Enabled",
                            },
                            {"Bucket": "arn:aws:s3:::example-owner-unknown", "Status": "Enabled"},
                            {
                                "Bucket": "arn:aws:s3:::example-disabled",
                                "Account": EXTERNAL,
                                "Status": "Disabled",
                            },
                        ],
                    }
                ],
                "global",
            ),
            capture(
                SECRETS,
                {
                    SECRET: {
                        "Status": "collected",
                        "Document": document("secretsmanager:GetSecretValue"),
                    },
                    SECRET + "-deny": {
                        "Status": "collected",
                        "Document": document("secretsmanager:GetSecretValue", Effect="Deny"),
                    },
                    SECRET + "-manager": {
                        "Status": "collected",
                        "Document": document("secretsmanager:GetSecretValue", MANAGER),
                    },
                    SECRET + "-public": {
                        "Status": "collected",
                        "Document": document("secretsmanager:GetSecretValue", "*"),
                    },
                },
            ),
            capture(
                TABLES, {TABLE: {"status": "readable", "Policy": document("dynamodb:GetItem")}}
            ),
            capture(
                ANALYZER,
                [
                    analyzer("arn:aws:s3:::example-bucket", "AWS::S3::Bucket"),
                    analyzer(arn(2), "AWS::KMS::Key"),
                    {
                        **analyzer(SECRET + "-archived", "AWS::SecretsManager::Secret"),
                        "status": "ARCHIVED",
                    },
                    {
                        **analyzer(SECRET + "-analyzer-public", "AWS::SecretsManager::Secret"),
                        "isPublic": True,
                    },
                ],
            ),
            capture(SECRETS, None, WEST, "access_denied"),
        ],
        enabled=(EAST, WEST),
    )
    script = tool("phase_start", phase_id=7)
    assert ("cuenta externa" if es else "external account") in script
    first, *rest = pages(read)
    label = "Ruta" if es else "Route"
    assert len(rest) >= 2 and data_rows(first, label)
    assert ("Resumen:" if es else "Summary:") in first
    assert ("Filtros:" if es else "Filters:") in first
    assert "2.6" in first and "2.9" in first
    assert ("Acceso denegado" if es else "Access denied") in first
    assert ("propietaria" if es else "owner") in first
    detail = "\n".join(rest)
    rows = data_rows(detail, label)
    assert len(rows) == 38
    for source in (
        EBS,
        AMIS,
        RDS,
        CLUSTERS,
        BUCKETS,
        POINTS,
        POINT_SHARING,
        REPLICATION,
        SECRETS,
        TABLES,
        ANALYZER,
        POLICIES,
    ):
        assert any(f"[[evidence:{name}/{source}@" in row for row in rows), source
    assert any(
        "example-target" in row and ("cuenta externa A" if es else "external account A") in row
        for row in rows
    )
    assert any(POINT in row and "example-bucket" in row for row in rows)
    assert all(SENTINEL not in content for content in [script, first, *rest])
    for withheld in (
        "snap-fffffffffffffffff",
        "-public",
        "-archived",
        "-deny",
        "example-disabled",
        "example-owner-unknown",
        "example-inbound",
    ):
        assert withheld not in detail
    for filters in (
        {"identity": ROLE},
        {"identity": EXTERNAL},
        {"resources": [SECRET]},
        {"resources": [SECRET_ID]},
        {"resource_type": "secret"},
    ):
        filtered = data_rows("\n".join(pages(read, region=EAST, **filters)[1:]), label)
        assert any(SECRET_ID in row for row in filtered), (filters, filtered)
    for filters in (
        {"identity": EXTERNAL[:-1]},
        {"resources": [SECRET[:-1]]},
        {"resource_type": "secre"},
        {"region": "us-east"},
    ):
        assert not data_rows("\n".join(pages(read, **filters)[1:]), label)
    assert data_rows("\n".join(pages(read, resources=[key_id(1)])[1:]), label)
    assert ("fuera de rango" if es else "out of range") in read(page=0)
    assert SENTINEL not in read(topic=SECRETS)
    assert data_rows(
        tool("read_evidence", fact="drystone.facts.shared_accounts:shared_accounts", page=2), label
    )
    tool("phase_start", phase_id=7)
    findings = [
        r.entry
        for r in read_logbook(directory).by_type("proposed_finding")
        if r.entry.item_id == "7.11"
    ]
    assert len(findings) == 1 and findings[0].severity == "medium"
    assert SECRET_ID in findings[0].description and MANAGER not in findings[0].description
    assert arn(2) in findings[0].description
    assert arn(1) not in findings[0].description  # KMS policy sharing is already proposed in 7.4.
    assert SENTINEL not in (directory / "logbook.jsonl").read_text()


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_11_verified_empty_and_legacy_missing_are_distinct(tmp_path, language):
    es = language == "es"
    complete = [
        org(),
        keys(EAST, []),
        inventory(POLICIES, EAST, []),
        capture(BUCKETS, [], "global"),
        capture(REPLICATION, [], "global"),
        capture(SECRETS, {}),
        capture(TABLES, {}),
        *[capture(key, []) for key in (EBS, AMIS, RDS, CLUSTERS, POINTS, POINT_SHARING, ANALYZER)],
    ]
    _, _, _, read = start(tmp_path / "complete", language, complete)
    na = "no aplicable" if es else "not applicable"
    assert na in read().lower()
    assert na not in read(region=EAST).lower()
    _, _, _, read = start(tmp_path / "legacy", language, complete[:4], legacy=True)
    first = read()
    assert REPLICATION in first and ("No recopilada" if es else "Not collected") in first
    assert na not in first.lower()


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_11_summary_preserves_secret_filter_code(tmp_path, language):
    _, _, _, read = start(
        tmp_path,
        language,
        [
            capture(
                SECRETS,
                {
                    SECRET: {
                        "Status": "collected",
                        "Document": document("secretsmanager:GetSecretValue"),
                    }
                },
            )
        ],
    )
    label = "Por tipo (códigos de filtro):" if language == "es" else "By type (filter codes):"
    summary = next(
        line for line in read(resource_type="secret").splitlines() if line.startswith(label)
    )
    assert summary == f"{label} 1 × secret."


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_11_marks_secret_policy_proposal_withheld_for_deny(tmp_path, language):
    policy_doc = {
        "Statement": [
            stmt({"AWS": ROLE}, "secretsmanager:GetSecretValue"),
            stmt({"AWS": ACCOUNT}, "secretsmanager:GetSecretValue", Effect="Deny"),
        ]
    }
    directory, name, tool, read = start(
        tmp_path,
        language,
        [capture(SECRETS, {SECRET: {"Status": "collected", "Document": policy_doc}})],
    )
    first, *rest = pages(read)
    warning = (
        "No se propuso un hallazgo por esta política porque contiene declaraciones Deny"
        if language == "es"
        else "Policy-based proposal withheld because the policy contains Deny statements"
    )
    for rendered in (first, "\n".join(rest)):
        (row,) = data_rows(rendered, "Ruta" if language == "es" else "Route")
        assert warning in row
        assert f"[[evidence:{name}/{SECRETS}@{EAST}]]" in row
        assert SENTINEL not in row
    tool("phase_start", phase_id=7)
    assert not any(
        r.entry.item_id == "7.11" for r in read_logbook(directory).by_type("proposed_finding")
    )


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("limit", ["zero", "unreviewed", "organization", "scope"])
def test_7_11_explains_empty_review_and_limits_on_page_one(tmp_path, language, limit):
    full = [
        org(),
        keys(EAST, []),
        inventory(POLICIES, EAST, []),
        capture(BUCKETS, [], "global"),
        capture(REPLICATION, [], "global"),
        capture(SECRETS, {}),
        capture(TABLES, {}),
        *[capture(key, []) for key in (EBS, AMIS, RDS, CLUSTERS, POINTS, POINT_SHARING, ANALYZER)],
    ]
    _, _, _, read = start(tmp_path, language, full)
    es = language == "es"
    if limit == "zero":
        for filters in ({}, {"resource_type": "secret"}):
            assert (
                "Que no se muestren vías no demuestra que no se compartan recursos."
                if es
                else "No routes listed does not establish that nothing is shared."
            ) in read(**filters)
    elif limit == "unreviewed":
        line = next(
            line
            for line in read().splitlines()
            if ("no aplicable" if es else "not applicable") in line.lower()
        )
        assert ("solo para las fuentes revisadas" if es else "reviewed sources only") in line
        assert all(service in line for service in ("EFS", "ECR", "SQS", "SNS", "AWS Backup"))
    elif limit == "organization":
        assert (
            "No se identifican las demás cuentas de la organización."
            if es
            else "Other accounts in the same organization are not identified."
        ) in read()
    else:
        assert (
            "No se evalúa el alcance de rutas, prefijos ni índices de los recursos"
            if es
            else "Resource path, prefix and index scope is not evaluated"
        ) in read()


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_11_does_not_duplicate_a_key_proposal_from_a_7_4_grant(tmp_path, language):
    document = {
        "GrantId": GRANT_ID,
        "GranteePrincipal": ROLE,
        "Operations": ["Decrypt"],
        "Constraints": {"UnsupportedConstraint": SENTINEL},
    }
    directory, _, tool, read = start(
        tmp_path,
        language,
        [
            keys(EAST, [key(1)]),
            inventory(GRANTS, EAST, [grants(1, document)]),
            capture(ANALYZER, [analyzer(arn(1), "AWS::KMS::Key")]),
        ],
    )
    tool("phase_start", phase_id=7)
    assert arn(1) in read()
    findings = [r.entry for r in read_logbook(directory).by_type("proposed_finding")]
    assert [
        (entry.item_id, entry.severity) for entry in findings if arn(1) in entry.description
    ] == [("7.4", "medium")]
