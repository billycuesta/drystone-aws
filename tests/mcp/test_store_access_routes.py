"""Read 7.5 through MCP using synthetic, saved inventory and full captures."""

import pytest

from drystone.audit.store_settings_archive import PRODUCES
from drystone.logbook.store import read_logbook
from tests.mcp.test_data_store_inventory import (
    EAST,
    LOCATIONS,
    WEST,
    buckets,
    inventory,
    regional,
    regions,
    review,
    saved,
)
from tests.mcp.test_permissions_limits import ORG
from tests.mcp.test_reading import AUTH, entry, identity_role
from tests.mcp.test_sensitivity_declarations import identity, question, reply
from tests.mcp.test_workload_code_changes import (
    UPDATE,
    editor,
    function,
    functions,
    inline,
    statement,
)
from tests.mcp.test_workload_inventory import data_rows, pages

ACCOUNT = "123456789012"
BUCKET = "example-pii-store"
ARN = f"arn:aws:s3:::{BUCKET}"
TABLE = f"arn:aws:dynamodb:{EAST}:{ACCOUNT}:table/example-table"
KEY_ID = "01234567-89ab-cdef-0123-456789abcdef"
KEY = f"arn:aws:kms:{EAST}:{ACCOUNT}:key/{KEY_ID}"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/runtime"
JOB = function(EAST, "synthetic-job", role="runtime")


def location():
    return saved(
        LOCATIONS,
        "global",
        [{"Name": BUCKET, "Region": EAST, "RegionStatus": "collected"}],
        "s3:ListAllMyBuckets",
    )


def data_store_review(tmp_path, language, stores, *, full=(), mode="linked"):
    directory, inv, tool, _ = review(tmp_path, language, stores, full=full, mode=mode)
    return (
        directory,
        inv,
        tool,
        lambda **kwargs: tool("phase_facts", detail=True, item_id="7.5", **kwargs),
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_routes_join_declarations_without_claiming_effective_access(tmp_path, language):
    es = language == "es"
    users = [
        editor(f"reader-{i:02}", statement("s3:GetObject", f"{ARN}/reports/*")) for i in range(24)
    ]
    users.extend(
        (
            editor("policy-admin", statement("s3:PutBucketPolicy", ARN)),
            editor("wrong-resource", statement("s3:PutBucketPolicy", f"{ARN}/*")),
            editor("wrong-read-scope", statement("s3:GetObject", ARN)),
            editor("invented-variable", statement("s3:GetObject", f"{ARN}/${{aws:username}}/*")),
            editor("job-editor", statement(UPDATE, JOB["FunctionArn"])),
            editor("denied-editor", statement(UPDATE, JOB["FunctionArn"], "Deny")),
            editor("key-reader", statement("kms:Decrypt", KEY)),
            editor("key-admin", statement("kms:PutKeyPolicy", KEY)),
            editor("different-key", statement("kms:Decrypt", KEY[:-1] + "0")),
        )
    )
    auth = {
        "UserDetailList": users,
        "RoleDetailList": [
            identity_role(
                "runtime",
                RolePolicyList=[inline("Read", statement("s3:GetObject", f"{ARN}/*"))],
            )
        ],
        "GroupDetailList": [],
        "Policies": [],
    }
    policy = {
        "status": "readable",
        "Policy": {
            "Statement": [
                statement("s3:GetObject", f"{ARN}/*", Principal="*"),
                statement(
                    "s3:PutBucketAcl",
                    ARN,
                    Principal={"AWS": f"arn:aws:iam::{ACCOUNT}:role/acl-review"},
                ),
                statement(
                    "s3:GetObject", "arn:aws:s3:::unrelated-invented-bucket/*", Principal="*"
                ),
            ]
        },
    }
    settings = entry(
        "s3/bucket_settings",
        "global",
        [
            {
                "Bucket": BUCKET,
                "Region": EAST,
                "Encryption": [{"Algorithm": "aws:kms", "KmsKey": "alias/example-data"}],
            }
        ],
    ).model_copy(update={"api_calls": PRODUCES["s3/bucket_settings"]})
    full = [
        location(),
        entry(AUTH, "global", auth),
        entry(ORG, "global", {"organization_id": None, "management_account_id": None}),
        settings,
        saved(
            "kms/aliases",
            EAST,
            [{"AliasName": "alias/example-data", "TargetKeyId": KEY_ID}],
            "kms:ListAliases",
        ),
        entry("kms/keys", EAST, [{"KeyId": KEY_ID}]),
        entry(
            "kms/key_policies",
            EAST,
            [
                {
                    "KeyId": KEY_ID,
                    "Status": "collected",
                    "Policies": [
                        {
                            "PolicyName": "default",
                            "Status": "collected",
                            "Document": {
                                "Statement": [
                                    statement(
                                        "kms:CreateGrant",
                                        Principal={
                                            "AWS": f"arn:aws:iam::{ACCOUNT}:role/key-policy-admin"
                                        },
                                    ),
                                ]
                            },
                        },
                    ],
                }
            ],
        ),
        entry(
            "kms/grants",
            EAST,
            [
                {
                    "KeyId": KEY_ID,
                    "Status": "collected",
                    "Grants": [
                        {
                            "GrantId": "example-grant-id",
                            "Operations": ["Decrypt"],
                            "GranteePrincipal": f"arn:aws:iam::{ACCOUNT}:role/grantee-role",
                            "Constraints": {
                                "EncryptionContextEquals": {"synthetic-purpose": "synthetic-value"}
                            },
                        }
                    ],
                }
            ],
        ),
        entry(
            "s3/bucket_policies",
            "global",
            [
                {
                    "bucket": BUCKET,
                    "region": EAST,
                    "location": {"status": "readable"},
                    "policy": policy,
                }
            ],
        ),
        entry(
            "dynamodb/resource_policies",
            EAST,
            {TABLE: {"status": "verified absence"}},
        ),
    ]
    stores = [regions(EAST), buckets(BUCKET), *regional(EAST, populated=True)]
    directory, inv, tool, read = data_store_review(
        tmp_path, language, [*stores, functions(EAST, JOB)], full=full
    )
    script = tool("phase_start", phase_id=7).split("7.5 |", 1)[1].split("7.6 |", 1)[0]
    assert "phase_facts" in script and "route" in script
    first, *rest = pages(read)
    assert len(rest) > 2
    for label in (
        ("Resumen", "todos los almacenes", "acceso efectivo", "Condiciones", "Límites de permisos")
        if es
        else (
            "Summary",
            "all inventoried stores",
            "effective access",
            "Conditions",
            "Permissions boundaries",
        )
    ):
        assert label in first
    assert "data-access-administration.json" in first and "s3:PutBucketPolicy" in first
    label = "Señal declarada" if es else "Declared signal"
    assert data_rows(first, label)
    rows = data_rows("\n".join(rest), label)
    for who, button, action in (
        ("user/reader-00", "direct", "s3:GetObject"),
        ("user/policy-admin", "administrative", "s3:PutBucketPolicy"),
        ("user/key-reader", "direct", "kms:Decrypt"),
        ("user/key-admin", "administrative", "kms:PutKeyPolicy"),
        ("user/job-editor", "indirect", UPDATE),
    ):
        (row,) = [row for row in rows if f" | {who} | " in row]
        assert f" | {button} | " in row and action in row
        assert f"[[evidence:{inv}/inventory/s3_buckets@global]]" in row
        assert f"/{AUTH}@global]]" in row
        if who.startswith("user/key-"):
            assert KEY in row and "/s3/bucket_settings@global]]" in row
            assert f"/kms/aliases@{EAST}]]" in row
        if button == "indirect":
            assert ":role/runtime" in row and "synthetic-job" in row
            assert "/inventory/lambda_functions@" in row
    assert sum(" | * | " in row and "/s3/bucket_policies@global]]" in row for row in rows) == 1
    for principal, route, action, key in (
        ("acl-review", "administrative", "s3:PutBucketAcl", "s3/bucket_policies@global"),
        ("key-policy-admin", "administrative", "kms:CreateGrant", f"kms/key_policies@{EAST}"),
        ("grantee-role", "direct", "kms:Decrypt", f"kms/grants@{EAST}"),
    ):
        (row,) = [row for row in rows if principal in row]
        assert f" | {route} | " in row and action in row and f"/{key}]]" in row
        assert data_rows("\n".join(pages(read, identity=principal, route=route)[1:]), label) == [
            row
        ]
    assert len(rows) == 33
    assert not any("synthetic-value" in row for row in rows)
    assert not any(
        name in row
        for row in rows
        for name in (
            "wrong-resource",
            "wrong-read-scope",
            "invented-variable",
            "denied-editor",
            "different-key",
        )
    )
    found = pages(read, resources=[BUCKET], identity="job-editor", route="indirect")
    assert data_rows("\n".join(found[1:]), label) == [
        row for row in rows if " | indirect | " in row
    ]
    for kwargs in (
        {"identity": "reader"},
        {"resources": ["example-pii"]},
        {"region": "us-west-1"},
        {"resource_type": "dynamodb_table"},
    ):
        assert not data_rows("\n".join(pages(read, **kwargs)), label)
    assert ("Filtros exactos" if es else "Exact filters") in read(route="DIRECT")
    assert not read_logbook(directory).findings()


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("case", ["empty", "legacy", "missing", "failed"])
def test_first_page_distinguishes_empty_inventory_from_gaps(tmp_path, language, case):
    es = language == "es"
    stores = [regions(EAST), buckets(), *regional(EAST)]
    if case == "legacy":
        stores = stores[:2]  # Older capture lacks the regional store listings.
    if case == "failed":
        stores[-1] = saved(
            "inventory/ec2_volumes", EAST, None, "ec2:DescribeVolumes", "access_denied"
        )
    _, _, _, read = data_store_review(
        tmp_path, language, stores, mode=case if case in ("legacy", "missing") else "linked"
    )
    first, *_ = pages(read)
    proposal = "Propuesta de no aplicabilidad" if es else "Proposed not applicable"
    assert (proposal in first) is (case == "empty")
    assert proposal not in read(resources=["does-not-exist"])
    assert ("Límites" if es else "Limits") in first
    assert ("no demuestra" if es else "does not establish") in first
    assert ("Página fuera" if es else "Page out of range") in read(page=0)


def test_coverage_for_store_without_a_route_is_cited(tmp_path):
    store = saved(
        "inventory/dynamodb_tables",
        EAST,
        inventory([{"TableName": "example-table"}]),
        "dynamodb:ListTables",
    )
    _, inv, _, read = data_store_review(tmp_path, "en", [regions(EAST), buckets(), store])
    first, *rest = pages(read, resources=["example-table"])
    assert "0 declared signals" in first and "unknown" in first.lower()
    (row,) = data_rows("\n".join(rest), "Store")
    assert f"[[evidence:{inv}/inventory/dynamodb_tables@{EAST}]]" in row


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("affirmative", [True, False])
def test_7_5_uses_current_typed_affirmative_scope(tmp_path, language, affirmative):
    es = language == "es"
    no = "example-private-review-no"
    unresolved = "example-private-review-unknown"
    hint = "example-pii-name-hint"
    directory, inv, tool, read = data_store_review(
        tmp_path,
        language,
        [regions(EAST), buckets(BUCKET, no, unresolved, hint), *regional(EAST)],
        full=[location()],
    )
    tool("phase_start", phase_id=7)
    source = "Responsable de datos" if es else "Data owner"
    answer = (
        {"yes": "sí", "no": "no", "unresolved": "sin resolver"}
        if es
        else {state: state for state in ("yes", "no", "unresolved")}
    )
    legacy = question(directory, "legacy", language, identity("s3_bucket", "unknown", hint))
    reply(directory, "legacy", legacy, answer["yes"], source)
    first, *rest = pages(read)
    store_label = "Almacén" if es else "Store"
    assert ("todos los almacenes" if es else "all inventoried stores") in first
    assert len(data_rows("\n".join(rest), store_label)) == 4
    cases = (
        (identity("s3_bucket", EAST, BUCKET), "yes" if affirmative else "no"),
        (identity("s3_bucket", "unknown", no), "yes"),
        (identity("s3_bucket", "unknown", no), "no"),
        (identity("s3_bucket", "unknown", unresolved), "unresolved"),
        (identity("s3_bucket", WEST, hint), "yes"),  # Unknown location is not a wildcard.
    )
    for i, (store, state) in enumerate(cases):
        request = question(directory, i, language, store)
        reply(
            directory,
            i,
            request,
            answer[state],
            source,
            sensitivity={"store": store, "sensitive": state},
        )
    first, *rest = pages(read)
    assert (
        "solo almacenes declarados sensibles" if es else "declared-sensitive stores only"
    ) in first
    assert ("sin coincidencia=1" if es else "unmatched=1") in first
    assert ("Propuesta de no aplicabilidad" if es else "Proposed not applicable") not in first
    rows = data_rows("\n".join(rest), store_label)
    if affirmative:
        (row,) = rows
        assert f" | {BUCKET} | " in row and f"[[evidence:{inv}/inventory/s3_buckets@global]]" in row
        assert ("bitácora #" if es else "logbook #") in row
    else:
        assert not rows
    assert not data_rows("\n".join(pages(read, resources=[no, unresolved, hint])), store_label)
    with (directory / "logbook.jsonl").open("a") as stream:
        stream.write("{\n")
    assert ("podrían estar incompletas" if es else "declarations may be incomplete") in read()


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("state", ["no", "unresolved"])
def test_7_5_nonaffirmative_only_keeps_all_stores_in_scope(tmp_path, language, state):
    es = language == "es"
    directory, inv, tool, read = data_store_review(
        tmp_path,
        language,
        [regions(EAST), buckets(BUCKET, "example-other-store"), *regional(EAST)],
        full=[location()],
    )
    tool("phase_start", phase_id=7)
    store = identity("s3_bucket", EAST, BUCKET)
    request = question(directory, "only", language, store)
    reply(
        directory,
        "only",
        request,
        "sin resolver" if es and state == "unresolved" else state,
        "Responsable" if es else "Data owner",
        sensitivity={"store": store, "sensitive": state},
    )
    first, *rest = pages(read)
    assert ("todos los almacenes" if es else "all inventoried stores") in first
    assert ("no hay declaraciones afirmativas" if es else "no affirmative declarations") in first
    rows = data_rows("\n".join(rest), "Almacén" if es else "Store")
    assert len(rows) == 2
    assert all(f"[[evidence:{inv}/inventory/s3_buckets@global]]" in row for row in rows)


def access_auth(*users, roles=()):
    return entry(
        AUTH,
        "global",
        {
            "UserDetailList": list(users),
            "RoleDetailList": list(roles),
            "GroupDetailList": [],
            "Policies": [],
        },
    )


def local_key_settings():
    return entry(
        "s3/bucket_settings",
        "global",
        [
            {
                "Bucket": BUCKET,
                "Region": EAST,
                "Encryption": [{"Algorithm": "aws:kms", "KmsKey": KEY}],
            },
        ],
    ).model_copy(update={"api_calls": PRODUCES["s3/bucket_settings"]})


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_5_preserves_prefix_scope_on_direct_and_indirect_routes(tmp_path, language):
    es = language == "es"
    protected = f"{ARN}/example-private-prefix/*"
    auth = access_auth(
        editor("synthetic-editor", statement(UPDATE, JOB["FunctionArn"])),
        editor("synthetic-broader", statement("s3:GetObject", [protected, f"{ARN}/*"])),
        roles=[
            identity_role(
                "runtime",
                RolePolicyList=[inline("ReadSubset", statement("s3:GetObject", protected))],
            )
        ],
    )
    _, _, _, read = data_store_review(
        tmp_path,
        language,
        [regions(EAST), buckets(BUCKET), *regional(EAST), functions(EAST, JOB)],
        full=[
            location(),
            auth,
            entry(ORG, "global", {"organization_id": None, "management_account_id": None}),
        ],
    )
    detail = "\n".join(pages(read)[1:])
    rows = data_rows(detail, "Señal declarada" if es else "Declared signal")
    scoped = "Alcance de objeto o prefijo" if es else "Object or prefix scope"
    for who in ("role/runtime", "user/synthetic-editor"):
        (row,) = [row for row in rows if f" | {who} | " in row]
        assert scoped in row and f"/{AUTH}@global]]" in row
    (broad,) = [row for row in rows if " | user/synthetic-broader | " in row]
    assert scoped not in broad
    assert "example-private-prefix" not in detail


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_5_administration_catalog_is_bounded_and_matches_new_action_types(tmp_path, language):
    es = language == "es"
    queue = f"https://sqs.{EAST}.amazonaws.com/{ACCOUNT}/example-queue"
    queue_arn = f"arn:aws:sqs:{EAST}:{ACCOUNT}:example-queue"
    topic = f"arn:aws:sns:{EAST}:{ACCOUNT}:example-topic"
    targeted = {
        ARN: ("s3:DeleteBucketPolicy", "s3:PutBucketPublicAccessBlock"),
        TABLE: ("dynamodb:DeleteResourcePolicy",),
        queue_arn: ("sqs:AddPermission", "sqs:RemovePermission"),
        topic: ("sns:AddPermission", "sns:RemovePermission"),
        KEY: ("kms:RevokeGrant", "kms:RetireGrant"),
    }
    auth = access_auth(
        editor(
            "example-admin",
            *(statement(list(actions), target) for target, actions in targeted.items()),
            statement("s3:PutAccessPointPolicy", "*"),
        )
    )
    stores = [
        regions(EAST),
        buckets(BUCKET),
        saved(
            "inventory/dynamodb_tables",
            EAST,
            inventory([{"TableName": "example-table"}]),
            "dynamodb:ListTables",
        ),
        saved("inventory/sqs_queues", EAST, inventory([{"QueueUrl": queue}]), "sqs:ListQueues"),
        saved("inventory/sns_topics", EAST, inventory([{"TopicArn": topic}]), "sns:ListTopics"),
    ]
    _, _, _, read = data_store_review(
        tmp_path, language, stores, full=[location(), auth, local_key_settings()]
    )
    first, *rest = pages(read, route="administrative")
    expected = {action for actions in targeted.values() for action in actions}
    assert all(action in first for action in expected | {"s3:PutAccessPointPolicy"})
    rows = data_rows("\n".join(rest), "Señal declarada" if es else "Declared signal")
    assert {row.split(" | ")[6] for row in rows} == expected
    assert all(f"/{AUTH}@global]]" in row for row in rows)


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_5_zero_administration_signals_do_not_imply_absence(tmp_path, language):
    es = language == "es"
    _, _, _, read = data_store_review(
        tmp_path, language, [regions(EAST), buckets(BUCKET), *regional(EAST)]
    )
    first = read(route="administrative")
    assert ("repertorio mínimo" if es else "minimal vocabulary") in first.lower()
    assert (
        "cero señales administrativas no demuestra"
        if es
        else "zero administrative signals does not establish"
    ) in first.lower()


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_5_key_policy_account_root_delegates_to_iam(tmp_path, language):
    es = language == "es"
    root = f"arn:aws:iam::{ACCOUNT}:root"
    key_policy = entry(
        "kms/key_policies",
        EAST,
        [
            {
                "KeyId": KEY_ID,
                "Status": "collected",
                "Policies": [
                    {
                        "PolicyName": "default",
                        "Status": "collected",
                        "Document": {
                            "Statement": [
                                statement("kms:Decrypt", Principal={"AWS": [root, ROLE]}),
                                statement("kms:PutKeyPolicy", Principal={"AWS": root}),
                            ]
                        },
                    },
                ],
            }
        ],
    )
    _, _, _, read = data_store_review(
        tmp_path,
        language,
        [regions(EAST), buckets(BUCKET), *regional(EAST)],
        full=[location(), local_key_settings(), key_policy],
    )
    rows = data_rows("\n".join(pages(read)[1:]), "Señal declarada" if es else "Declared signal")
    key_rows = [row for row in rows if f"/kms/key_policies@{EAST}]]" in row]
    caveat = (
        "Delegación a IAM, no una concesión a identidades"
        if es
        else "Delegation to IAM, not a grant to named identities"
    )
    root_rows = [row for row in key_rows if root in row]
    assert len(root_rows) == 2 and all(caveat in row for row in root_rows)
    (role_row,) = [row for row in key_rows if ROLE in row]
    assert caveat not in role_row
