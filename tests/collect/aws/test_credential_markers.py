"""Credential values cross the HTTP seam but never the snapshot or model boundary."""

import base64
import gzip
import json
from functools import partial
from urllib.parse import parse_qs

import boto3
import pytest
from botocore.awsrequest import AWSResponse
from botocore.config import Config

from drystone.ai.evidence_reader import EvidenceRequest, read_evidence
from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.core.runlog import RunLog
from drystone.mcp.server import build_server
from drystone.project.snapshots import current_snapshot, take_snapshot
from drystone.project.store import create_project
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, WEST, Body, FixedSession
from tests.mcp.test_reading import call_server_tool, make_project, save_full_snapshot

SECRET = "AKIA" + "EXAMPLEFAKE00000"
OTHER = "unrelated-never-retain-this-sentinel"
CURSOR = "opaque-page-cursor-not-retained"
ENCODED = base64.b64encode(f"export KEY={SECRET}".encode()).decode()
LAMBDA = f"arn:aws:lambda:{EAST}:{ACCOUNT}:function:sample"
ECS = f"arn:aws:ecs:{EAST}:{ACCOUNT}:task-definition/sample:1"
BATCH = f"arn:aws:batch:{EAST}:{ACCOUNT}:job-definition/sample:1"
STACK = f"arn:aws:cloudformation:{EAST}:{ACCOUNT}:stack/sample/12345678-0000-4000-8000-867530912345"
INSTANCE = "i-00000000000000001"
TEMPLATE = "lt-00000000000000001"
ENV = [{"name": "KEY", "value": SECRET}, {"name": "MODE", "value": OTHER}]


def step(operation, body, *, region=EAST, http_status=200, **params):
    return (region, operation, params), http_status, body


def xml(op, content):
    return f"<{op}Response>{content}</{op}Response>"


def marker(resource, field, *, path=None, kind="AWS access key ID", length=None):
    location = {"resource": resource, "field": field}
    if path:
        location["path"] = path
    return {"kind": kind, "length": len(SECRET) if length is None else length, "location": location}


def snapshot(project, service, key, steps, regions=(EAST,), *, extra_private=()):
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    calls = []

    def reply(region, request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        if service in {"ec2", "cloudformation"}:
            params = {name: values[0] for name, values in parse_qs(request.body).items()}
            assert params.pop("Action") == operation
            del params["Version"]
        elif service == "lambda":
            params = {"path": request.url.split(".amazonaws.com", 1)[-1]}
        else:
            params = json.loads(request.body)
        calls.append((region, operation, params))
        expected, status, body = steps[len(calls) - 1]
        assert calls[-1] == expected
        encoded = body if isinstance(body, str) else json.dumps(body)
        return AWSResponse(request.url, status, {"x-amzn-requestid": OTHER}, Body(encoded.encode()))

    clients = {}
    for region in regions:
        client = clients[service, region] = session.client(
            service, region_name=region, config=Config(retries={"max_attempts": 0})
        )
        client.meta.events.register("before-send", partial(reply, region))
    owners = [collector for collector in default_collectors() if key in collector.produces]
    assert len(owners) == 1, key
    ctx = CollectionContext(FixedSession(clients), ACCOUNT, regions=regions)
    with RunLog(command="collect", args=[], directory=project / "test-logs"):
        result = take_snapshot(project, ctx, collectors=owners)
    assert calls == [expected for expected, _, _ in steps]
    root = project / "snapshots" / result.name
    assert verify_snapshot(root).ok
    view = current_snapshot(project)
    private = (SECRET, OTHER, CURSOR, ENCODED, *extra_private)
    for region in regions:
        text = read_evidence(project, view, EvidenceRequest(key=key, region=region))
        assert all(value not in text for value in private)
    for file in project.rglob("*"):
        if file.is_file():
            contents = file.read_bytes()
            if file.suffix == ".gz":
                contents = gzip.decompress(contents)
            assert all(value.encode() not in contents for value in private), file
    index = json.loads((root / "raw/index.json").read_text())
    raw = [json.loads(gzip.decompress((root / row["path"]).read_bytes())) for row in index]
    return view, raw


CASES = [
    (
        "lambda",
        "lambda/credential_markers",
        [
            step(
                "ListFunctions",
                {
                    "Functions": [
                        {"FunctionArn": LAMBDA, "Version": "$LATEST", "Description": OTHER}
                    ],
                    "NextMarker": CURSOR,
                },
                path="/2015-03-31/functions?FunctionVersion=ALL",
            ),
            step(
                "GetFunctionConfiguration",
                {
                    "FunctionArn": LAMBDA,
                    "Version": "$LATEST",
                    "Environment": {"Variables": {"KEY": SECRET, "MODE": OTHER}},
                },
                path=f"/2015-03-31/functions/{LAMBDA.replace(':', '%3A')}/configuration",
            ),
            step(
                "ListFunctions",
                {"Functions": []},
                path=f"/2015-03-31/functions?FunctionVersion=ALL&Marker={CURSOR}",
            ),
        ],
        [marker(LAMBDA, "KEY", path="Environment.Variables")],
    ),
    (
        "ec2",
        "ec2/instance_credential_markers",
        [
            step(
                "DescribeInstances",
                xml(
                    "DescribeInstances",
                    f"<reservationSet><item><instancesSet><item><instanceId>{INSTANCE}</instanceId></item></instancesSet></item></reservationSet><nextToken>{CURSOR}</nextToken>",
                ),
            ),
            step(
                "DescribeInstanceAttribute",
                xml(
                    "DescribeInstanceAttribute",
                    f"<instanceId>{INSTANCE}</instanceId><userData><value>{ENCODED}</value></userData>",
                ),
                InstanceId=INSTANCE,
                Attribute="userData",
            ),
            step(
                "DescribeInstances", xml("DescribeInstances", "<reservationSet/>"), NextToken=CURSOR
            ),
        ],
        [marker(INSTANCE, "UserData")],
    ),
    (
        "ec2",
        "ec2/template_credential_markers",
        [
            step(
                "DescribeLaunchTemplates",
                xml(
                    "DescribeLaunchTemplates",
                    f"<launchTemplates><item><launchTemplateId>{TEMPLATE}</launchTemplateId></item></launchTemplates>",
                ),
            ),
            step(
                "DescribeLaunchTemplateVersions",
                xml(
                    "DescribeLaunchTemplateVersions",
                    f"<launchTemplateVersionSet><item><versionNumber>1</versionNumber><launchTemplateData><userData>{ENCODED}</userData><description>{OTHER}</description></launchTemplateData></item></launchTemplateVersionSet><nextToken>{CURSOR}</nextToken>",
                ),
                LaunchTemplateId=TEMPLATE,
            ),
            step(
                "DescribeLaunchTemplateVersions",
                xml(
                    "DescribeLaunchTemplateVersions",
                    "<launchTemplateVersionSet><item><versionNumber>2</versionNumber><launchTemplateData/></item></launchTemplateVersionSet>",
                ),
                LaunchTemplateId=TEMPLATE,
                NextToken=CURSOR,
            ),
        ],
        [marker(f"{TEMPLATE}:1", "UserData")],
    ),
    (
        "ecs",
        "ecs/credential_markers",
        [
            step(
                "ListTaskDefinitions",
                {"taskDefinitionArns": [ECS], "nextToken": CURSOR},
                status="ACTIVE",
            ),
            step(
                "DescribeTaskDefinition",
                {
                    "taskDefinition": {
                        "taskDefinitionArn": ECS,
                        "containerDefinitions": [
                            {"name": OTHER, "environment": ENV, "command": [OTHER]}
                        ],
                    }
                },
                taskDefinition=ECS,
            ),
            step(
                "ListTaskDefinitions", {"taskDefinitionArns": []}, status="ACTIVE", nextToken=CURSOR
            ),
            step("ListTaskDefinitions", {"taskDefinitionArns": []}, status="INACTIVE"),
            step("ListTaskDefinitions", {"taskDefinitionArns": []}, status="DELETE_IN_PROGRESS"),
        ],
        [marker(ECS, "KEY", path="containerDefinitions[0].environment")],
    ),
    (
        "batch",
        "batch/credential_markers",
        [
            step(
                "DescribeJobDefinitions",
                {
                    "jobDefinitions": [
                        {
                            "jobDefinitionArn": BATCH,
                            "containerProperties": {"environment": ENV, "command": [OTHER]},
                        }
                    ],
                    "nextToken": CURSOR,
                },
                status="ACTIVE",
            ),
            step(
                "DescribeJobDefinitions", {"jobDefinitions": []}, status="ACTIVE", nextToken=CURSOR
            ),
            step("DescribeJobDefinitions", {"jobDefinitions": []}, status="INACTIVE"),
        ],
        [marker(BATCH, "KEY", path="containerProperties.environment")],
    ),
    (
        "codebuild",
        "codebuild/credential_markers",
        [
            step("ListProjects", {"projects": ["sample"], "nextToken": CURSOR}),
            step("ListProjects", {"projects": []}, nextToken=CURSOR),
            step(
                "BatchGetProjects",
                {
                    "projects": [
                        {
                            "name": "sample",
                            "description": OTHER,
                            "environment": {
                                "environmentVariables": [
                                    *(dict(row, type="PLAINTEXT") for row in ENV),
                                    {
                                        "name": "REFERENCE",
                                        "value": SECRET,
                                        "type": "SECRETS_MANAGER",
                                    },
                                ]
                            },
                        }
                    ]
                },
                names=["sample"],
            ),
        ],
        [marker("sample", "KEY", path="environment.environmentVariables")],
    ),
    (
        "cloudformation",
        "cloudformation/credential_markers",
        [
            step(
                "DescribeStacks",
                f"<DescribeStacksResponse><DescribeStacksResult><Stacks><member><StackId>{STACK}</StackId><Description>{OTHER}</Description><Parameters><member><ParameterKey>Token</ParameterKey><ParameterValue>{SECRET}</ParameterValue></member></Parameters></member></Stacks><NextToken>{CURSOR}</NextToken></DescribeStacksResult></DescribeStacksResponse>",
            ),
            step(
                "DescribeStacks",
                "<DescribeStacksResponse><DescribeStacksResult><Stacks/></DescribeStacksResult></DescribeStacksResponse>",
                NextToken=CURSOR,
            ),
        ],
        [marker(STACK, "Token", path="Parameters")],
    ),
    (
        "ssm",
        "ssm/credential_markers",
        [
            step(
                "DescribeParameters",
                {
                    "Parameters": [
                        {"Name": "/demo/list", "Type": "StringList", "Description": OTHER},
                        {"Name": "/demo/secure", "Type": "SecureString"},
                    ],
                    "NextToken": CURSOR,
                },
            ),
            step(
                "DescribeParameters",
                {"Parameters": [{"Name": "/demo/string", "Type": "String"}]},
                NextToken=CURSOR,
            ),
            step(
                "GetParameters",
                {
                    "Parameters": [
                        {"Name": "/demo/list", "Type": "StringList", "Value": f"demo,{SECRET}"},
                        {"Name": "/demo/string", "Type": "String", "Value": OTHER},
                    ]
                },
                Names=["/demo/list", "/demo/string"],
                WithDecryption=False,
            ),
        ],
        [marker("/demo/list", "Value")],
    ),
]


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize(("service", "key", "steps", "expected"), CASES)
def test_only_markers_reach_snapshot_logs_and_model(
    tmp_path, caplog, service, key, steps, expected, language
):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    with caplog.at_level("DEBUG"):
        view, raw = snapshot(directory, service, key, steps)
    model_text = call_server_tool(
        build_server(project.slug, base=tmp_path), "read_evidence", key=key, region=EAST
    )
    assert "AWS access key ID" in model_text and f"/{key}@{EAST}]]" in model_text
    assert all(value not in model_text for value in (SECRET, OTHER, CURSOR, ENCODED))
    entry, _ = view[key, EAST]
    assert entry.status.value == "collected"
    assert list(entry.data) == expected
    assert [(row["region"], row["operation"]) for row in raw] == [
        request[:2] for request, _, _ in steps
    ]
    assert all(row["params"] == {} and row["response_metadata"] == {} for row in raw)
    assert [m for row in raw for m in row["response"]["markers"]] == expected
    assert all(value not in caplog.text for value in (SECRET, OTHER, CURSOR, ENCODED))

    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=1)
    script = call_server_tool(server, "phase_start", phase_id=7)
    first = call_server_tool(server, "phase_facts", detail=True, item_id="7.7")
    details = call_server_tool(server, "phase_facts", detail=True, item_id="7.7", page=2)
    assert (
        "Resumen: 1 marcador coincide" if language == "es" else "Summary: 1 marker matches"
    ) in first
    label = "ID de clave de acceso de AWS" if language == "es" else "AWS access key ID"
    assert label in details and f"/{key}@{EAST}]]" in details
    stored = (directory / "logbook.jsonl").read_text()
    for private in (SECRET, SECRET[4:], OTHER, CURSOR, ENCODED):
        assert all(
            private not in output for output in (first, details, script, stored, caplog.text)
        )
    assert expected[0]["location"]["resource"] in details


@pytest.mark.parametrize(
    "mode",
    [
        "denied",
        "invalid-page",
        "repeated-cursor",
        "wrong-type",
        "missing-value",
        "non-text-value",
        "missing-name",
        "invalid-name",
    ],
)
def test_ssm_incomplete_is_never_clean_and_does_not_invalidate_other_region(tmp_path, caplog, mode):
    key = "ssm/credential_markers"
    first = {"Parameters": [{"Name": "/demo/string", "Type": "String"}], "NextToken": CURSOR}
    steps = [step("DescribeParameters", first)]
    if mode == "invalid-page":
        steps.append(
            step(
                "DescribeParameters",
                {"Parameters": [{"Name": "/wrong", "Type": False}]},
                NextToken=CURSOR,
            )
        )
    elif mode == "repeated-cursor":
        steps.append(
            step("DescribeParameters", {"Parameters": [], "NextToken": CURSOR}, NextToken=CURSOR)
        )
    else:
        steps.append(step("DescribeParameters", {"Parameters": []}, NextToken=CURSOR))
        params = {"Names": ["/demo/string"], "WithDecryption": False}
        if mode == "denied":
            steps.append(
                step(
                    "GetParameters",
                    {"__type": "AccessDeniedException", "message": SECRET},
                    http_status=403,
                    **params,
                )
            )
        else:
            row = {"Name": "/demo/string", "Type": "String", "Value": SECRET}
            if mode == "wrong-type":
                row["Type"] = "SecureString"
            elif mode == "missing-value":
                row.pop("Value")
            elif mode == "non-text-value":
                row["Value"] = [SECRET]
            elif mode == "missing-name":
                row.pop("Name")
            if mode == "invalid-name":
                body = {"Parameters": [], "InvalidParameters": ["/demo/string"]}
            else:
                body = {"Parameters": [row]}
            steps.append(step("GetParameters", body, **params))
    steps.append(
        step(
            "DescribeParameters",
            {"Parameters": [{"Name": "/demo/secure", "Type": "SecureString"}]},
            region=WEST,
        )
    )
    with caplog.at_level("DEBUG"):
        view, raw = snapshot(tmp_path, "ssm", key, steps, regions=(EAST, WEST))
    bad = view[key, EAST][0]
    assert bad.status.value in {"error", "access_denied"}
    assert bad.data is None
    assert raw[-2]["status"] == "error"
    assert raw[-2]["response"] is None
    assert view[key, WEST][0].status.value == "collected"
    assert view[key, WEST][0].data == ()
    assert SECRET not in caplog.text and OTHER not in caplog.text


@pytest.mark.parametrize("language", ["en", "es"])
def test_old_snapshot_loads_without_marker_evidence(tmp_path, language):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, ())
    assert current_snapshot(directory) == {}
    result = call_server_tool(
        build_server(project.slug, base=tmp_path),
        "read_evidence",
        key="ssm/credential_markers",
        region=EAST,
    )
    assert "Unknown evidence key" in result and '"status":"collected"' not in result


def test_ssm_uses_ten_name_batches_never_passes_secure_names_and_discards_failed_region(tmp_path):
    names = [f"/demo/test{i:02}" for i in range(11)]
    steps = [
        step(
            "DescribeParameters",
            {
                "Parameters": [
                    *({"Name": name, "Type": "String"} for name in names),
                    {"Name": "/demo/secure", "Type": "SecureString"},
                ]
            },
        ),
        step(
            "GetParameters",
            {
                "Parameters": [
                    {"Name": name, "Type": "String", "Value": SECRET} for name in names[:10]
                ]
            },
            Names=names[:10],
            WithDecryption=False,
        ),
        step(
            "GetParameters",
            {"InvalidParameters": names[10:], "Parameters": []},
            Names=names[10:],
            WithDecryption=False,
        ),
    ]
    key = "ssm/credential_markers"
    view, raw = snapshot(tmp_path, "ssm", key, steps)
    assert view[key, EAST][0].status.value == "error"
    assert view[key, EAST][0].data is None
    assert len(raw[1]["response"]["markers"]) == 10
    assert raw[2]["response"] is None


@pytest.mark.parametrize("name", ["/aws/reference/secretsmanager/demo", "/demo:latest"])
def test_ssm_does_not_dispatch_reserved_or_qualified_metadata_names(tmp_path, name):
    key = "ssm/credential_markers"
    steps = [step("DescribeParameters", {"Parameters": [{"Name": name, "Type": "String"}]})]
    view, raw = snapshot(tmp_path, "ssm", key, steps)
    assert view[key, EAST][0].status.value == "error"
    assert raw[0]["response"] is None


def test_detector_reuses_model_shapes_and_adds_configuration_heuristics(tmp_path, caplog):
    github = "ghp_" + "EXAMPLE000000000000000000000000000000"
    pem = "-----BEGIN PRIVATE KEY-----\nSYNTHETIC-DEMO\n-----END PRIVATE KEY-----"  # gitleaks:allow
    db = "db://sample:fake-db-password@example.invalid/database"
    random = "Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb"
    password = "fake_short_pass"
    values = {
        "VCS": github,
        "PEM": pem,
        "DATABASE_URL": db,
        "RANDOM": random,
        "APP_PASSWORD": password,
        SECRET: SECRET,
        "MODE": "off",
    }
    service, key, fixture, _ = CASES[0]
    steps = [
        fixture[0],
        step(
            "GetFunctionConfiguration",
            {"FunctionArn": LAMBDA, "Version": "$LATEST", "Environment": {"Variables": values}},
            **fixture[1][0][2],
        ),
        fixture[2],
    ]
    private = (github, "SYNTHETIC-DEMO", "fake-db-password", random, password)
    with caplog.at_level("DEBUG"):
        view, raw = snapshot(tmp_path, service, key, steps, extra_private=private)
    path = "Environment.Variables"
    concealed = {
        "kind": "AWS access key ID",
        "length": len(SECRET),
        "location": {"resource": LAMBDA, "path": path, "field_index": 5},
    }
    assert (
        list(view[key, EAST][0].data)
        == raw[1]["response"]["markers"]
        == [
            marker(LAMBDA, "VCS", path=path, kind="GitHub token", length=len(github)),
            marker(LAMBDA, "PEM", path=path, kind="PEM private key", length=len(pem)),
            marker(
                LAMBDA,
                "DATABASE_URL",
                path=path,
                kind="URL userinfo",
                length=len("sample:fake-db-password"),
            ),
            marker(LAMBDA, "RANDOM", path=path, kind="high-randomness string", length=len(random)),
            marker(
                LAMBDA,
                "APP_PASSWORD",
                path=path,
                kind="credential-like field",
                length=len(password),
            ),
            concealed,
        ]
    )
    assert all(value not in caplog.text for value in private)


def test_identifiers_and_credentials_in_the_same_configuration(tmp_path, caplog):
    arn = f"arn:aws:secretsmanager:{EAST}:{ACCOUNT}:secret:synthetic-session-signing-reference"
    queue = f"https://sqs.{EAST}.amazonaws.com/{ACCOUNT}/synthetic-queue-name-matches-2026"
    bucket = "synthetic-ab12cdef-9038-b45d-ea16-0098fedc7654"
    jwt = "eyJhbGciOiJIUzI1NiJ9.syntheticPayload.syntheticSignature"
    pem_header = "-----BEGIN OPENSSH PRIVATE KEY-----"
    db_password = "synthetic-db-password"
    password = "Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb"  # gitleaks:allow
    api_key = "a0f9064a32710ef849d23b78c5c6e10a8f4bd513"  # gitleaks:allow
    values = {
        "SECRET_ARN": arn,
        "TOKEN": queue,
        "S3_BUCKET_NAME": bucket,
        "NETWORK_TOKEN": "vpc-0123456789abcdef0",  # gitleaks:allow
        "AWS_KEY": SECRET,
        "JWT": jwt,
        "PEM_HEADER": pem_header,
        "DATABASE_URL": f"postgres://example:{db_password}@example.invalid/db",
        "PASSWORD": password,
        "API_KEY": api_key,
        "REFERENCE_WITH_KEY": f"arn:aws:s3:::{SECRET}",
        "URL_WITH_TOKEN": f"https://example.invalid/path?token={jwt}",
    }
    service, key, fixture, _ = CASES[0]
    steps = [
        fixture[0],
        step(
            "GetFunctionConfiguration",
            {"FunctionArn": LAMBDA, "Version": "$LATEST", "Environment": {"Variables": values}},
            **fixture[1][0][2],
        ),
        fixture[2],
    ]
    private = (arn, queue, bucket, jwt, pem_header, db_password, password, api_key)
    with caplog.at_level("DEBUG"):
        view, raw = snapshot(tmp_path, service, key, steps, extra_private=private)
    assert all(value not in caplog.text for value in private)
    path = "Environment.Variables"
    entry = view[key, EAST][0]
    assert entry.status.value == "collected"
    assert (
        list(entry.data)
        == raw[1]["response"]["markers"]
        == [
            {
                "kind": "high-randomness string",
                "length": len(queue.split(".amazonaws.", 1)[1]),
                "location": {"field": "TOKEN", "path": path},
            },
            marker(LAMBDA, "AWS_KEY", path=path),
            marker(LAMBDA, "JWT", path=path, kind="JWT", length=len(jwt)),
            marker(LAMBDA, "PEM_HEADER", path=path, kind="PEM private key", length=len(pem_header)),
            marker(
                LAMBDA,
                "DATABASE_URL",
                path=path,
                kind="URL userinfo",
                length=len(f"example:{db_password}"),
            ),
            marker(
                LAMBDA, "PASSWORD", path=path, kind="high-randomness string", length=len(password)
            ),
            marker(LAMBDA, "API_KEY", path=path, kind="credential-like field", length=len(api_key)),
            marker(LAMBDA, "REFERENCE_WITH_KEY", path=path),
            marker(LAMBDA, "URL_WITH_TOKEN", path=path, kind="secret field", length=len(jwt)),
        ]
    )


@pytest.mark.parametrize("fixture_index", [1, 2], ids=["instance", "template-versions"])
@pytest.mark.parametrize("with_credential", [False, True])
def test_boot_metadata_token_is_a_reference_not_a_credential(
    tmp_path, fixture_index, with_credential
):
    script = (
        '#!/bin/sh\nTOKEN=$(curl -fsS -X PUT "http://169.254.169.254/latest/api/token" '
        '-H "X-aws-ec2-metadata-token-ttl-seconds: 21600")\n'
        'curl -fsS -H "X-aws-ec2-metadata-token: $TOKEN" '
        "http://169.254.169.254/latest/meta-data/instance-id\n"
        'KEY=${VAR}\nX=$OTHER\nAPI_KEY="${VAR}"\nPASSWORD=$OTHER\n'
        'SESSION_TOKEN="$(refresh_token)"\n'
    )
    if with_credential:
        script += f"export KEY={SECRET}\n"
    encoded = base64.b64encode(script.encode()).decode()
    service, key, fixture, expected = CASES[fixture_index]
    steps = [fixture[0], (fixture[1][0], 200, fixture[1][2].replace(ENCODED, encoded)), fixture[2]]
    view, raw = snapshot(tmp_path, service, key, steps, extra_private=(encoded,))
    entry = view[key, EAST][0]
    assert entry.status.value == "collected"
    assert (
        list(entry.data) == raw[1]["response"]["markers"] == (expected if with_credential else [])
    )


@pytest.mark.parametrize("fixture_index", [1, 2], ids=["instance", "template-versions"])
@pytest.mark.parametrize("reference", ["$TOKEN", "${TOKEN}"])
def test_full_imdsv2_boot_script_only_references_metadata_token(tmp_path, fixture_index, reference):
    script = (
        '#!/bin/sh\nTOKEN=$(curl -fsS -X PUT "http://169.254.169.254/latest/api/token" '
        '-H "X-aws-ec2-metadata-token-ttl-seconds: 21600")\n'
        f'INSTANCE_ID=$(curl -fsS -H "X-aws-ec2-metadata-token: {reference}" '
        '"http://169.254.169.254/latest/meta-data/instance-id")\n'
        f'API_KEY="{reference}"\nPASSWORD={reference}\n'
    )
    encoded = base64.b64encode(script.encode()).decode()
    service, key, fixture, _ = CASES[fixture_index]
    steps = [fixture[0], (fixture[1][0], 200, fixture[1][2].replace(ENCODED, encoded)), fixture[2]]
    view, raw = snapshot(tmp_path, service, key, steps, extra_private=(encoded,))
    entry = view[key, EAST][0]
    assert entry.status.value == "collected"
    assert list(entry.data) == raw[1]["response"]["markers"] == []


@pytest.mark.parametrize("quote", ["", "'", '"'])
def test_identifier_named_lambda_variables_still_report_credential_values(tmp_path, quote):
    deployment = "867530912345-eu-west-2"
    files = f"prjxyz-blkfm-{deployment}"
    knowledge = f"prjxyz-kbfgnhvqz-{deployment}"
    assert (len(files), len(knowledge)) == (35, 39)
    service, key, fixture, _ = CASES[0]
    identifier_suffixes = (
        "BUCKET",
        "BUCKET_NAME",
        "ARN",
        "URL",
        "URI",
        "ENDPOINT",
        "QUEUE",
        "TOPIC",
        "REGION",
        "ID",
    )
    base64_blob = "aB9/zD7+eF2/G4h5+iJ6/kL8+Mn0/Op9+Qr2/St3+Uv4/Wx5=="
    userinfo = "example:synthetic-url-password"
    variables = {
        "USER_FILES_BUCKET": f"{quote}{files}{quote}",
        "KNOWLEDGE_BUCKET": f"{quote}{knowledge}{quote}",
        **{f"SYNTHETIC_{suffix}": f"{quote}{files}{quote}" for suffix in identifier_suffixes},
        "SERVICE_ARN": f"arn:aws:s3:::{knowledge}",
        "SERVICE_URL": f"https://sqs.{EAST}.amazonaws.com/{ACCOUNT}/{files}",
        "PRIVATE_URL": f"https://{userinfo}@example.invalid/path",
        "PRIVATE_BUCKET": base64_blob,
        "PRIVATE_ID": SECRET,
        "SIGNING_KEY": files,
    }
    steps = [
        fixture[0],
        step(
            "GetFunctionConfiguration",
            {"FunctionArn": LAMBDA, "Version": "$LATEST", "Environment": {"Variables": variables}},
            **fixture[1][0][2],
        ),
        fixture[2],
    ]
    view, raw = snapshot(
        tmp_path, service, key, steps, extra_private=(files, knowledge, base64_blob, userinfo)
    )
    path = "Environment.Variables"
    entry = view[key, EAST][0]
    assert entry.status.value == "collected"
    assert (
        list(entry.data)
        == raw[1]["response"]["markers"]
        == [
            *[
                marker(
                    LAMBDA,
                    f"SYNTHETIC_{suffix}",
                    path=path,
                    kind="high-randomness string",
                    length=len(files),
                )
                for suffix in identifier_suffixes
                if suffix not in {"BUCKET", "BUCKET_NAME"}
            ],
            marker(LAMBDA, "PRIVATE_URL", path=path, kind="URL userinfo", length=len(userinfo)),
            marker(
                LAMBDA,
                "PRIVATE_BUCKET",
                path=path,
                kind="high-randomness string",
                length=len(base64_blob),
            ),
            marker(LAMBDA, "PRIVATE_ID", path=path),
            marker(
                LAMBDA, "SIGNING_KEY", path=path, kind="high-randomness string", length=len(files)
            ),
        ]
    )


@pytest.mark.parametrize("mode", ["gzip", "mime", "binary"])
def test_boot_payload_is_decoded_or_recorded_as_unreadable(tmp_path, mode):
    data = SECRET.encode()
    if mode == "gzip":
        data = gzip.compress(data)
    elif mode == "mime":
        data = (
            b"MIME-Version: 1.0\r\nContent-Type: text/x-shellscript\r\n"
            b"Content-Transfer-Encoding: base64\r\n\r\n" + base64.b64encode(data)
        )
    else:
        data = b"\x00\xff" + data
    encoded = base64.b64encode(data).decode()
    service, key, fixture, _ = CASES[1]
    steps = [
        fixture[0],
        step(
            "DescribeInstanceAttribute", fixture[1][2].replace(ENCODED, encoded), **fixture[1][0][2]
        ),
    ]
    if mode != "binary":
        steps.append(fixture[2])
    view, raw = snapshot(tmp_path, service, key, steps, extra_private=(encoded,))
    entry = view[key, EAST][0]
    if mode == "binary":
        assert entry.status.value == "error" and entry.data is None
        assert raw[-1]["response"] is None
    else:
        assert entry.status.value == "collected"
        assert list(entry.data) == [
            marker(INSTANCE, "UserData", path="mime[0]" if mode == "mime" else None)
        ]


def test_masked_cloudformation_parameter_invalidates_region_after_a_readable_page(tmp_path):
    service, key, fixture, _ = CASES[6]
    masked = (
        fixture[0][2]
        .replace(SECRET, "****")
        .replace(STACK, f"{STACK}-other")
        .replace(f"<NextToken>{CURSOR}</NextToken>", "")
    )
    steps = [fixture[0], step("DescribeStacks", masked, NextToken=CURSOR)]
    view, raw = snapshot(tmp_path, service, key, steps)
    assert view[key, EAST][0].status.value == "error"
    assert view[key, EAST][0].data is None
    assert raw[0]["response"]["markers"] and raw[1]["response"] is None


def test_credential_fragment_is_not_persisted_in_variable_or_resource_name(tmp_path, caplog):
    fragment = SECRET[-8:]
    service, key, fixture, _ = CASES[0]
    steps = [
        fixture[0],
        step(
            "GetFunctionConfiguration",
            {
                "FunctionArn": LAMBDA,
                "Version": "$LATEST",
                "Environment": {"Variables": {fragment: SECRET, SECRET[-7:]: SECRET}},
            },
            **fixture[1][0][2],
        ),
        fixture[2],
    ]
    with caplog.at_level("DEBUG"):
        view, raw = snapshot(tmp_path / "lambda", service, key, steps, extra_private=(fragment,))
        assert (
            view[key, EAST][0].model_dump()["data"]
            == raw[1]["response"]["markers"]
            == [
                {
                    "kind": "AWS access key ID",
                    "length": len(SECRET),
                    "location": {
                        "resource": LAMBDA,
                        "path": "Environment.Variables",
                        "field_index": 0,
                    },
                },
                marker(LAMBDA, SECRET[-7:], path="Environment.Variables"),
            ]
        )
        name = f"/demo/{fragment}"
        key = "ssm/credential_markers"
        steps = [
            step("DescribeParameters", {"Parameters": [{"Name": name, "Type": "String"}]}),
            step(
                "GetParameters",
                {"Parameters": [{"Name": name, "Type": "String", "Value": SECRET}]},
                Names=[name],
                WithDecryption=False,
            ),
        ]
        view, raw = snapshot(tmp_path / "ssm", "ssm", key, steps, extra_private=(fragment,))
    assert (
        view[key, EAST][0].model_dump()["data"]
        == raw[1]["response"]["markers"]
        == [
            {"kind": "AWS access key ID", "length": len(SECRET), "location": {"field": "Value"}},
        ]
    )
    assert fragment not in caplog.text


@pytest.mark.parametrize("include_readable", [True, False])
def test_ssm_skips_reserved_prefixes_and_keeps_region_explicitly_partial(
    tmp_path, include_readable
):
    key = "ssm/credential_markers"
    names = ("/aws-prod/db", "/SSM-agent/demo", "/aws/service/demo")
    readable = [{"Name": "/demo/plain", "Type": "String"}] if include_readable else []
    steps = [
        step(
            "DescribeParameters",
            {
                "Parameters": [
                    *({"Name": name, "Type": "String"} for name in names),
                    *readable,
                ]
            },
        ),
    ]
    if readable:
        steps.append(
            step(
                "GetParameters",
                {"Parameters": [dict(readable[0], Value=SECRET)]},
                Names=["/demo/plain"],
                WithDecryption=False,
            )
        )
    view, raw = snapshot(tmp_path, "ssm", key, steps, extra_private=names)
    limits = {"reserved_parameter_names": 3}
    entry = view[key, EAST][0]
    assert entry.status.value == "collected"
    assert entry.model_dump()["data"] == {
        "coverage": "partial",
        "limits": limits,
        "markers": [marker("/demo/plain", "Value")] if include_readable else [],
    }
    assert raw[0]["response"] == {"coverage": "partial", "limits": limits, "markers": []}


@pytest.mark.parametrize("service_index", [0, 1], ids=["lambda", "gzip-boot"])
def test_oversized_value_is_unscanned_and_other_values_stay_available(tmp_path, service_index):
    service, key, fixture, _ = CASES[service_index]
    big = "a+" * 8250 + SECRET
    if service_index == 0:
        oversized = step(
            "GetFunctionConfiguration",
            {
                "FunctionArn": LAMBDA,
                "Version": "$LATEST",
                "Environment": {"Variables": {"LONG": big, "KEY": SECRET}},
            },
            **fixture[1][0][2],
        )
        found = [marker(LAMBDA, "KEY", path="Environment.Variables")]
    else:
        encoded = base64.b64encode(gzip.compress(big.encode())).decode()
        oversized = step(
            "DescribeInstanceAttribute", fixture[1][2].replace(ENCODED, encoded), **fixture[1][0][2]
        )
        found = []
    view, raw = snapshot(tmp_path, service, key, [fixture[0], oversized, fixture[2]])
    entry = view[key, EAST][0]
    assert entry.status.value == "collected"
    assert (
        entry.model_dump()["data"]
        == raw[1]["response"]
        == {
            "coverage": "partial",
            "limits": {"oversized_values": 1},
            "markers": found,
        }
    )


def test_unsafe_cloud_init_references_are_only_saved_as_markers(tmp_path, caplog):
    literals = ("fakeBootPassword", "fakeHeaderValue", "fakePrintedApiKey")
    script = (
        "#cloud-config\nwrite_files:\n  - path: /tmp/synthetic-demo\n    content: |\n"
        f"      DB_PASSWORD=$(echo {literals[0]})\n"
        f'      TOKEN=$(curl -H "X-aws-ec2-metadata-token: {literals[1]}" '
        "http://169.254.169.254/latest/meta-data/instance-id)\n"
        f'      export API_KEY="$(printf %s {literals[2]})"\n'
        "      PASSWORD=${mixedCaseBootReference}\n"
    )
    encoded = base64.b64encode(script.encode()).decode()
    service, key, fixture, _ = CASES[1]
    steps = [fixture[0], (fixture[1][0], 200, fixture[1][2].replace(ENCODED, encoded)), fixture[2]]
    with caplog.at_level("DEBUG"):
        view, raw = snapshot(tmp_path, service, key, steps, extra_private=(*literals, encoded))
    entry = view[key, EAST][0]
    assert entry.status.value == "collected"
    assert list(entry.data) == raw[1]["response"]["markers"]
    assert len(entry.data) == len(literals)
    assert all(set(row) == {"kind", "length", "location"} for row in entry.data)
    assert all(value not in caplog.text for value in literals)


def test_lambda_keeps_dollar_literals_and_webhooks_private(tmp_path, caplog):
    dollars = "${uperS3cretPw}"
    token = "Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb"  # gitleaks:allow
    webhook = f"https://hooks.slack.com/services/T0AAAAAAA/B0BBBBBBB/{token}"
    values = {
        "PASSWORD": dollars,
        "WEBHOOK_URL": webhook,
        "API_ENDPOINT": "https://example.invalid/v1",
    }
    service, key, fixture, _ = CASES[0]
    steps = [
        fixture[0],
        step(
            "GetFunctionConfiguration",
            {"FunctionArn": LAMBDA, "Version": "$LATEST", "Environment": {"Variables": values}},
            **fixture[1][0][2],
        ),
        fixture[2],
    ]
    with caplog.at_level("DEBUG"):
        view, raw = snapshot(tmp_path, service, key, steps, extra_private=(dollars, token))
    entry = view[key, EAST][0]
    assert entry.status.value == "collected"
    assert list(entry.data) == raw[1]["response"]["markers"]
    assert [row["location"]["field"] for row in entry.data] == ["PASSWORD", "WEBHOOK_URL"]
    assert all(set(row) == {"kind", "length", "location"} for row in entry.data)
    assert dollars not in caplog.text and token not in caplog.text


@pytest.mark.parametrize("source", ["ecs", "ssm"])
def test_plain_value_sources_do_not_expand_mixed_case_shell_variables(tmp_path, source):
    value = "$XGvOoNZYW2mZp0"
    if source == "ecs":
        _, key, fixture, _ = CASES[3]
        steps = list(fixture)
        response_index = 1
        steps[response_index] = step(
            "DescribeTaskDefinition",
            {
                "taskDefinition": {
                    "taskDefinitionArn": ECS,
                    "containerDefinitions": [
                        {
                            "name": "sample",
                            "environment": [{"name": "DB_PASSWORD", "value": value}],
                        }
                    ],
                }
            },
            taskDefinition=ECS,
        )
        expected = marker(
            ECS,
            "DB_PASSWORD",
            path="containerDefinitions[0].environment",
            kind="credential-like field",
            length=len(value),
        )
    else:
        _, key, _, _ = CASES[7]
        name = "/demo/DB_PASSWORD"
        steps = [
            step("DescribeParameters", {"Parameters": [{"Name": name, "Type": "String"}]}),
            step(
                "GetParameters",
                {"Parameters": [{"Name": name, "Type": "String", "Value": value}]},
                Names=[name],
                WithDecryption=False,
            ),
        ]
        response_index = 1
        expected = marker(name, "Value", kind="credential-like field", length=len(value))
    view, raw = snapshot(tmp_path, source, key, steps, extra_private=(value,))
    assert list(view[key, EAST][0].data) == raw[response_index]["response"]["markers"] == [expected]


def _denied_body(service, code):
    if service in {"ec2", "cloudformation"}:
        return (
            f"<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code>"
            f"<Message>{OTHER}</Message></Error><RequestId>{CURSOR}</RequestId></ErrorResponse>"
        )
    return {"__type": code, "message": OTHER}


@pytest.mark.parametrize("index", range(len(CASES)))
@pytest.mark.parametrize(
    ("code", "status", "http_status"),
    [("AccessDenied", "access_denied", 403), ("InternalFailure", "error", 500)],
)
def test_failed_source_read_keeps_aws_code_and_never_message_text(
    tmp_path, index, code, status, http_status
):
    service, key, fixture, _ = CASES[index]
    expected, _, _ = fixture[0]
    steps = [(expected, http_status, _denied_body(service, code))]
    view, _ = snapshot(tmp_path, service, key, steps)
    entry = view[key, EAST][0]
    assert entry.status.value == status
    assert entry.data is None
    assert entry.error_code == code
    assert entry.error_message == code
