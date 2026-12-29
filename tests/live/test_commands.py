import shlex
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from drystone.live import AwsCommandError, classify, output_path, parse_aws_command
from drystone.live.approval import approval_command


def test_approval_command_shows_the_exact_arguments():
    argv = ("aws", "ec2", "describe-instances", "--query", "Reservations[*].Instances[*]")
    preview = approval_command(argv)
    assert preview == "aws ec2 describe-instances --query 'Reservations[*].Instances[*]'"
    assert tuple(shlex.split(preview)) == argv


@pytest.mark.parametrize(
    "text, expected",
    [
        ("aws s3 ls", ("aws", "s3", "ls")),
        (
            "aws ec2 describe-instances --region us-east-1",
            ("aws", "ec2", "describe-instances", "--region", "us-east-1"),
        ),
        (
            "aws dynamodb scan --table-name example --query Items",
            ("aws", "dynamodb", "scan", "--table-name", "example", "--query", "Items"),
        ),
    ],
)
def test_parse_accepts_safe_aws_argv(text, expected):
    assert parse_aws_command(text) == expected


@pytest.mark.parametrize(
    "operation",
    [
        "set region us-east-1",
        "get region",
        "list",
        "sso",
        "import --csv credentials.csv",
        "export-credentials --format process",
        "add-model --service-model model.json",
        "remove-model --service-model custom",
    ],
)
def test_parser_refuses_all_configure_subcommands(operation):
    with pytest.raises(AwsCommandError, match="acts on this computer"):
        parse_aws_command(f"aws configure {operation}")


def test_parser_refuses_eks_update_kubeconfig():
    with pytest.raises(AwsCommandError, match="acts on this computer"):
        parse_aws_command("aws eks update-kubeconfig --name production")


def test_parser_refuses_codeartifact_login():
    with pytest.raises(AwsCommandError, match="acts on this computer"):
        parse_aws_command(
            "aws codeartifact login --tool pip --domain example --repository packages"
        )


@pytest.mark.parametrize(
    "operation, arguments",
    [
        ("ssh", "--cluster-id j-123"),
        ("socks", "--cluster-id j-123"),
        ("get", "--src /tmp/input --dest hdfs:///tmp/input"),
        ("put", "--src /tmp/input --dest hdfs:///tmp/input"),
    ],
)
def test_parser_refuses_emr_local_operations(operation, arguments):
    with pytest.raises(AwsCommandError, match="acts on this computer"):
        parse_aws_command(f"aws emr {operation} {arguments}")


@pytest.mark.parametrize("operation", ["package", "deploy"])
def test_parser_refuses_cloudformation_local_operations(operation):
    with pytest.raises(AwsCommandError, match="acts on this computer"):
        parse_aws_command(f"aws cloudformation {operation} --template-file template.yaml")


@pytest.mark.parametrize("operation", ["push", "install"])
def test_parser_refuses_deploy_local_operations(operation):
    with pytest.raises(AwsCommandError, match="acts on this computer"):
        parse_aws_command(f"aws deploy {operation} --application-name sample")


@pytest.mark.parametrize("arguments", ["list", "show --event-id event-123"])
def test_parser_refuses_aws_history(arguments):
    with pytest.raises(AwsCommandError, match="acts on this computer"):
        parse_aws_command(f"aws history {arguments}")


def test_parser_refuses_sso_login():
    with pytest.raises(AwsCommandError, match="acts on this computer"):
        parse_aws_command("aws sso login --sso-session company")


def test_finding_11_refuses_sso_logout():
    with pytest.raises(AwsCommandError, match="acts on this computer"):
        parse_aws_command("aws sso logout")


def test_parser_refuses_top_level_aws_login():
    with pytest.raises(AwsCommandError, match="acts on this computer"):
        parse_aws_command("aws login")


@pytest.mark.parametrize(
    "command",
    [
        "aws gamelift upload-build --name n --build-version 1 --build-root ~",
        "aws ssm start-session --target i-123",
        "aws ecs execute-command --cluster c --task t --interactive --command sh",
        "aws opsworks register --infrastructure-class ec2 --stack-id s --local",
    ],
)
def test_parser_refuses_reviewed_local_machine_commands(command):
    with pytest.raises(AwsCommandError, match="acts on this computer"):
        parse_aws_command(command)


@pytest.mark.parametrize(
    "command",
    [
        "aws ec2-instance-connect ssh --instance-id i-123",
        "aws ec2-instance-connect open-tunnel --instance-id i-123",
        "aws gamelift get-game-session-log --game-session-id session --save-as log.zip",
        "aws ecs deploy --cluster c --service s",
        "aws ssm resume-session --session-id session",
        "aws eks get-token --cluster-name c",
        "aws ecr get-login",
        "aws rds generate-db-auth-token --hostname db --port 5432 --username audit",
        "aws dsql generate-db-connect-auth-token --hostname db --region us-east-1",
        "aws dsql generate-db-connect-admin-auth-token --hostname db --region us-east-1",
    ],
)
def test_parser_refuses_additional_cli_customizations(command):
    with pytest.raises(AwsCommandError, match="acts on this computer"):
        parse_aws_command(command)


def test_parser_allows_path_prefixes():
    assert parse_aws_command("aws s3 presign s3://bucket/key") == (
        "aws",
        "s3",
        "presign",
        "s3://bucket/key",
    )
    assert parse_aws_command("aws iam list-roles --path-prefix /service-role/") == (
        "aws",
        "iam",
        "list-roles",
        "--path-prefix",
        "/service-role/",
    )


@pytest.mark.parametrize(
    "option",
    [
        "--profile prod",
        "--profile=prod",
        "--output text",
        "--output=text",
        "--endpoint-url https://other",
        "--endpoint-url=https://other",
    ],
)
def test_parse_refuses_overriding_options(option):
    with pytest.raises(AwsCommandError):
        parse_aws_command(f"aws s3 ls {option}")


_FORBIDDEN_PREFIXES = tuple(
    sorted(
        {
            option[:length]
            for option in ("--profile", "--output", "--endpoint-url")
            for length in range(3, len(option) + 1)
        }
    )
)


@given(prefix=st.sampled_from(_FORBIDDEN_PREFIXES), equals_form=st.booleans())
def test_parser_property_refuses_every_forbidden_option_prefix(prefix, equals_form):
    option = f"{prefix}=value" if equals_form else f"{prefix} value"
    with pytest.raises(AwsCommandError):
        parse_aws_command(f"aws s3 ls {option}")


@pytest.mark.parametrize("option", ["--page-size 50", "--outfile report.json"])
def test_parser_allows_longer_distinct_option_names(option):
    assert parse_aws_command(f"aws s3 ls {option}")[-2:] == tuple(option.split())


@pytest.mark.parametrize(
    "argument",
    [
        "https://example.test/request",
        "HTTP://example.test/request",
        "--body=https://example.test/request",
        "--body=http://example.test/request",
        "--body HTTP://example.test/request",
    ],
)
def test_finding_3_refuses_url_parameters(argument):
    with pytest.raises(AwsCommandError, match="URL"):
        parse_aws_command(f"aws ec2 describe-instances {argument}")


def test_finding_3_allows_non_url_values():
    assert parse_aws_command("aws ec2 describe-instances --filters Name=tag:site,Values=https-site")


@pytest.mark.parametrize("uri", ["file://secret", "fileb://secret"])
def test_parse_refuses_local_file_uris(uri):
    with pytest.raises(AwsCommandError):
        parse_aws_command(f"aws s3 cp {uri} s3://bucket/key")


@pytest.mark.parametrize(
    "text",
    [
        "aws",
        "aws s3",
        "echo aws s3 ls",
        "aws --version unsupported",
        "aws s3 --help",
        "aws s3 ls\x00",
        "aws s3 ls\x1b",
    ],
)
def test_parse_refuses_incomplete_wrong_or_control_input(text):
    with pytest.raises(AwsCommandError):
        parse_aws_command(text)


@given(
    st.lists(
        st.sampled_from(
            [
                "--profile",
                "--output",
                "--endpoint-url",
                "file://x",
                "fileb://x",
                "--region",
                "us-east-1",
            ]
        ),
        min_size=0,
        max_size=12,
    )
)
def test_parser_never_allows_forbidden_values(arguments):
    text = " ".join(["aws", "s3", "ls", *arguments])
    try:
        argv = parse_aws_command(text)
    except AwsCommandError:
        return
    assert not any(
        arg in {"--profile", "--output", "--endpoint-url"} or "file://" in arg or "fileb://" in arg
        for arg in argv
    )


@pytest.mark.parametrize(
    "command",
    [
        "aws ec2 describe-instances /tmp/escape",
        "aws ec2 describe-instances --region us-east-1 ../escape",
        "aws iam list-roles --quiet ~/escape",
        "aws s3 ls --quiet /tmp/escape",
        "aws s3api list-buckets --query Buckets ~/escape",
    ],
)
def test_finding_4_refuses_positional_local_paths_for_any_operation(command):
    with pytest.raises(AwsCommandError, match="path"):
        parse_aws_command(command)


@pytest.mark.parametrize(
    "option",
    [
        "--build-root",
        "--save-as",
        "--private-key-file",
        "--template-file",
        "--output-template-file",
        "--kubeconfig",
        "--task-definition",
        "--codedeploy-appspec",
    ],
)
def test_customization_local_path_options_refuse_escape_and_allow_relative(option):
    for value in ("~/x", "/tmp/x", "../x"):
        with pytest.raises(AwsCommandError, match="path"):
            parse_aws_command(f"aws iam list-roles {option} {value}")
    assert parse_aws_command(f"aws iam list-roles {option} build")[-1] == "build"


@pytest.mark.parametrize(
    "option",
    [
        "--body",
        "--priv-launch-key",
        "--outfile",
        "--cli-input-json",
        "--cli-input-yaml",
    ],
)
@pytest.mark.parametrize("value", ["/tmp/secret", "~/secret", "nested/../secret"])
@pytest.mark.parametrize("equals_form", [False, True])
def test_finding_4_refuses_local_path_option_values(option, value, equals_form):
    argument = f"{option}={value}" if equals_form else f"{option} {value}"
    with pytest.raises(AwsCommandError, match="path"):
        parse_aws_command(f"aws iam list-roles {argument}")


@given(st.permutations(["--quiet", "s3://bucket/key", "/tmp/escape"]))
def test_finding_4_property_no_argument_order_escapes_positional_path(arguments):
    with pytest.raises(AwsCommandError, match="path"):
        parse_aws_command(shlex.join(("aws", "s3", "cp", *arguments)))


@pytest.mark.parametrize(
    "command",
    [
        "aws s3 cp s3://b/k --ignore-glacier-warnings /tmp/x",
        "aws s3 cp s3://b/k --metadata-directive COPY --ignore-glacier-warnings /tmp/x",
        "aws s3 cp s3://b/k --sse AES256 --ignore-glacier-warnings /tmp/x",
        "aws s3 cp s3://b/k --unknown=/tmp/x",
        "aws s3 cp s3://b/k --metadata-directive=../escape",
    ],
)
def test_finding_7b_refuses_outfile_after_valueless_or_value_options(command):
    with pytest.raises(AwsCommandError, match="path"):
        parse_aws_command(command)


@given(
    operation=st.sampled_from(
        [
            ("s3", "cp"),
            ("s3", "sync"),
            ("s3", "mv"),
            ("s3api", "get-object"),
            ("s3api", "get-object-torrent"),
            ("lambda", "invoke"),
            ("glacier", "get-job-output"),
            ("polly", "synthesize-speech"),
            ("apigateway", "get-export"),
            ("apigateway", "get-sdk"),
            ("iot-data", "get-thing-shadow"),
            ("sagemaker-runtime", "invoke-endpoint"),
            ("bedrock-runtime", "invoke-model"),
            ("mediastore-data", "get-object"),
            ("kinesis-video-media", "get-media"),
        ]
    ),
    flag=st.from_regex(r"--[a-z][a-z-]{0,20}", fullmatch=True),
)
@settings(max_examples=40, deadline=None)
def test_finding_7b_strict_writer_table_rejects_outfile_after_any_flag(operation, flag):
    service, verb = operation
    command = shlex.join(("aws", service, verb, flag, "/tmp/outfile"))
    with pytest.raises(AwsCommandError):
        parse_aws_command(command)


@pytest.mark.parametrize(
    "argv, expected",
    [
        (("aws", "ec2", "describe-instances"), (False, False)),
        (("aws", "s3", "ls"), (False, False)),
        (("aws", "ec2", "terminate-instances"), (True, False)),
        (("aws", "s3", "cp", "s3://bucket/key", "local"), (True, True)),
        (("aws", "dynamodb", "scan"), (True, True)),
        (("aws", "lambda", "get-function"), (False, True)),
    ],
)
def test_classify_modification_and_customer_data(argv, expected):
    flags = classify(argv)
    assert (flags.modifies_account, flags.reads_customer_data) == expected


@pytest.mark.parametrize(
    "service, operation",
    [
        ("s3api", "get-object"),
        ("s3api", "select-object-content"),
        ("dynamodb", "scan"),
        ("dynamodb", "query"),
        ("dynamodb", "get-item"),
        ("dynamodb", "batch-get-item"),
        ("dynamodb", "execute-statement"),
        ("secretsmanager", "get-secret-value"),
        ("secretsmanager", "batch-get-secret-value"),
        ("ssm", "get-parameter"),
        ("ssm", "get-parameters"),
        ("ssm", "get-parameters-by-path"),
        ("ssm", "get-parameter-history"),
        ("logs", "get-log-events"),
        ("logs", "filter-log-events"),
        ("logs", "get-query-results"),
        ("lambda", "get-function"),
        ("athena", "get-query-results"),
        ("kinesis", "get-records"),
        ("sqs", "receive-message"),
    ],
)
def test_classify_recognizes_customer_content_reads(service, operation):
    assert classify(("aws", service, operation)).reads_customer_data


@pytest.mark.parametrize("operation", ["cp", "sync", "mv"])
@pytest.mark.parametrize(
    "arguments, expected",
    [
        (("--quiet", "s3://bucket/key", "local"), True),
        (("local", "s3://bucket/key"), False),
        (("--region", "s3://not-a-source", "local", "s3://bucket/key"), False),
        (("s3://bucket/key", "s3://other/key"), False),
    ],
)
def test_finding_5_s3_customer_read_depends_on_positional_source_and_local_destination(
    operation, arguments, expected
):
    assert classify(("aws", "s3", operation, *arguments)).reads_customer_data is expected


@pytest.mark.parametrize(
    "argv",
    [
        ("aws", "lambda", "get-function-configuration"),
        ("aws", "lambda", "get-function"),
        ("aws", "ec2", "get-console-output"),
        ("aws", "ec2", "get-password-data"),
        ("aws", "ssm", "get-command-invocation"),
        ("aws", "stepfunctions", "get-execution-history"),
        ("aws", "ec2", "describe-instance-attribute", "--attribute", "userData"),
        ("aws", "ec2", "describe-instance-attribute", "--attribute=userData"),
    ],
)
def test_finding_5_marks_customer_content_reads(argv):
    assert classify(argv).reads_customer_data


def test_finding_5_does_not_mark_other_instance_attributes():
    assert not classify(
        ("aws", "ec2", "describe-instance-attribute", "--attribute", "instanceType")
    ).reads_customer_data


@pytest.mark.parametrize("path", ["../escape", "/tmp/out", "a/../../escape"])
def test_output_path_refuses_escape(project_tmp_path, path):
    root = project_tmp_path / "live" / "run-1" / "files"
    with pytest.raises(AwsCommandError):
        output_path(root, path)


def test_output_path_places_relative_path_inside_run_folder(tmp_path):
    root = tmp_path / "live" / "run-1" / "files"
    assert output_path(root, "nested/result.json") == root / "nested" / "result.json"
    assert output_path(root, "-") is None


@given(st.sampled_from(["--profile=x", "--output=y", "--endpoint-url=z", "file://x", "fileb://x"]))
def test_property_parser_never_allows_any_forbidden_argument(argument):
    with pytest.raises(AwsCommandError):
        parse_aws_command(f"aws s3 ls {argument}")


@given(
    st.lists(
        st.sampled_from(["safe", "nested/file", "../escape", "x/../../escape", "/absolute"]),
        min_size=1,
        max_size=5,
    )
)
def test_property_output_paths_never_escape_run_folder(parts):
    root = Path("/isolated/live/run-1/files")
    for part in parts:
        try:
            result = output_path(root, part)
        except AwsCommandError:
            continue
        assert result is None or result.is_relative_to(root)


@pytest.fixture
def project_tmp_path(tmp_path: Path) -> Path:
    return tmp_path


@pytest.mark.parametrize(
    "command",
    [
        "aws sts get-session-token",
        "aws sts get-federation-token --name x",
        "aws sso get-role-credentials --role-name r --account-id 1 --access-token t",
        "aws ecr get-login-password",
        "aws ecr get-authorization-token",
        "aws codeartifact get-authorization-token --domain d",
        "aws redshift get-cluster-credentials --db-user u --auto-create",
        "aws cognito-identity get-credentials-for-identity --identity-id i",
    ],
)
def test_credential_issuing_get_operations_are_refused(command):
    with pytest.raises(AwsCommandError, match="credentials"):
        parse_aws_command(command)


def test_iam_credential_report_is_still_audit_evidence():
    assert parse_aws_command("aws iam get-credential-report")[2] == "get-credential-report"


@pytest.mark.parametrize("abbreviation", ["--priv", "--priv-launch", "--cli-input-y"])
@pytest.mark.parametrize("equals_form", [False, True])
def test_abbreviated_local_path_options_cannot_skip_the_path_check(abbreviation, equals_form):
    value = "/home/user/.ssh/id_rsa"
    argument = f"{abbreviation}={value}" if equals_form else f"{abbreviation} {value}"
    with pytest.raises(AwsCommandError, match="path"):
        parse_aws_command(f"aws ec2 get-password-data --instance-id i-1 {argument}")


@pytest.mark.parametrize("flag", ["--debug", "--no-verify-ssl", "--no-sign-request", "--ca-bundle"])
def test_transport_and_logging_flags_are_controlled_by_the_project(flag):
    with pytest.raises(AwsCommandError, match="controlled by the project"):
        parse_aws_command(f"aws iam list-users {flag}")
