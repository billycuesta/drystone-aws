import json
import shlex
from pathlib import Path
from types import SimpleNamespace

import pytest

import drystone.live as live
from drystone.live import AwsCommandError, parse_aws_command, run_aws


@pytest.mark.parametrize("value", ["/outside/example.zip", "../example.zip", r"C:\outside\x.zip"])
@pytest.mark.parametrize("separator", ["=", " "])
def test_full_options_are_path_checked_even_on_non_writing_operations(value, separator):
    command = "aws lambda update-function-code --function-name example"
    with pytest.raises(AwsCommandError, match="local path in --zip-file"):
        parse_aws_command(f"{command} --zip-file{separator}{shlex.quote(value)}")
    assert parse_aws_command(f"{command} --zip-file{separator}example.zip")


@pytest.mark.parametrize(
    "command",
    [
        "aws s3api get-bucket-policy --bucket my-bucket",
        "aws iam get-role --role-name app-role",
        "aws iam list-attached-role-policies --role-name app-role",
        "aws logs describe-log-groups --log-group-name-prefix /aws/lambda",
        "aws logs describe-log-groups --log-group-name-prefix=/aws/lambda",
        "aws cloudtrail lookup-events --lookup-attributes "
        "AttributeKey=EventName,AttributeValue=ConsoleLogin --max-results 5",
        "aws ec2 describe-security-groups --group-ids sg-0123",
        "aws iam list-roles --path-prefix /example/",
    ],
)
def test_ordinary_read_options_are_forwarded_unchanged(tmp_path, monkeypatch, command):
    binary = tmp_path / "aws"
    binary.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    binary.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))

    expected = tuple(shlex.split(command))
    assert parse_aws_command(command) == expected
    project = SimpleNamespace(profile="audit")
    result = run_aws(tmp_path, project, command, verify_account=lambda: None)
    assert result.outcome == "success"
    assert result.argv == expected


@pytest.mark.parametrize(
    "command, option",
    [
        ("aws s3 cp s3://example/key --ignore-glacier-w /outside/file", "--ignore-glacier-w"),
        ("aws s3 cp s3://example/key --ignore-glacier-w file", "--ignore-glacier-w"),
        ("aws iam list-roles --cli-input-y=relative.yaml", "--cli-input-y"),
        ("aws iam list-roles --zip-f relative.zip", "--zip-f"),
    ],
)
def test_protected_options_and_known_switches_cannot_be_abbreviated(command, option):
    with pytest.raises(AwsCommandError, match=f"abbreviated AWS option {option}"):
        parse_aws_command(command)


@pytest.mark.parametrize("uri", ["file://relative.txt", "fileb://relative.txt"])
@pytest.mark.parametrize("separator", ["=", " "])
def test_file_uris_are_rejected_even_for_unlisted_options(uri, separator):
    with pytest.raises(AwsCommandError, match="local file URI"):
        parse_aws_command(f"aws iam get-role --role-name{separator}{uri}")


def test_full_switch_does_not_consume_the_streaming_destination():
    command = "aws s3 cp s3://example/key --ignore-glacier-warnings"
    with pytest.raises(AwsCommandError, match="positional local path"):
        parse_aws_command(f"{command} /outside/file")
    assert parse_aws_command(f"{command} nested/file")[-1] == "nested/file"


@pytest.mark.parametrize(
    "destination_args, reason",
    [
        (("/outside/spec.json",), "positional local path"),
        (("s3://example/../../spec.json",), "positional local path"),
        (("--unrecognized-switch", "/outside/spec.json"), "local path in --unrecognized-switch"),
    ],
)
def test_streaming_destination_is_confined_even_after_unknown_options(
    tmp_path, monkeypatch, destination_args, reason
):
    def no_subprocess(*args, **kwargs):
        pytest.fail("must refuse an outside destination before starting the CLI")

    monkeypatch.setattr(live.subprocess, "Popen", no_subprocess)
    project = SimpleNamespace(profile="audit")
    argv = (
        "aws",
        "apigatewayv2",
        "export-api",
        "--api-id=example",
        "--specification",
        "OAS30",
        "--output-type",
        "JSON",
    )
    assert parse_aws_command(shlex.join((*argv, "nested/spec.json")))[-1] == "nested/spec.json"
    result = run_aws(
        tmp_path,
        project,
        (*argv, *destination_args),
        verify_account=lambda: pytest.fail("must validate paths before verifying the account"),
    )
    assert result.outcome == "refused"
    assert reason in result.stderr
    assert result.files_written == ()


@pytest.mark.parametrize(
    "command, argument",
    [
        ("aws s3 cp s3://b/k", "-x /../../outside"),
        ("aws s3api get-object --bucket b --key k", "- /tmp/x"),
        ("aws s3 cp s3://b/k", "-"),
        ("aws s3 cp s3://b/k", "-/tmp/x"),
        ("aws s3 cp s3://b/k", "--nested/file"),
        ("aws s3 cp s3://b/k", "--bad option=value"),
        ("aws s3 cp s3://b/k", "--bad_option=value"),
        ("aws iam get-role --role-name example", "-x"),
    ],
)
def test_malformed_option_tokens_are_refused(tmp_path, monkeypatch, command, argument):
    argv = (*shlex.split(command), argument)

    def unexpected(*args, **kwargs):
        pytest.fail("must refuse a malformed option before contacting AWS")

    monkeypatch.setattr(live.subprocess, "Popen", unexpected)
    with pytest.raises(AwsCommandError, match="malformed AWS option"):
        parse_aws_command(shlex.join(argv))
    with pytest.raises(AwsCommandError, match="malformed AWS option"):
        run_aws(tmp_path, SimpleNamespace(profile="audit"), argv, verify_account=unexpected)


@pytest.mark.parametrize(
    "arguments",
    [
        "--key /outside/key nested/file",
        "--key=/outside/key nested/file",
        "--key k nested/file /outside/extra",
    ],
)
def test_file_writer_checks_option_values_and_all_positionals(arguments):
    command = "aws s3api get-object --bucket b"
    with pytest.raises(AwsCommandError, match="local path"):
        parse_aws_command(f"{command} {arguments}")
    safe = f"{command} --key='folder/key with spaces' nested/file"
    assert parse_aws_command(safe) == tuple(shlex.split(safe))


def test_catalog_reads_still_parse():
    catalog = Path(__file__).resolve().parents[2] / "drystone" / "phases" / "catalog"
    commands = []
    for path in catalog.glob("phase-*.json"):
        phase = json.loads(path.read_text(encoding="utf-8"))
        commands.extend(phase.get("commands", []))
        for item in phase["items"]:
            commands.extend(item.get("commands", []))
    assert commands
    for command in commands:
        assert parse_aws_command(command) == tuple(shlex.split(command))
