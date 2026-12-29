import json
import os
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st

import drystone.live as live
from drystone.live import model_view, run_aws


def make_project(tmp_path, profile="audit"):
    return SimpleNamespace(account_id="123456789012", profile=profile)


def fake_aws(tmp_path, script):
    binary_dir = tmp_path / "bin"
    binary_dir.mkdir()
    binary = binary_dir / "aws"
    binary.write_text("#!/bin/sh\n" + script)
    binary.chmod(0o700)
    return binary_dir


def test_run_aws_forces_profile_json_and_strips_other_aws_environment(tmp_path, monkeypatch):
    bin_dir = fake_aws(tmp_path, 'printf "%s\\n" "$*|$AWS_SECRET_ACCESS_KEY|$AWS_CONFIG_FILE"')
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "must-not-pass")
    monkeypatch.setenv("AWS_CONFIG_FILE", "/tmp/aws-config")
    project_dir = tmp_path / "project"
    verified = []
    result = run_aws(
        project_dir,
        make_project(tmp_path),
        "aws ec2 describe-instances",
        verify_account=lambda: verified.append(True),
    )
    assert verified == [True]
    assert result.outcome == "success"
    assert "--profile audit --output json" in result.stdout
    assert "|/tmp/aws-config" in result.stdout
    assert "must-not-pass" not in result.stdout
    assert result.exit_code == 0


def test_run_aws_closes_child_stdin(tmp_path, monkeypatch):
    bin_dir = fake_aws(tmp_path, "if IFS= read -r line; then echo inherited; else echo eof; fi")
    monkeypatch.setenv("PATH", str(bin_dir))
    real_popen = subprocess.Popen

    def assert_closed_stdin(*args, **kwargs):
        assert kwargs.get("stdin") == subprocess.DEVNULL
        return real_popen(*args, **kwargs)

    monkeypatch.setattr(live.subprocess, "Popen", assert_closed_stdin)
    result = run_aws(
        tmp_path / "project",
        make_project(tmp_path),
        "aws s3 ls",
        verify_account=lambda: None,
    )
    assert result.outcome == "success"
    assert result.stdout == "eof\n"


def test_run_aws_masks_logbook_but_keeps_raw_artifact(tmp_path, monkeypatch):
    from drystone.logbook.store import read_logbook

    bin_dir = fake_aws(tmp_path, "echo ok")
    monkeypatch.setenv("PATH", str(bin_dir))
    project_dir = tmp_path / "project"
    secret = "AKIAIOSFODNN7EXAMPLE"
    result = run_aws(
        project_dir,
        make_project(tmp_path),
        f"aws iam list-roles --marker AWS_SECRET_ACCESS_KEY={secret}",
        verify_account=lambda: None,
    )
    entry = next(
        item.entry for item in read_logbook(project_dir).current if item.entry.type == "live_read"
    )
    assert secret not in entry.command
    assert secret not in entry.text
    assert "<secret:" in entry.command
    assert "<secret:" in entry.text
    assert secret in json.loads((project_dir / result.artifact_path).read_text())["command"]


def test_run_aws_uses_caller_selected_run_id(tmp_path, monkeypatch):
    bin_dir = fake_aws(tmp_path, "echo output")
    monkeypatch.setenv("PATH", str(bin_dir))
    project_dir = tmp_path / "project"
    run_id = "f" * 32

    result = run_aws(
        project_dir,
        make_project(tmp_path),
        "aws ec2 describe-instances",
        verify_account=lambda: None,
        run_id=run_id,
    )

    assert result.artifact_path == f"live/{run_id}/run.json"
    assert (project_dir / result.artifact_path).is_file()


def test_run_aws_records_refusal_when_account_verification_fails(tmp_path, monkeypatch):
    bin_dir = fake_aws(tmp_path, "echo should-not-run")
    monkeypatch.setenv("PATH", str(bin_dir))
    project_dir = tmp_path / "project"

    def reject():
        raise ValueError("account mismatch")

    result = run_aws(project_dir, make_project(tmp_path), "aws s3 ls", verify_account=reject)
    artifact = project_dir / result.artifact_path
    assert result.outcome == "refused"
    assert not result.stdout
    assert "account mismatch" in result.stderr
    assert json.loads(artifact.read_text())["outcome"] == "refused"


def test_run_aws_missing_profile_records_refusal_without_verification(tmp_path):
    project_dir = tmp_path / "project"
    verified = []
    result = run_aws(
        project_dir,
        make_project(tmp_path, profile=None),
        "aws s3 ls",
        verify_account=lambda: verified.append(True),
    )
    assert result.outcome == "refused"
    assert verified == []
    assert "no AWS profile" in result.stderr
    assert (project_dir / result.artifact_path).exists()


def test_run_aws_timeout_kills_and_records_process(tmp_path, monkeypatch):
    bin_dir = fake_aws(tmp_path, "exec /bin/sleep 5")
    monkeypatch.setenv("PATH", str(bin_dir))
    result = run_aws(
        tmp_path / "project",
        make_project(tmp_path),
        "aws s3 ls",
        verify_account=lambda: None,
        timeout=0.05,
    )
    assert result.outcome == "timeout"
    assert result.exit_code is not None


def test_run_aws_records_full_failure_stdout_and_stderr_with_private_files(tmp_path, monkeypatch):
    bin_dir = fake_aws(tmp_path, "echo out; echo err >&2; exit 7")
    monkeypatch.setenv("PATH", str(bin_dir))
    project_dir = tmp_path / "project"
    result = run_aws(
        project_dir,
        make_project(tmp_path),
        "aws ec2 describe-instances",
        verify_account=lambda: None,
    )
    artifact = project_dir / result.artifact_path
    assert result.outcome == "failed"
    assert result.exit_code == 7
    assert result.stdout == "out\n"
    assert result.stderr == "err\n"
    assert stat.S_IMODE(artifact.stat().st_mode) == 0o600
    assert stat.S_IMODE(artifact.parent.stat().st_mode) == 0o700


def test_model_view_masks_credentials_and_marks_output_untrusted(tmp_path, monkeypatch):
    bin_dir = fake_aws(tmp_path, 'echo "AWS_SECRET_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE"')
    monkeypatch.setenv("PATH", str(bin_dir))
    result = run_aws(
        tmp_path / "project", make_project(tmp_path), "aws s3 ls", verify_account=lambda: None
    )
    view = model_view(result)
    assert "<secret:" in view
    assert "drystone-untrusted" in view
    assert "AKIAIOSFODNN7EXAMPLE" not in view


def test_model_view_masks_before_truncating_and_includes_bounded_stderr(tmp_path, monkeypatch):
    from dataclasses import replace

    bin_dir = fake_aws(tmp_path, "echo output; echo error >&2; exit 7")
    monkeypatch.setenv("PATH", str(bin_dir))
    result = run_aws(
        tmp_path / "project", make_project(tmp_path), "aws s3 ls", verify_account=lambda: None
    )
    secret = "AKIAIOSFODNN7EXAMPLE"
    near_cap = replace(
        result,
        stdout="x" * (live.MODEL_OUTPUT_CAP - 100) + f"AWS_SECRET_ACCESS_KEY={secret}",
        stderr="",
    )
    truncated_view = model_view(near_cap)
    stderr_result = replace(
        result,
        stdout="short",
        stderr=f"AWS_SECRET_ACCESS_KEY={secret}" + "e" * 200_000,
    )
    stderr_view = model_view(stderr_result)

    assert secret not in truncated_view
    assert "<secret:" in truncated_view
    assert not truncated_view.rstrip().endswith("<secret:")
    assert secret not in stderr_view
    assert "stderr:" in stderr_view
    assert "<secret:" in stderr_view
    assert len(stderr_view) <= live.MODEL_OUTPUT_CAP + 256


def test_run_aws_redirects_s3api_output_into_run_files(tmp_path, monkeypatch):
    bin_dir = fake_aws(
        tmp_path,
        '/bin/mkdir -p "${5%/*}"; printf captured > "$5"; echo saved',
    )
    monkeypatch.setenv("PATH", str(bin_dir))
    project_dir = tmp_path / "project"
    result = run_aws(
        project_dir,
        make_project(tmp_path),
        "aws s3api get-object bucket key nested/data.json",
        verify_account=lambda: None,
    )
    run_id = result.artifact_path.split("/")[1]
    saved = project_dir / "live" / run_id / "files" / "nested" / "data.json"
    assert result.outcome == "success"
    assert result.files_written == ("files/nested/data.json",)
    assert saved.read_text() == "captured"
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600


def test_run_aws_missing_binary_is_a_recorded_refusal(tmp_path, monkeypatch):
    empty_path = tmp_path / "empty"
    empty_path.mkdir()
    monkeypatch.setenv("PATH", str(empty_path))
    project_dir = tmp_path / "project"
    result = run_aws(
        project_dir,
        make_project(tmp_path),
        "aws s3 ls",
        verify_account=lambda: None,
    )
    assert result.outcome == "refused"
    assert "AWS CLI executable 'aws' was not found" in result.stderr
    assert (project_dir / result.artifact_path).exists()


def test_run_aws_kills_and_marks_stdout_over_cap(tmp_path, monkeypatch):
    bin_dir = fake_aws(tmp_path, 'printf "%020d" 0')
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setattr(live, "STDOUT_CAP", 4)
    result = run_aws(
        tmp_path / "project",
        make_project(tmp_path),
        "aws s3 ls",
        verify_account=lambda: None,
    )
    assert result.outcome == "truncated"
    assert result.truncated
    assert len(result.stdout) == 4


@pytest.mark.parametrize(
    "command",
    [
        "aws s3 cp --quiet s3://b/k /tmp/escape-a",
        "aws s3api get-object --bucket b --key k /tmp/escape-b",
    ],
)
def test_local_output_commands_refuse_absolute_paths_after_options(tmp_path, monkeypatch, command):
    marker = tmp_path / "called"
    bin_dir = fake_aws(tmp_path, 'printf called > "$MARKER"')
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("MARKER", str(marker))
    result = run_aws(
        tmp_path / "project",
        make_project(tmp_path),
        command,
        verify_account=lambda: None,
    )
    assert result.outcome == "refused"
    assert not marker.exists()


@pytest.mark.parametrize(
    "command",
    [
        "aws ec2 describe-instances /tmp/escape",
        "aws iam list-roles --body=/tmp/escape",
        "aws iam list-roles --path-prefix /service-role/ ../escape",
    ],
)
def test_finding_4_runner_records_refusal_without_executing_non_writing_commands(
    tmp_path, monkeypatch, command
):
    marker = tmp_path / "called"
    bin_dir = fake_aws(tmp_path, 'printf called > "$MARKER"')
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("MARKER", str(marker))
    project_dir = tmp_path / "project"
    result = run_aws(project_dir, make_project(tmp_path), command, verify_account=lambda: None)
    assert result.outcome == "refused"
    assert not marker.exists()
    assert (project_dir / result.artifact_path).exists()


def test_get_object_relative_output_uses_run_files_cwd_and_is_recorded(tmp_path, monkeypatch):
    outfile = f"{tmp_path.name}-relative-out"
    bin_dir = fake_aws(tmp_path, 'printf output > "$7"; printf "%s" "$PWD"')
    monkeypatch.setenv("PATH", str(bin_dir))
    project_dir = tmp_path / "project"
    try:
        result = run_aws(
            project_dir,
            make_project(tmp_path),
            f"aws s3api get-object --bucket b --key k {outfile}",
            verify_account=lambda: None,
        )
    finally:
        (Path.cwd() / outfile).unlink(missing_ok=True)
    run_dir = project_dir / "live" / result.artifact_path.split("/")[1]
    saved = run_dir / "files" / outfile
    assert result.outcome == "success"
    assert result.stdout == str(run_dir / "files")
    assert saved.read_text() == "output"
    assert result.files_written == (f"files/{outfile}",)
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600


@pytest.mark.parametrize("unsafe_path", ["~/escape", "../escape", "nested/../../escape"])
def test_local_writing_operation_refuses_tilde_and_parent_segments(
    tmp_path, monkeypatch, unsafe_path
):
    marker = tmp_path / "called"
    bin_dir = fake_aws(tmp_path, 'printf called > "$MARKER"')
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("MARKER", str(marker))
    result = run_aws(
        tmp_path / "project",
        make_project(tmp_path),
        f"aws s3 cp --quiet s3://b/k {unsafe_path}",
        verify_account=lambda: None,
    )
    assert result.outcome == "refused"
    assert not marker.exists()


@pytest.mark.parametrize(
    "service, operation",
    [
        ("s3", "cp"),
        ("s3", "sync"),
        ("s3", "mv"),
        ("s3api", "get-object"),
        ("s3api", "get-object-torrent"),
        ("lambda", "invoke"),
        ("glacier", "get-job-output"),
        ("polly", "synthesize-speech"),
    ],
)
def test_local_writing_operation_refuses_absolute_argument(
    tmp_path, monkeypatch, service, operation
):
    marker = tmp_path / "called"
    bin_dir = fake_aws(tmp_path, 'printf called > "$MARKER"')
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("MARKER", str(marker))
    result = run_aws(
        tmp_path / "project",
        make_project(tmp_path),
        f"aws {service} {operation} /tmp/escape",
        verify_account=lambda: None,
    )
    assert result.outcome == "refused"
    assert not marker.exists()


@given(st.permutations(["--quiet", "s3://b/k", "/tmp/escape-a"]))
def test_property_s3_cp_argument_order_never_allows_absolute_path(arguments):
    import tempfile
    from unittest.mock import patch

    with tempfile.TemporaryDirectory(prefix="t6-live-property-") as directory:
        root = Path(directory)
        bin_dir = fake_aws(root, 'printf called > "$MARKER"')
        marker = root / "called"
        command = "aws s3 cp " + " ".join(arguments)
        with patch.dict(os.environ, {"PATH": str(bin_dir), "MARKER": str(marker)}):
            result = run_aws(
                root / "project",
                make_project(root),
                command,
                verify_account=lambda: None,
            )
        assert result.outcome == "refused"
        assert not marker.exists()


def test_run_aws_does_not_pass_host_secrets_or_loader_hooks(tmp_path, monkeypatch):
    script = 'printf "%s\\n" "$ANTHROPIC_API_KEY|$GITHUB_TOKEN|$LD_PRELOAD|$HTTPS_PROXY"'
    bin_dir = fake_aws(tmp_path, script)
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "secret-anthropic")
    monkeypatch.setenv("GITHUB_TOKEN", "secret-github")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy:3128")
    result = run_aws(
        tmp_path / "project",
        make_project(tmp_path),
        "aws ec2 describe-instances",
        verify_account=lambda: None,
    )
    assert result.stdout.strip() == "|||http://proxy:3128"
