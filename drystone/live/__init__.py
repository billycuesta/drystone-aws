"""Safe, auditable execution of one approved AWS CLI command."""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
import subprocess
import threading
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from uuid import uuid4

from drystone.ai.safety import credential_gate, mask_credentials, untrusted_block
from drystone.core.files import atomic_write_text
from drystone.logbook.citations import ArtefactCitation
from drystone.logbook.store import append

STDOUT_CAP = 10 * 1024 * 1024
STDERR_CAP = 1024 * 1024
MODEL_OUTPUT_CAP = 100_000
MODEL_STDERR_CAP = 20_000
RUN_TIMEOUT_SECONDS = 60
_FORBIDDEN_OPTIONS = {
    "--profile",
    "--output",
    "--endpoint-url",
    # The project controls transport and signing; --debug also logs the signed request headers.
    "--debug",
    "--no-verify-ssl",
    "--no-sign-request",
    "--ca-bundle",
}
_LOCAL_FILE_WRITING_OPERATIONS = frozenset(
    {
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
    }
)
_LOCAL_PATH_OPTIONS = frozenset(
    {
        "--body",
        "--priv-launch-key",
        "--ca-bundle",
        "--outfile",
        "--cli-input-json",
        "--cli-input-yaml",
        "--build-root",
        "--save-as",
        "--private-key-file",
        "--template-file",
        "--output-template-file",
        "--kubeconfig",
        "--task-definition",
        "--codedeploy-appspec",
    }
)
# AWS CLI boolean switches do not consume the following positional argument.
_VALUELESS_OPTIONS = frozenset(
    {
        "--quiet",
        "--recursive",
        "--dryrun",
        "--debug",
        "--no-paginate",
        "--no-cli-pager",
        "--no-sign-request",
        "--only-show-errors",
        "--follow-symlinks",
        "--no-follow-symlinks",
        "--exact-timestamps",
        "--delete",
        "--size-only",
        "--no-verify-ssl",
        "--help",
        "--cli-auto-prompt",
        "--no-cli-auto-prompt",
        "--no-guess-mime-type",
        "--guess-mime-type",
        "--no-progress",
        "--force-glacier-transfer",
    }
)
LOCAL_MACHINE_OPERATIONS: frozenset[tuple[str, ...]] = frozenset(
    {
        ("configure",),
        ("eks", "update-kubeconfig"),
        ("codeartifact", "login"),
        ("emr", "ssh"),
        ("emr", "socks"),
        ("emr", "get"),
        ("emr", "put"),
        ("cloudformation", "package"),
        ("cloudformation", "deploy"),
        ("deploy", "push"),
        ("deploy", "install"),
        ("history",),
        ("sso", "login"),
        ("sso", "logout"),
        ("login",),
        ("gamelift", "upload-build"),
        ("gamelift", "get-game-session-log"),
        ("ssm", "start-session"),
        ("ssm", "resume-session"),
        ("ecs", "execute-command"),
        ("ecs", "deploy"),
        ("opsworks", "register"),
        ("ec2-instance-connect", "ssh"),
        ("ec2-instance-connect", "open-tunnel"),
        # A locally signed EKS token is a credential, not audit evidence.
        ("eks", "get-token"),
        ("rds", "generate-db-auth-token"),
        ("dsql", "generate-db-connect-auth-token"),
        ("dsql", "generate-db-connect-admin-auth-token"),
        # Legacy CLI v1 returns a credential-bearing docker login command.
        ("ecr", "get-login"),
    }
)
# Read-looking operations (`get-*`) that mint or return credentials. They are not audit evidence
# and would otherwise pass the read-only name-prefix check with no warning.
CREDENTIAL_OPERATIONS: frozenset[tuple[str, ...]] = frozenset(
    {
        ("sts", "get-session-token"),
        ("sts", "get-federation-token"),
        ("sts", "assume-role"),
        ("sts", "assume-role-with-saml"),
        ("sts", "assume-role-with-web-identity"),
        ("sts", "assume-root"),
        ("sso", "get-role-credentials"),
        ("ecr", "get-login-password"),
        ("ecr", "get-authorization-token"),
        ("ecr-public", "get-authorization-token"),
        ("codeartifact", "get-authorization-token"),
        ("cognito-identity", "get-credentials-for-identity"),
        ("cognito-identity", "get-open-id-token"),
        ("cognito-identity", "get-open-id-token-for-developer-identity"),
        ("redshift", "get-cluster-credentials"),
        ("redshift", "get-cluster-credentials-with-iam"),
        ("redshift-serverless", "get-credentials"),
        ("iam", "create-access-key"),
        ("lightsail", "get-instance-access-details"),
        ("gamelift", "get-compute-access"),
        ("gamelift", "get-compute-auth-token"),
        ("appstream", "create-streaming-url"),
        ("workspaces-web", "create-session-logging-url"),
    }
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class AwsCommandError(ValueError):
    """An AWS command was refused or could not be executed safely."""


@dataclass(frozen=True)
class CommandFlags:
    modifies_account: bool
    reads_customer_data: bool


@dataclass(frozen=True)
class AwsRun:
    command: str
    argv: tuple[str, ...]
    account_id: str
    started_at: str
    ended_at: str
    exit_code: int | None
    outcome: str
    stdout: str
    stderr: str
    truncated: bool
    files_written: tuple[str, ...]
    flags: CommandFlags
    artifact_path: str


def _is_credential_operation(argv: tuple[str, ...]) -> bool:
    if len(argv) < 3 or argv[0] != "aws":
        return False
    return tuple(argv[1:3]) in CREDENTIAL_OPERATIONS


def _is_local_path_option(name: str) -> bool:
    """Match like the AWS CLI does: an unambiguous abbreviation (`--priv`) is the full option.

    Anything that is a prefix of a path option counts, so an abbreviation can never skip the check.
    """
    if name in _LOCAL_PATH_OPTIONS:
        return True
    return (
        len(name) > 2
        and name.startswith("--")
        and any(option.startswith(name) for option in _LOCAL_PATH_OPTIONS)
    )


def _is_local_machine_operation(argv: tuple[str, ...]) -> bool:
    if len(argv) < 2 or argv[0] != "aws":
        return False
    command = argv[1:]
    return any(command[: len(operation)] == operation for operation in LOCAL_MACHINE_OPERATIONS)


def _command_arguments(argv: Sequence[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """Separate positional arguments from option values, including equals-form values."""
    positional: list[str] = []
    options: list[tuple[str, str]] = []
    index = 3
    positional_only = False
    while index < len(argv):
        arg = argv[index]
        if arg == "--" and not positional_only:
            positional_only = True
        elif not positional_only and arg.startswith("--"):
            name, separator, value = arg.partition("=")
            if separator:
                options.append((name, value))
            elif name not in _VALUELESS_OPTIONS and index + 1 < len(argv):
                if not argv[index + 1].startswith("--"):
                    index += 1
                    options.append((name, argv[index]))
        else:
            positional.append(arg)
        index += 1
    return positional, options


def parse_aws_command(text: str) -> tuple[str, ...]:
    """Parse a user/model command as argv without invoking a shell."""
    argv = _parse_aws_command(text)
    _validate_local_paths(argv)
    return argv


def _parse_aws_command(text: str) -> tuple[str, ...]:
    """Apply command policy before creating a run; local paths are checked separately."""
    if _CONTROL.search(text):
        raise AwsCommandError("AWS command contains a control character")
    try:
        argv = tuple(shlex.split(text, posix=True))
    except ValueError as exc:
        raise AwsCommandError(f"invalid AWS command quoting: {exc}") from exc
    if _is_local_machine_operation(argv):
        raise AwsCommandError("AWS command acts on this computer, not on the AWS account")
    if len(argv) < 3 or argv[0] != "aws" or argv[1].startswith("-") or argv[2].startswith("-"):
        raise AwsCommandError("command must start with aws, a service, and an operation")
    if _is_credential_operation(argv):
        raise AwsCommandError("AWS command issues credentials, which are not audit evidence")
    for arg in argv:
        option_name = arg.split("=", 1)[0]
        if len(option_name) > 2 and any(
            forbidden.startswith(option_name) for forbidden in _FORBIDDEN_OPTIONS
        ):
            raise AwsCommandError(f"AWS option {option_name} is controlled by the project")
        if "file://" in arg or "fileb://" in arg:
            raise AwsCommandError("local file URI arguments are not allowed")
        value = arg.partition("=")[2] if arg.startswith("--") and "=" in arg else arg
        if value.lower().startswith(("http://", "https://")):
            raise AwsCommandError("AWS CLI URL parameters are not allowed")
    return argv


def _validate_local_paths(argv: Sequence[str]) -> None:
    positional, options = _command_arguments(argv)
    if any(_unsafe_local_path(value) for value in positional):
        raise AwsCommandError("positional local path must stay inside the run files directory")
    if any(_is_local_path_option(name) and _unsafe_local_path(value) for name, value in options):
        raise AwsCommandError("local path option must stay inside the run files directory")
    if tuple(argv[1:3]) in _LOCAL_FILE_WRITING_OPERATIONS and any(
        _unsafe_local_path(argument) for argument in argv[3:]
    ):
        raise AwsCommandError(
            "local-writing AWS commands must use paths inside the run files directory"
        )


# Extensible command table for operations whose response can contain customer content.
_CUSTOMER_DATA_OPERATIONS: dict[tuple[str, str], frozenset[str]] = {
    ("s3", "cp"): frozenset({"source_s3"}),
    ("s3", "sync"): frozenset({"source_s3"}),
    ("s3", "mv"): frozenset({"source_s3"}),
    ("s3api", "get-object"): frozenset(),
    ("s3api", "select-object-content"): frozenset(),
    ("dynamodb", "scan"): frozenset(),
    ("dynamodb", "query"): frozenset(),
    ("dynamodb", "get-item"): frozenset(),
    ("dynamodb", "batch-get-item"): frozenset(),
    ("dynamodb", "execute-statement"): frozenset(),
    ("secretsmanager", "get-secret-value"): frozenset(),
    ("secretsmanager", "batch-get-secret-value"): frozenset(),
    ("ssm", "get-parameter"): frozenset(),
    ("ssm", "get-parameters"): frozenset(),
    ("ssm", "get-parameters-by-path"): frozenset(),
    ("ssm", "get-parameter-history"): frozenset(),
    ("logs", "get-log-events"): frozenset(),
    ("logs", "filter-log-events"): frozenset(),
    ("logs", "get-query-results"): frozenset(),
    ("lambda", "get-function"): frozenset(),
    ("lambda", "get-function-configuration"): frozenset(),
    ("ec2", "get-console-output"): frozenset(),
    ("ec2", "get-password-data"): frozenset(),
    ("ssm", "get-command-invocation"): frozenset(),
    ("stepfunctions", "get-execution-history"): frozenset(),
    ("athena", "get-query-results"): frozenset(),
    ("kinesis", "get-records"): frozenset(),
    ("sqs", "receive-message"): frozenset(),
}


def classify(argv: Sequence[str]) -> CommandFlags:
    """Flag whether an operation may write and whether it exposes customer content."""
    if len(argv) < 3 or argv[0] != "aws":
        raise AwsCommandError("classification requires an AWS service and operation")
    service, operation = argv[1], argv[2]
    is_read_operation = operation.startswith(("describe", "list", "get"))
    modifies = not is_read_operation and not (service == "s3" and operation == "ls")
    reads_data = (service, operation) in _CUSTOMER_DATA_OPERATIONS
    if service == "s3" and operation in {"cp", "sync", "mv"}:
        positional, _ = _command_arguments(argv)
        reads_data = (
            len(positional) >= 2
            and any(value.startswith("s3://") for value in positional)
            and not positional[-1].startswith("s3://")
        )
    if (service, operation) == ("ec2", "describe-instance-attribute"):
        _, options = _command_arguments(argv)
        reads_data = any(name == "--attribute" and value == "userData" for name, value in options)
    return CommandFlags(modifies, reads_data)


def output_path(files_dir: Path, value: str) -> Path | None:
    """Resolve a command output path beneath its run-local files directory."""
    if value == "-":
        return None
    path = Path(value)
    if path.is_absolute() or ".." in PurePosixPath(value.replace("\\", "/")).parts or "\\" in value:
        raise AwsCommandError("output path must stay inside the run files directory")
    if not value or value == ".":
        raise AwsCommandError("output path must name a file")
    return files_dir / path


def _unsafe_local_path(value: str) -> bool:
    if value.startswith("s3://"):
        return False
    candidate = value.split("=", 1)[1] if value.startswith("-") and "=" in value else value
    normalized = candidate.replace("\\", "/")
    return (
        candidate.startswith("~")
        or Path(candidate).is_absolute()
        or PureWindowsPath(candidate).is_absolute()
        or bool(re.match(r"^[A-Za-z]:", candidate))
        or ".." in PurePosixPath(normalized).parts
    )


def _scan_written_files(files_dir: Path) -> tuple[str, ...]:
    """Record only regular files created under files/, without following symlinks."""
    written: list[str] = []
    for current, directories, filenames in os.walk(files_dir, followlinks=False):
        directory = Path(current)
        os.chmod(directory, 0o700)
        for name in tuple(directories):
            child = directory / name
            if child.is_symlink():
                directories.remove(name)
            else:
                os.chmod(child, 0o700)
        for name in filenames:
            path = directory / name
            try:
                mode = path.lstat().st_mode
            except OSError:
                continue
            if stat.S_ISREG(mode):
                os.chmod(path, 0o600)
                written.append((Path("files") / path.relative_to(files_dir)).as_posix())
    return tuple(sorted(written))


def _secure_directory(path: Path) -> None:
    if path.is_symlink():
        raise AwsCommandError("refusing symlink in live artefact path")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not path.is_dir():
        raise AwsCommandError("live artefact path is not a directory")
    os.chmod(path, 0o700)


def _bounded_read(
    stream, cap: int, process: subprocess.Popen[bytes], result: list[bytes], truncated: list[bool]
) -> None:
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = stream.read(64 * 1024)
        if not chunk:
            break
        remaining = cap - size
        if remaining > 0:
            chunks.append(chunk[:remaining])
            size += min(len(chunk), remaining)
        if len(chunk) > remaining:
            truncated[0] = True
            try:
                process.kill()
            except OSError:
                pass
            break
    result.append(b"".join(chunks))


_SECRET_NAME = re.compile(r"TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|CREDENTIAL|AUTH", re.IGNORECASE)
_SECRET_PREFIXES = ("ANTHROPIC_", "OPENAI_", "GITHUB_", "GH_", "GITLAB_", "LD_", "DYLD_")


def _environment() -> dict[str, str]:
    """The environment of the `aws` process: no AWS_* selectors, and none of the host's secrets.

    The arguments come from the model, so the process must not hold the host's API keys or
    loader hooks. Proxy and certificate settings are kept (they are not secret names).
    """
    preserved = {"AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CA_BUNDLE"}
    return {
        key: value
        for key, value in os.environ.items()
        if (not key.startswith("AWS_") or key in preserved)
        and not key.upper().startswith(_SECRET_PREFIXES)
        and not (key not in preserved and _SECRET_NAME.search(key))
    }


def run_aws(
    project_dir: Path,
    project,
    argv: Sequence[str] | str,
    *,
    verify_account: Callable[[], object],
    run_id: str | None = None,
    timeout: float = RUN_TIMEOUT_SECONDS,
) -> AwsRun:
    """Execute one approved AWS command and persist its raw result and citation.

    ``run_id`` optionally selects a validated artifact ID for crash recovery.
    """
    if getattr(project, "imported", False):
        from drystone.mcp.i18n import engine_text
        from drystone.project.models import resolve_project_language

        raise AwsCommandError(
            engine_text("transfer.imported_project", resolve_project_language(project.language))
        )
    project_dir = Path(project_dir)
    parsed = _parse_aws_command(argv) if isinstance(argv, str) else tuple(argv)
    # Revalidate even tuple input: callers cannot bypass parser policy.
    parsed = _parse_aws_command(shlex.join(parsed))
    flags = classify(parsed)
    started = datetime.now(UTC)
    if run_id is None:
        run_id = started.strftime("%Y%m%dT%H%M%S.%fZ") + "-" + uuid4().hex[:12]
    elif re.fullmatch(r"[a-f0-9]{32}", run_id) is None:
        raise AwsCommandError("AWS run ID must be 32 lowercase hexadecimal characters")
    run_dir = project_dir / "live" / run_id
    files_dir = run_dir / "files"
    _secure_directory(project_dir / "live")
    try:
        run_dir.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise AwsCommandError("AWS run ID already exists") from exc
    _secure_directory(run_dir)
    _secure_directory(files_dir)
    artifact = run_dir / "run.json"
    account_id = str(getattr(project, "account_id", ""))
    profile = getattr(project, "profile", None)
    status = "refused"
    exit_code: int | None = None
    stdout = b""
    stderr = b""
    truncated = False
    try:
        if not profile:
            raise AwsCommandError("project has no AWS profile configured")
        try:
            verify_account()
        except Exception as exc:
            raise AwsCommandError(f"account verification failed: {exc}") from exc
        _validate_local_paths(parsed)
        command_argv = ["aws", *parsed[1:], "--profile", profile, "--output", "json"]
        env = _environment()
        try:
            process = subprocess.Popen(
                command_argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                cwd=files_dir,
            )
        except FileNotFoundError as exc:
            raise AwsCommandError("AWS CLI executable 'aws' was not found") from exc
        out_result: list[bytes] = []
        err_result: list[bytes] = []
        out_truncated = [False]
        err_truncated = [False]
        out_thread = threading.Thread(
            target=_bounded_read,
            args=(process.stdout, STDOUT_CAP, process, out_result, out_truncated),
            daemon=True,
        )
        err_thread = threading.Thread(
            target=_bounded_read,
            args=(process.stderr, STDERR_CAP, process, err_result, err_truncated),
            daemon=True,
        )
        out_thread.start()
        err_thread.start()
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            status = "timeout"
        out_thread.join()
        err_thread.join()
        exit_code = process.returncode
        stdout = out_result[0] if out_result else b""
        stderr = err_result[0] if err_result else b""
        truncated = out_truncated[0] or err_truncated[0]
        if truncated:
            status = "truncated"
        elif status != "timeout":
            exit_code = process.returncode
            status = "success" if exit_code == 0 else "failed"
    except AwsCommandError as exc:
        stderr = str(exc).encode()
        status = "refused"
    files = _scan_written_files(files_dir)
    ended = datetime.now(UTC)
    result = AwsRun(
        command=shlex.join(parsed),
        argv=parsed,
        account_id=account_id,
        started_at=started.isoformat(),
        ended_at=ended.isoformat(),
        exit_code=exit_code,
        outcome=status,
        stdout=stdout.decode("utf-8", errors="replace"),
        stderr=stderr.decode("utf-8", errors="replace"),
        truncated=truncated,
        files_written=files,
        flags=flags,
        artifact_path=f"live/{run_id}/run.json",
    )
    atomic_write_text(
        artifact,
        json.dumps({**asdict(result), "flags": asdict(flags)}, ensure_ascii=False, indent=2) + "\n",
        mode=0o600,
    )
    safe_command, _ = mask_credentials(result.command)
    append(
        project_dir,
        {
            "type": "live_read",
            "command": safe_command,
            "exit_code": result.exit_code,
            "outcome": result.outcome,
            "flags": tuple(name for name, enabled in asdict(flags).items() if enabled),
            "citations": (ArtefactCitation(path=result.artifact_path),),
            "text": mask_credentials(f"AWS command {result.command}: {result.outcome}")[0],
        },
    )
    return result


def _masked_bounded(value: str, cap: int) -> str:
    masked, _ = mask_credentials(value)
    bounded = masked[:cap]
    marker = bounded.rfind("<secret:")
    if marker >= 0 and ">" not in bounded[marker:]:
        bounded = bounded[:marker]
    return bounded


def model_view(run: AwsRun) -> str:
    """Render a bounded, credential-checked, untrusted model-visible run summary."""
    header = (
        f"Command: {run.command}\nOutcome: {run.outcome}\nExit code: {run.exit_code}\nstdout:\n"
    )
    stderr = _masked_bounded(run.stderr, MODEL_STDERR_CAP)
    stderr_section = f"\nstderr:\n{stderr}" if stderr else ""
    stdout_cap = max(0, MODEL_OUTPUT_CAP - len(header) - len(stderr_section))
    stdout = _masked_bounded(run.stdout, stdout_cap)
    content = header + stdout + stderr_section
    credential_gate(content)
    return untrusted_block("AWS command output", content)
