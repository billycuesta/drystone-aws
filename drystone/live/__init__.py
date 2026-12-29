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
from pathlib import Path, PurePosixPath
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
_OPTION_NAME = re.compile(r"--[A-Za-z0-9][A-Za-z0-9-]*")
_LOCAL_PATH_OPTIONS = frozenset(
    {
        "--body",
        "--build-root",
        "--ca-bundle",
        "--cli-input-json",
        "--cli-input-yaml",
        "--codedeploy-appspec",
        "--kubeconfig",
        "--outfile",
        "--output-template-file",
        "--priv-launch-key",
        "--private-key-file",
        "--save-as",
        "--task-definition",
        "--template-file",
        "--zip-file",
    }
)
# Known valueless switches must not consume a following positional path.
_VALUELESS_OPTIONS = frozenset(
    {
        "--cli-auto-prompt",
        "--help",
        "--no-cli-auto-prompt",
        "--no-cli-pager",
        "--no-paginate",
        "--quiet",
    }
)
_S3_SWITCHES = frozenset(
    {
        "--delete",
        "--dryrun",
        "--exact-timestamps",
        "--follow-symlinks",
        "--force-glacier-transfer",
        "--guess-mime-type",
        "--human-readable",
        "--ignore-glacier-warnings",
        "--no-follow-symlinks",
        "--no-guess-mime-type",
        "--no-progress",
        "--only-show-errors",
        "--recursive",
        "--size-only",
        "--summarize",
    }
)
# Positional outfiles from AWS CLI blob responses (v2.34), plus custom downloads.
# For these operations even a token guessed to be an option value could be an outfile.
_LOCAL_FILE_WRITERS = {
    "apigateway": {"get-export", "get-sdk"},
    "apigatewayv2": {"export-api"},
    "appconfig": {
        "create-hosted-configuration-version",
        "get-configuration",
        "get-hosted-configuration-version",
    },
    "appconfigdata": {"get-latest-configuration"},
    "appsync": {"get-introspection-schema"},
    "bedrock-agentcore": {"invoke-agent-runtime"},
    "bedrock-runtime": {"invoke-model"},
    "cloudfront": {"get-connection-function", "get-function"},
    "codeartifact": {"get-package-version-asset"},
    "codeguruprofiler": {"get-profile"},
    "datazone": {"get-lineage-event"},
    "ebs": {"get-snapshot-block"},
    "geo-maps": {"get-glyphs", "get-sprites", "get-static-map", "get-style-descriptor", "get-tile"},
    "glacier": {"get-job-output"},
    "iot-data": {"delete-thing-shadow", "get-thing-shadow", "update-thing-shadow"},
    "iotwireless": {"get-position-estimate", "get-resource-position"},
    "kinesis-video-archived-media": {"get-clip", "get-media-for-fragment-list"},
    "kinesis-video-media": {"get-media"},
    "lakeformation": {"get-work-unit-results"},
    "lambda": {"invoke"},
    "lex-runtime": {"post-content", "put-session"},
    "lexv2-runtime": {"put-session", "recognize-utterance"},
    "location": {"get-map-glyphs", "get-map-sprites", "get-map-style-descriptor", "get-map-tile"},
    "medialive": {"describe-input-device-thumbnail"},
    "mediastore-data": {"get-object"},
    "medical-imaging": {"get-image-frame", "get-image-set-metadata"},
    "neptune-graph": {"execute-query"},
    "neptunedata": {
        "execute-gremlin-explain-query",
        "execute-gremlin-profile-query",
        "execute-open-cypher-explain-query",
    },
    "omics": {"get-read-set", "get-reference"},
    "polly": {"synthesize-speech"},
    "s3": {"cp", "mv", "sync"},
    "s3api": {"get-object", "get-object-torrent", "select-object-content"},
    "sagemaker-geospatial": {"get-tile"},
    "sagemaker-runtime": {"invoke-endpoint"},
    "schemas": {"get-code-binding-source"},
    "tnb": {
        "get-sol-function-package-content",
        "get-sol-function-package-descriptor",
        "get-sol-network-package-content",
        "get-sol-network-package-descriptor",
    },
    "workmailmessageflow": {"get-raw-message-content"},
}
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
# Known credential operations remain blocked, even if they do not match the name rule.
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
        ("sso-oidc", "register-client"),
    }
)
_CREDENTIAL_OPERATION_NAME = re.compile(
    r"(?:^|-)(?:credentials?|tokens?|passwords?|sessions?|assume-(?:role|root)|"
    r"(?:compute|data|instance)-access|(?:access|api|private)-keys?|secret-values?|"
    r"login|auth|(?:embed|signed|streaming)-urls?)(?:-|$)"
    r"|^(?:create|download)-(?:default-)?key-pair(?:-|$)"
)
# These return audit metadata or report status, not credential values.
_CREDENTIAL_METADATA_OPERATIONS = frozenset(
    {
        ("iam", "generate-credential-report"),
        ("iam", "get-credential-report"),
        ("iam", "get-account-password-policy"),
        ("iam", "get-access-key-last-used"),
        ("iam", "get-login-profile"),
        ("iam", "list-access-keys"),
        ("iam", "list-service-specific-credentials"),
        ("ssm", "describe-sessions"),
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


def _validate_credential_operation(argv: tuple[str, ...]) -> None:
    command = (argv[1], argv[2])
    if command in CREDENTIAL_OPERATIONS or (
        command not in _CREDENTIAL_METADATA_OPERATIONS
        and _CREDENTIAL_OPERATION_NAME.search(command[1])
    ):
        raise AwsCommandError("AWS command issues credentials, which are not audit evidence")


def _is_local_machine_operation(argv: tuple[str, ...]) -> bool:
    if len(argv) < 2 or argv[0] != "aws":
        return False
    command = argv[1:]
    return any(command[: len(operation)] == operation for operation in LOCAL_MACHINE_OPERATIONS)


def _valueless_options(service: str) -> frozenset[str]:
    return _VALUELESS_OPTIONS | _S3_SWITCHES if service == "s3" else _VALUELESS_OPTIONS


def _is_strict_prefix(name: str, options: frozenset[str]) -> bool:
    return any(name != option and option.startswith(name) for option in options)


def _command_arguments(argv: Sequence[str]) -> tuple[list[str], list[tuple[str, str | None]]]:
    """Treat unrecognized options as taking one value unless followed by another option."""
    switches = _valueless_options(argv[1])
    positional: list[str] = []
    options: list[tuple[str, str | None]] = []
    index = 3
    while index < len(argv):
        arg = argv[index]
        if arg.startswith("-"):
            name, separator, value = arg.partition("=")
            if separator:
                options.append((name, value))
            elif (
                name not in switches
                and index + 1 < len(argv)
                and not argv[index + 1].startswith("-")
            ):
                index += 1
                options.append((name, argv[index]))
            else:
                options.append((name, None))
        else:
            positional.append(arg)
        index += 1
    return positional, options


def parse_aws_command(text: str) -> tuple[str, ...]:
    """Parse a user/model command as argv without invoking a shell."""
    argv = _parse_aws_command(text)
    _validate_local_paths(argv)
    _validate_credential_operation(argv)
    return argv


def _parse_aws_command(text: str) -> tuple[str, ...]:
    """Parse command structure and options; callers enforce path and credential restrictions."""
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
    for arg in argv:
        option_name, separator, inline_value = arg.partition("=")
        if arg.startswith("-"):
            if option_name == "--":
                raise AwsCommandError("AWS CLI end-of-options marker is not allowed")
            if not _OPTION_NAME.fullmatch(option_name):
                raise AwsCommandError("malformed AWS option; use a long option starting with --")
        if len(option_name) > 2 and any(
            forbidden.startswith(option_name) for forbidden in _FORBIDDEN_OPTIONS
        ):
            raise AwsCommandError(f"AWS option {option_name} is controlled by the project")
        if "file://" in arg or "fileb://" in arg:
            raise AwsCommandError("local file URI arguments are not allowed")
        value = inline_value if arg.startswith("--") and separator else arg
        if value.lower().startswith(("http://", "https://")):
            raise AwsCommandError("AWS CLI URL parameters are not allowed")
    return argv


def _validate_local_paths(argv: Sequence[str]) -> None:
    service, operation = argv[1:3]
    switches = _valueless_options(service)
    writes_files = operation in _LOCAL_FILE_WRITERS.get(service, ())
    positional, options = _command_arguments(argv)
    for name, value in options:
        if _is_strict_prefix(name, _LOCAL_PATH_OPTIONS) or (
            name not in switches and _is_strict_prefix(name, switches)
        ):
            raise AwsCommandError(f"abbreviated AWS option {name} refused by local path checks")
        if value is not None and (name in _LOCAL_PATH_OPTIONS or writes_files):
            if _unsafe_local_path(value):
                raise AwsCommandError(
                    f"local path in {name} must stay inside the run files directory"
                )
    # Do not rely on the guessed option/positional split for file writers.
    candidates = argv[3:] if writes_files else positional
    if any(_unsafe_local_path(value) for value in candidates):
        raise AwsCommandError("positional local path must stay inside the run files directory")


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
    if _unsafe_local_path(value) or "\\" in value:
        raise AwsCommandError("output path must stay inside the run files directory")
    if not value or value == ".":
        raise AwsCommandError("output path must name a file")
    return files_dir / path


def _unsafe_local_path(value: str) -> bool:
    normalized = value.replace("\\", "/")
    return (
        normalized.startswith(("~", "/"))
        or bool(re.match(r"^[A-Za-z]:", normalized))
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


def _safe_response(stream: bytes, *, incomplete: bool) -> str:
    text = stream.decode("utf-8", errors="replace")
    if incomplete and text.lstrip().startswith(("{", "[", '"')):
        # A partial JSON string can hide a credential from the field masker.
        return "[incomplete JSON output withheld]\n"
    return mask_credentials(text)[0]


def run_aws(
    project_dir: Path,
    project,
    argv: Sequence[str] | str,
    *,
    verify_account: Callable[[], object],
    run_id: str | None = None,
    timeout: float = RUN_TIMEOUT_SECONDS,
) -> AwsRun:
    """Execute one approved AWS command and persist its masked response and citation.

    ``run_id`` optionally selects a validated artifact ID for crash recovery.
    """
    if getattr(project, "imported", False):
        from drystone.mcp.i18n import engine_text
        from drystone.project.models import resolve_project_language

        raise AwsCommandError(
            engine_text("transfer.imported_project", resolve_project_language(project.language))
        )
    project_dir = Path(project_dir)
    # Validate both string and argument-sequence input before creating a run.
    parsed = _parse_aws_command(argv if isinstance(argv, str) else shlex.join(argv))
    _validate_credential_operation(parsed)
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
    out_truncated = [False]
    err_truncated = [False]
    truncated = False
    timed_out = False
    try:
        if not profile:
            raise AwsCommandError("project has no AWS profile configured")
        _validate_local_paths(parsed)
        try:
            verify_account()
        except Exception as exc:
            raise AwsCommandError(f"account verification failed: {exc}") from exc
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
            timed_out = True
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
        stdout=_safe_response(stdout, incomplete=out_truncated[0] or timed_out),
        stderr=_safe_response(stderr, incomplete=err_truncated[0] or timed_out),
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
