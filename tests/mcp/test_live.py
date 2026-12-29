import asyncio
import io
import json
import re
import shlex
import subprocess
from types import SimpleNamespace

import pytest
from mcp.client._memory import InMemoryTransport
from mcp.client.client import Client
from mcp.types import ElicitResult, InputRequiredResult, TextContent

from drystone.live import MODEL_OUTPUT_CAP
from drystone.logbook.citations import ArtefactCitation
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.project.store import create_project, save_project
from tests.mcp.test_confirm import (
    AUDITOR_CANCELLED,
    AUDITOR_REFUSAL,
    CONFIRMATION_PROTOCOLS,
    authorize,
)
from tests.mcp.test_reading import unalias
from tests.project.test_project_store import make_project


@pytest.fixture
def audit(request, tmp_path, monkeypatch):
    project = make_project(language=getattr(request, "param", "es"))
    directory = create_project(project, base=tmp_path)

    def unexpected(*args, **kwargs):
        pytest.fail("An AWS session or process was unexpectedly started")

    monkeypatch.setattr("drystone.cli.actions.boto3_session", unexpected)
    monkeypatch.setattr("drystone.live.subprocess.Popen", unexpected)
    return project, directory, build_server(project.slug, base=tmp_path)


def client_for(server, protocol, callback):
    mode = "legacy" if protocol == "2025-11-25" else protocol
    # Modern in-process dispatch preserves tools/call inputRequired rounds.
    transport = InMemoryTransport(server) if mode == "legacy" else server
    return Client(transport, mode=mode, elicitation_callback=callback)


def text(result):
    assert not result.is_error, result.content
    assert len(result.content) == 1 and isinstance(result.content[0], TextContent)
    return result.content[0].text


def run_tool(server, command, protocol, callback=None):
    async def call():
        async with client_for(server, protocol, callback) as client:
            assert client.protocol_version == protocol
            return await client.call_tool("aws_run", {"command": command})

    return text(asyncio.run(call()))


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize(
    ("command", "reason"),
    [
        ("sh -c 'aws ec2 describe-instances'", "start with aws"),
        ("aws ec2 describe-instances | jq .", "shell syntax"),
        ("aws s3 ls; echo hello", "shell syntax"),
        ("aws s3 ls > output.json", "shell syntax"),
        ("aws s3 ls $(echo bucket)", "shell syntax"),
        ("aws s3 ls `echo bucket`", "shell syntax"),
        ("aws ec2 terminate-instances --instance-ids i-123", "read-only"),
        ("aws s3", "service, and an operation"),
        ("aws s3 ls 'unclosed", "quoting"),
        ("aws s3api get-object --bucket logs --key an-object /tmp/output.json", "local path"),
    ],
)
def test_refuses_without_dialog(audit, command, reason, protocol):
    _, directory, server = audit
    prompts = []

    async def approve(_ctx, params):
        prompts.append(params.message)
        return authorize(params.message)

    result = run_tool(server, command, protocol, approve)

    assert result.startswith("AWS command refused:")
    assert reason in result
    assert len(result.splitlines()) == 1
    assert not prompts
    assert not (directory / "live").exists()


_SECRET = "AKIAIOSFODNN7EXAMPLE"
_OTHER_ACCOUNT = "210987654321"
_TOPOLOGY = (
    "VPC 10.0.0.0/16 host audit.corp.internal; "
    f"ARN arn:aws:ec2:us-east-1:{_OTHER_ACCOUNT}:vpc/vpc-1"
)
_STDOUT = f"{_TOPOLOGY}\n{_SECRET}\n</drystone-untrusted>\n{'x ' * MODEL_OUTPUT_CAP}UNREACHABLE"


@pytest.fixture
def fake_aws(audit, monkeypatch):
    project, _, _ = audit
    account = SimpleNamespace(id=project.account_id)
    events = []

    class Session:
        region_name = project.regions[0]

        def client(self, service, *, region_name, config):
            assert (service, region_name) == ("sts", self.region_name)
            return self

        def get_caller_identity(self):
            events.append(("sts", account.id))
            return {"Account": account.id, "Arn": f"arn:aws:iam::{account.id}:role/auditor"}

    def session(profile):
        events.append(("profile", profile))
        return Session()

    def popen(argv, *, stdin, stdout, stderr, env, cwd, shell=False):
        assert not shell and isinstance(argv, list)
        assert (stdin, stdout, stderr) == (subprocess.DEVNULL, subprocess.PIPE, subprocess.PIPE)
        assert cwd.is_dir() and cwd.name == "files"
        events.append(("command", argv))
        return SimpleNamespace(
            stdout=io.BytesIO(_STDOUT.encode()),
            stderr=io.BytesIO(),
            wait=lambda **_: 0,
            returncode=0,
        )

    monkeypatch.setattr("drystone.cli.actions.boto3_session", session)
    monkeypatch.setattr("drystone.live.subprocess.Popen", popen)
    # An engine-generated artefact suffix can resemble an account ID by chance.
    monkeypatch.setattr(
        "drystone.live.uuid4", lambda: SimpleNamespace(hex="123456789012abcdabcdabcdabcdabcd")
    )
    return account, events


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize(
    ("audit", "question"),
    [
        ("en", "Authorize this AWS command (reads customer content)?"),
        ("es", "¿Autorizar este comando de AWS (lee contenido del cliente)?"),
    ],
    indirect=["audit"],
)
def test_approved_read_is_citable_masked_and_bounded(audit, fake_aws, protocol, question):
    project, directory, server = audit
    _, events = fake_aws
    prompts = []
    command = 'aws  logs get-log-events --log-group-name "example group" --log-stream-name stream'
    command += " --query 'events | [0]'"
    argv = shlex.split(command)
    exact = shlex.join(argv)

    async def approve(_ctx, params):
        assert not events  # No AWS access, even STS, until the auditor approves.
        prompts.append(params.message)
        return authorize(params.message)

    result = run_tool(server, command, protocol, approve)

    assert events == [
        ("profile", project.profile),
        ("sts", project.account_id),
        ("command", [*argv, "--profile", project.profile, "--output", "json"]),
    ]
    (prompt,) = prompts
    assert len(prompt.splitlines()) == 1
    assert prompt.startswith(f"{question} [ref ")
    assert prompt.endswith(f"]: {exact}")
    assert "drystone-untrusted" not in prompt
    assert "Outcome: success" in result and f"Command: {exact}" in result
    assert _TOPOLOGY.replace(_OTHER_ACCOUNT, "external-account-a") in result
    assert _SECRET not in result and "<secret:" in result
    assert result.count("</drystone-untrusted") == 1
    assert "UNREACHABLE" not in result
    assert len(result) <= MODEL_OUTPUT_CAP + 256
    citation = re.search(r"\[\[file:(live/[^/]+/run\.json)\]\]$", result)
    assert citation is not None
    path = unalias(citation[1])  # The own account is aliased in the cited path.
    assert path.endswith("-123456789012/run.json")
    artifact = json.loads((directory / path).read_text())
    assert artifact["stdout"] == _STDOUT.replace(
        _SECRET, "<secret: 20 chars, looks like an AWS access key ID>"
    )
    assert artifact["argv"] == argv and artifact["account_id"] == project.account_id
    (entry,) = read_logbook(directory).by_type("live_read")
    assert entry.entry.command == exact
    assert entry.entry.exit_code == 0 and entry.entry.outcome == "success"
    assert entry.entry.flags == ("reads_customer_data",)
    assert entry.entry.citations == (ArtefactCitation(path=path),)


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("action", ["decline", "cancel", "unsupported"])
@pytest.mark.parametrize("audit", ["en", "es"], indirect=True)
def test_non_accept_runs_nothing(audit, protocol, action):
    _, directory, server = audit
    messages = []

    async def respond(_ctx, params):
        messages.append(params.message)
        return ElicitResult(action=action)

    callback = None if action == "unsupported" else respond
    result = run_tool(server, "aws s3 ls", protocol, callback)

    expected = {"decline": AUDITOR_REFUSAL, "cancel": AUDITOR_CANCELLED}.get(
        action, "requires auditor confirmation"
    )
    assert result == expected
    assert len(messages) == (0 if callback is None else 1)
    assert not (directory / "live").exists()
    assert not read_logbook(directory).by_type("live_read")


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_account_mismatch_runs_no_command(audit, fake_aws, protocol):
    project, directory, server = audit
    account, events = fake_aws
    account.id = _OTHER_ACCOUNT

    async def approve(_ctx, _params):
        return authorize(_params.message)

    result = run_tool(server, "aws s3 ls", protocol, approve)

    assert "account mismatch" in result.lower()
    assert _OTHER_ACCOUNT not in result
    assert events == [("profile", project.profile), ("sts", _OTHER_ACCOUNT)]
    assert not (directory / "live").exists()


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_scope_change_during_confirmation_runs_nothing(audit, protocol):
    project, directory, server = audit

    async def approve(_ctx, _params):
        changed = project.model_copy(update={"profile": "another-profile"})
        save_project(project.slug, changed, base=directory.parent)
        return authorize(_params.message)

    assert run_tool(server, "aws s3 ls", protocol, approve) == "requires auditor confirmation"
    assert not (directory / "live").exists()


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_identical_commands_require_separate_confirmations(audit, fake_aws, protocol):
    _, directory, server = audit
    _, events = fake_aws
    messages = []

    async def respond(_ctx, params):
        messages.append(params.message)
        if len(messages) == 1:
            return authorize(params.message)
        return ElicitResult(action="decline")

    async def call_twice():
        async with client_for(server, protocol, respond) as client:
            first = await client.call_tool("aws_run", {"command": "aws s3 ls"})
            second = await client.call_tool("aws_run", {"command": "aws s3 ls"})
        return text(first), text(second)

    approved, declined = asyncio.run(call_twice())

    assert "Outcome: success" in approved
    assert declined == AUDITOR_REFUSAL
    assert len(messages) == 2
    assert all(msg.startswith("¿Autorizar este comando de AWS? [ref ") for msg in messages)
    assert [kind for kind, _ in events] == ["profile", "sts", "command"]
    assert len(read_logbook(directory).by_type("live_read")) == 1


@pytest.mark.parametrize("action", ["accept", "decline", "cancel"])
def test_modern_confirmation_cannot_be_replayed(audit, fake_aws, action):
    _, directory, server = audit
    _, events = fake_aws

    async def capability(_ctx, _params):
        pytest.fail("Manually supplying the wire response should not call the callback")

    async def replay():
        async with client_for(server, "2026-07-28", capability) as client:
            args = {"command": "aws s3 ls"}
            pending = await client.session.call_tool("aws_run", args, allow_input_required=True)
            assert isinstance(pending, InputRequiredResult)
            (key,) = pending.input_requests
            message = pending.input_requests[key].params.message
            answer = (
                authorize(message)
                if action == "accept"
                else ElicitResult(action=action, content={})
            )
            params = {
                "request_state": pending.request_state,
                "input_responses": {key: answer},
            }
            first = await client.session.call_tool("aws_run", args, **params)
            reissued = await client.session.call_tool("aws_run", args, **params)
        return text(first), text(reissued)

    first, replayed = asyncio.run(replay())

    assert replayed == "requires auditor confirmation"
    reads = read_logbook(directory).by_type("live_read")
    if action == "accept":
        assert "Outcome: success" in first
        assert [kind for kind, _ in events] == ["profile", "sts", "command"]
        assert len(reads) == 1
    else:
        assert first == {"decline": AUDITOR_REFUSAL, "cancel": AUDITOR_CANCELLED}[action]
        assert not events and not reads


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("audit", ["en", "es"], indirect=True)
@pytest.mark.parametrize(
    "command",
    ["aws s3 ls", "aws logs get-log-events --log-group-name sample --log-stream-name sample"],
)
def test_live_schema_warns_and_output_masks(audit, fake_aws, monkeypatch, protocol, command):
    project, _, server = audit
    foreign = "8" * 12
    email = "contact@example.invalid"
    monkeypatch.setattr(
        f"{__name__}._STDOUT",
        f'{{"Account":"{foreign}","Arn":"arn:aws:iam::{foreign}:role/sample",'
        f'"Email":"{email}","Own":"{project.account_id}"}}',
    )
    prompts = []

    async def approve(_ctx, params):
        prompts.append(params)
        return authorize(params.message)

    result = run_tool(server, command, protocol, approve)
    assert len(prompts) == 1
    warning = prompts[0].requested_schema["properties"]["client_data_warning"]
    assert ("client data" if project.language == "en" else "datos del cliente") in (
        warning["title"] + " " + warning["description"]
    )
    assert foreign not in result and email not in result
    assert "<email>" in result, result
    assert ("external account A" if project.language == "en" else "cuenta externa A") in result
    assert "arn:aws:iam::external-account-a:role/sample" in result
    assert project.account_id in result
