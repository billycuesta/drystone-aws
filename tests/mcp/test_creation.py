import asyncio
from dataclasses import replace

import pytest
from mcp.types import ElicitResult, TextContent

from drystone.ai.config import AIConfig, save_config
from drystone.cli import actions
from drystone.mcp.server import build_server
from drystone.project.models import FRAMEWORKS, slugify
from drystone.project.store import create_project, load_project
from tests.mcp.test_confirm import (
    AUDITOR_CANCELLED,
    AUDITOR_REFUSAL,
    AUDITOR_UNAUTHORIZED,
    CONFIRMATION_PROTOCOLS,
    call_text,
    confirmation_client,
)
from tests.project.test_project_store import make_project

_NAME = "Northwind PCI Review"
_SLUG = slugify(_NAME)
_PROFILE = "northwind-readonly"
_SECRET = "AKIAIOSFODNN7EXAMPLE"
_IDENTITY = actions.Identity(
    account_id="123456789012",
    partition="aws-us-gov",
    arn=f"arn:aws-us-gov:iam::123456789012:role/{_SECRET}",
)


@pytest.fixture
def pending_server(tmp_path, monkeypatch):
    def fake_profiles():
        return [_PROFILE, "second-audit"]

    def fake_session(profile):
        assert profile == _PROFILE
        return (profile, _SECRET)

    def fake_identity(session):
        assert session == (_PROFILE, _SECRET)
        return _IDENTITY

    monkeypatch.setattr(actions, "available_profiles", fake_profiles)
    monkeypatch.setattr(actions, "boto3_session", fake_session)
    monkeypatch.setattr(actions, "resolve_identity", fake_identity)
    return build_server(_SLUG, base=tmp_path, pending=True, name=_NAME)


async def _text(client, tool, arguments=None):
    result = await client.call_tool(tool, arguments)
    assert not result.is_error, result.content
    return "\n".join(part.text for part in result.content if isinstance(part, TextContent))


_call = call_text


def _approval(message):
    return {"decision": "accept"}


def test_aws_profiles_returns_only_names(pending_server):
    result = _call(pending_server, "aws_profiles")

    assert result.splitlines()[1:-1] == [_PROFILE, "second-audit"]
    assert _SECRET not in result


def test_aws_profiles_masks_credentials_in_profile_names(pending_server, monkeypatch):
    monkeypatch.setattr(actions, "available_profiles", lambda: [_PROFILE, _SECRET])

    result = _call(pending_server, "aws_profiles")

    assert _PROFILE in result
    assert _SECRET not in result


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_accept_creates_project_using_sts_identity_and_unblocks_same_connection(
    pending_server, tmp_path, protocol
):
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        assert not (tmp_path / _SLUG).exists()
        return ElicitResult(action="accept", content=_approval(params.message))

    async def create_and_read():
        async with confirmation_client(pending_server, protocol, callback=answer) as client:
            assert client.protocol_version == protocol
            before = await _text(client, "project_status")
            created = await _text(client, "project_create", {"profile": _PROFILE})
            after = await _text(client, "project_status")
            duplicate = await _text(client, "project_create", {"profile": _PROFILE})
        return before, created, after, duplicate

    before, created, after, duplicate = asyncio.run(create_and_read())

    assert before == "Project not created yet; use project_create"
    assert created == "Project created."
    assert duplicate == "Project already exists."
    assert f"Project: {_NAME}" in after
    assert f"Account: {_IDENTITY.account_id}" in after
    assert after.startswith('<drystone-untrusted nonce="')
    (confirmation,) = messages
    assert "drystone-untrusted" not in confirmation
    assert confirmation.splitlines()[:1] == [
        f"Create project for AWS account {_IDENTITY.account_id} with profile {_PROFILE}?"
    ]
    assert confirmation.splitlines()[1:3] == [
        f"Partition: {_IDENTITY.partition}",
        f"Framework: {FRAMEWORKS[0]}",
    ]
    assert confirmation.splitlines()[3].startswith("Reference: ")
    assert confirmation.splitlines()[4:6] == [f'Name: "{_NAME}"', f"Slug: {_SLUG}"]
    assert _SECRET not in confirmation + created + after + duplicate
    assert _IDENTITY.arn not in confirmation
    saved = load_project(_SLUG, base=tmp_path)
    assert (saved.name, saved.slug, saved.profile) == (_NAME, _SLUG, _PROFILE)
    assert (saved.account_id, saved.partition) == (_IDENTITY.account_id, _IDENTITY.partition)
    assert saved.framework == FRAMEWORKS[0]
    assert saved.regions == ()


@pytest.mark.parametrize(
    ("saved_language", "expected"), [("es", "es"), ("en", "en"), ("fr", "en"), (None, "en")]
)
def test_creation_persists_the_project_language_default(
    pending_server, tmp_path, monkeypatch, saved_language, expected
):
    monkeypatch.setenv("LC_ALL", "es_ES.UTF-8")
    if saved_language is not None:
        save_config(AIConfig(language=saved_language))

    messages = []

    async def accept(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="accept", content=_approval(params.message))

    assert (
        _call(pending_server, "project_create", {"profile": _PROFILE}, callback=accept)
        == "Project created."
    )
    (message,) = messages
    if expected == "es":
        assert message.splitlines()[:1] == [
            f"¿Crear el proyecto para la cuenta de AWS {_IDENTITY.account_id} "
            f"con el perfil {_PROFILE}?"
        ]
        assert message.splitlines()[1:3] == [
            f"Partición: {_IDENTITY.partition}",
            f"Marco de auditoría: {FRAMEWORKS[0]}",
        ]
        assert message.splitlines()[3].startswith("Referencia: ")
        assert message.splitlines()[4:6] == [f'Nombre: "{_NAME}"', f"Identificador: {_SLUG}"]
    else:
        assert message.splitlines()[0].startswith(
            f"Create project for AWS account {_IDENTITY.account_id} with profile {_PROFILE}?"
        )
    assert load_project(_SLUG, base=tmp_path).language == expected


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.usefixtures("pending_server")
def test_creation_dialog_quotes_and_masks_name(tmp_path, protocol):
    name = f'Northwind\n"PCI" {_SECRET}'
    slug = slugify(name)
    server = build_server(slug, base=tmp_path, pending=True, name=name)
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="decline")

    result = _call(
        server, "project_create", {"profile": _PROFILE}, callback=answer, protocol=protocol
    )

    assert result == AUDITOR_REFUSAL
    (message,) = messages
    name_line, slug_line = message.splitlines()[4:6]
    assert name_line.startswith(r'Name: "Northwind \"PCI\" <secret:')
    assert name_line.endswith('>"')
    assert slug_line == "Slug: [redacted]"
    assert _SECRET not in message
    assert _SECRET.lower() not in message
    assert not (tmp_path / slug).exists()


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("action", ["decline", "cancel", "unsupported", "malformed"])
@pytest.mark.parametrize("language", ["en", "es"])
def test_creation_fails_closed_without_acceptance(
    pending_server, tmp_path, action, protocol, language
):
    save_config(AIConfig(language=language))
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="accept" if action == "malformed" else action)

    result = _call(
        pending_server,
        "project_create",
        {"profile": _PROFILE},
        callback=None if action == "unsupported" else answer,
        protocol=protocol,
    )

    expected = {"decline": AUDITOR_REFUSAL, "cancel": AUDITOR_CANCELLED}.get(
        action, "requires auditor confirmation"
    )
    assert result == expected
    assert len(messages) == (0 if action == "unsupported" else 1)
    if messages:
        assert (
            messages[0]
            .splitlines()[0]
            .startswith("¿Crear el proyecto" if language == "es" else "Create project")
        )
    assert not (tmp_path / _SLUG).exists()


def test_creation_refuses_unknown_profile(pending_server, tmp_path):
    result = _call(pending_server, "project_create", {"profile": "not-a-profile"})

    assert result == "Unknown AWS profile."
    assert not (tmp_path / _SLUG).exists()


def test_creation_refuses_unsupported_framework(pending_server, tmp_path):
    result = _call(pending_server, "project_create", {"profile": _PROFILE, "framework": "unknown"})

    assert result == "Unsupported audit framework."
    assert not (tmp_path / _SLUG).exists()


@pytest.mark.parametrize("failure", ["available_profiles", "boto3_session", "resolve_identity"])
def test_creation_never_returns_session_or_credentials(
    pending_server, monkeypatch, tmp_path, failure
):
    def fail(*args):
        raise RuntimeError(f"synthetic provider failure: {_SECRET}")

    monkeypatch.setattr(actions, failure, fail)
    result = _call(pending_server, "project_create", {"profile": _PROFILE})

    expected = (
        "Could not list AWS profiles."
        if failure == "available_profiles"
        else "Could not verify the AWS account through STS."
    )
    assert _SECRET not in result
    assert result == expected
    assert not (tmp_path / _SLUG).exists()


def test_aws_profiles_returns_plain_error(pending_server, monkeypatch):
    def fail():
        raise RuntimeError(f"synthetic provider failure: {_SECRET}")

    monkeypatch.setattr(actions, "available_profiles", fail)

    assert _call(pending_server, "aws_profiles") == "Could not list AWS profiles."


def test_creation_rejects_invalid_sts_identity(pending_server, monkeypatch, tmp_path):
    monkeypatch.setattr(
        actions, "resolve_identity", lambda session: replace(_IDENTITY, account_id="not-an-account")
    )

    result = _call(pending_server, "project_create", {"profile": _PROFILE})

    assert result == "Could not verify the AWS account through STS."
    assert not (tmp_path / _SLUG).exists()


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_creation_refuses_a_project_created_during_confirmation(pending_server, tmp_path, protocol):
    existing = make_project(slug=_SLUG, name="Another audit")

    async def answer(ctx, params):
        create_project(existing, base=tmp_path)
        return ElicitResult(action="accept", content=_approval(params.message))

    result = _call(
        pending_server, "project_create", {"profile": _PROFILE}, callback=answer, protocol=protocol
    )

    assert result == "Project already exists."
    assert load_project(_SLUG, base=tmp_path) == existing


def test_creation_rejects_changed_sts_scope_on_resume(pending_server, tmp_path, monkeypatch):
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        changed = replace(_IDENTITY, account_id="210987654321")
        monkeypatch.setattr(actions, "resolve_identity", lambda session: changed)
        return ElicitResult(action="accept", content=_approval(params.message))

    result = _call(
        pending_server,
        "project_create",
        {"profile": _PROFILE},
        callback=answer,
        protocol="2026-07-28",
    )

    assert result == "requires auditor confirmation"
    assert len(messages) == 1
    assert not (tmp_path / _SLUG).exists()


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize(
    "content",
    [{}, {"decision": "decline"}, {"decision": "accept", "reference": "wrong"}],
)
def test_creation_rejects_empty_or_declined_accept(pending_server, tmp_path, protocol, content):
    async def answer(ctx, params):
        return ElicitResult(action="accept", content=content)

    assert (
        _call(
            pending_server,
            "project_create",
            {"profile": _PROFILE},
            callback=answer,
            protocol=protocol,
        )
        == AUDITOR_UNAUTHORIZED
    )
    assert not (tmp_path / _SLUG).exists()


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_creation_requires_explicit_decision(pending_server, tmp_path, language, protocol):
    save_config(AIConfig(language=language))

    async def answer(ctx, params):
        schema = params.requested_schema
        choice = schema["properties"]["decision"]
        assert choice["enum"] == ["accept", "decline"]
        assert choice["default"] == "decline"
        assert choice["title"] == ("Decisión" if language == "es" else "Decision")
        (shown,) = [
            line
            for line in params.message.splitlines()
            if line.startswith(("Referencia: ", "Reference: "))
        ]
        assert schema["properties"]["reference"]["default"] == shown.split(": ", 1)[1]
        assert schema["properties"]["decision"]["default"] == "decline"
        return ElicitResult(action="accept", content={})

    assert (
        _call(
            pending_server,
            "project_create",
            {"profile": _PROFILE},
            callback=answer,
            protocol=protocol,
        )
        == AUDITOR_UNAUTHORIZED
    )
    assert not (tmp_path / _SLUG).exists()
