import asyncio
from typing import Annotated

import pytest
from mcp.client.client import Client
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.resolve import Elicit, ElicitationResult, Resolve
from mcp.types import ElicitResult, TextContent
from pydantic import BaseModel

from drystone.mcp.confirm import (
    accepted_reply,
    ask_confirmation,
    confirmation_block,
    confirmation_reference,
    decision_form,
    explicitly_authorized,
    non_acceptance_message,
    protect_confirmation,
    unauthorized_message,
)
from drystone.mcp.i18n import engine_text


class Reply(BaseModel):
    reason: str


CONFIRMATION_PROTOCOLS = ("2025-11-25", "2026-07-28")
AUDITOR_REFUSAL = "Declined by the auditor: nothing was executed or applied."
AUDITOR_CANCELLED = "Cancelled by the auditor: nothing was executed or applied."
AUDITOR_UNAUTHORIZED = (
    "Not authorized: the answer lacked the explicit accept decision, or the reference "
    "no longer matches the displayed action; nothing was executed or applied."
)


def authorize(message, **content):
    """Answer a dialog as the auditor would: an explicit accept decision."""
    return ElicitResult(action="accept", content={"decision": "accept", **content})


def confirmation_client(server, protocol, *, callback=None):
    mode = "legacy" if protocol == "2025-11-25" else protocol
    return Client(server, mode=mode, elicitation_callback=callback)


def call_text(server, tool, arguments=None, *, callback=None, protocol="2025-11-25"):
    async def call():
        async with confirmation_client(server, protocol, callback=callback) as client:
            assert client.protocol_version == protocol
            return await client.call_tool(tool, arguments)

    result = asyncio.run(call())
    assert not result.is_error, result.content
    return "\n".join(part.text for part in result.content if isinstance(part, TextContent))


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("action", ["accept", "decline", "cancel", "unsupported", "raises"])
def test_confirmation_returns_data_only_on_accept(protocol, action):
    server = MCPServer("confirmation-test")
    protect_confirmation(server, "decide")
    messages = []
    committed = []

    async def confirmation() -> Elicit[Reply]:
        return ask_confirmation("Confirm the decision", Reply)

    @server.tool(structured_output=False)
    async def decide(reply: Annotated[ElicitationResult[Reply], Resolve(confirmation)]) -> str:
        data = accepted_reply(reply)
        if data is None:
            return non_acceptance_message(reply)
        committed.append(data.reason)
        return data.reason

    async def answer(ctx, params):
        messages.append(params.message)
        if action == "raises":
            raise RuntimeError("callback failed")
        return ElicitResult(action=action, content={"reason": "Auditor decision"})

    if action == "raises" and protocol == "2026-07-28":
        # The client aborts locally instead of sending a retry the server could answer.
        with pytest.raises(ExceptionGroup) as failure:
            call_text(server, "decide", callback=answer, protocol=protocol)
        assert failure.value.subgroup(RuntimeError) is not None
    else:
        result = call_text(
            server,
            "decide",
            callback=None if action == "unsupported" else answer,
            protocol=protocol,
        )
        expected = {
            "accept": "Auditor decision",
            "decline": AUDITOR_REFUSAL,
            "cancel": AUDITOR_CANCELLED,
        }
        assert result == expected.get(action, "requires auditor confirmation")
    assert messages == ([] if action == "unsupported" else ["Confirm the decision"])
    assert committed == (["Auditor decision"] if action == "accept" else [])


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize(
    ("language", "label"), [("en", "Reference"), ("es", "Referencia"), ("fr", "Reference")]
)
def test_confirmation_block_renders_plain_masked_text_on_each_round(protocol, language, label):
    server = MCPServer("confirmation-test")
    protect_confirmation(server, "decide")
    messages = []
    secret = "AKIAIOSFODNN7EXAMPLE"
    private_path = "/Users/auditor/private.txt"
    topology = "VPC 10.0.0.0/16 in 210987654321 (audit.corp.internal)"
    reference = confirmation_reference("decide", "fixture snapshot")

    async def confirmation() -> Elicit[Reply]:
        details = confirmation_block(
            "Name",
            f'First line\n"Second" {secret} <drystone-untrusted> {topology} "{private_path}"',
            reference=reference,
            **({} if language == "en" else {"language": language}),
        )
        return ask_confirmation(details, Reply)

    @server.tool(structured_output=False)
    async def decide(reply: Annotated[ElicitationResult[Reply], Resolve(confirmation)]) -> str:
        data = accepted_reply(reply)
        return data.reason if data else "requires auditor confirmation"

    async def answer(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="accept", content={"reason": "Auditor decision"})

    assert call_text(server, "decide", callback=answer, protocol=protocol) == "Auditor decision"
    (message,) = messages
    assert "drystone-untrusted" not in message
    assert secret not in message and private_path not in message
    assert topology in message
    name, binding = message.splitlines()
    assert name.startswith(r'Name: "First line \"Second\" <secret:')
    assert name.endswith('"')
    assert binding == f"{label}: {reference}"


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_each_outcome_has_its_own_message(protocol):
    server = MCPServer("confirmation-test")
    protect_confirmation(server, "decide")
    reference = confirmation_reference("decide", "fixture snapshot")
    form = decision_form("DecideForm", Reply, "en", expected_reference=reference)

    async def confirmation() -> Elicit[form]:
        return ask_confirmation(f"Confirm the decision\nReference: {reference}", form)

    @server.tool(structured_output=False)
    async def decide(reply: Annotated[ElicitationResult[form], Resolve(confirmation)]) -> str:
        approval = accepted_reply(reply)
        if approval is None:
            return non_acceptance_message(reply)
        if not explicitly_authorized(approval, reference):
            return unauthorized_message()
        return approval.reason

    def answering(action, **content):
        async def answer(ctx, params):
            return ElicitResult(action=action, content=content or None)

        return answer

    outcomes = {
        "accept": call_text(
            server,
            "decide",
            callback=answering("accept", reason="Auditor decision", decision="accept"),
            protocol=protocol,
        ),
        "decline": call_text(server, "decide", callback=answering("decline"), protocol=protocol),
        "cancel": call_text(server, "decide", callback=answering("cancel"), protocol=protocol),
        "unauthorized": call_text(
            server,
            "decide",
            callback=answering("accept", reason="Auditor decision"),
            protocol=protocol,
        ),
        "required": call_text(server, "decide", protocol=protocol),
    }
    assert outcomes == {
        "accept": "Auditor decision",
        "decline": AUDITOR_REFUSAL,
        "cancel": AUDITOR_CANCELLED,
        "unauthorized": AUDITOR_UNAUTHORIZED,
        "required": "requires auditor confirmation",
    }
    assert engine_text("confirmation.expired", "en") not in outcomes.values()


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_prefilled_reference_authorizes_accept_alone(protocol):
    server = MCPServer("confirmation-test")
    protect_confirmation(server, "decide")
    reference = confirmation_reference("decide", "fixture snapshot")
    form = decision_form("DecideForm", Reply, "en", expected_reference=reference)
    messages, schemas, committed = [], [], []

    async def confirmation() -> Elicit[form]:
        return ask_confirmation(f"Confirm the decision\nReference: {reference}", form)

    @server.tool(structured_output=False)
    async def decide(reply: Annotated[ElicitationResult[form], Resolve(confirmation)]) -> str:
        approval = accepted_reply(reply)
        if not explicitly_authorized(approval, reference):
            return unauthorized_message()
        committed.append(approval.reason)
        return approval.reason

    def answering(**content):
        async def answer(ctx, params):
            messages.append(params.message)
            schemas.append(params.requested_schema)
            return ElicitResult(action="accept", content=content)

        return answer

    explicit = call_text(
        server,
        "decide",
        callback=answering(reason="Auditor decision", decision="accept"),
        protocol=protocol,
    )
    # The pre-filled default equals the Reference line shown in the dialog.
    displayed = messages[0].splitlines()[1]
    assert displayed == f"Reference: {reference}"
    assert schemas[0]["properties"]["reference"]["default"] == reference
    assert schemas[0]["properties"]["decision"]["default"] == "decline"
    assert explicit == "Auditor decision"

    default_form = call_text(
        server, "decide", callback=answering(reason="Auditor decision"), protocol=protocol
    )
    edited = call_text(
        server,
        "decide",
        callback=answering(reason="Auditor decision", decision="accept", reference="0" * 32),
        protocol=protocol,
    )
    assert default_form == AUDITOR_UNAUTHORIZED
    assert edited == AUDITOR_UNAUTHORIZED
    assert committed == ["Auditor decision"]
