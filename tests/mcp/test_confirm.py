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
    non_acceptance_message,
    protect_confirmation,
)


class Reply(BaseModel):
    reason: str


CONFIRMATION_PROTOCOLS = ("2025-11-25", "2026-07-28")
AUDITOR_REFUSAL = "Declined by the auditor: nothing was executed or applied."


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
            "cancel": AUDITOR_REFUSAL,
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
