import asyncio
import json
from contextlib import asynccontextmanager

import pytest
from anyio.abc import ObjectReceiveStream
from mcp.client._memory import InMemoryTransport
from mcp.client.client import Client
from mcp.types import ElicitResult, JSONRPCResponse

from drystone.logbook.store import read_logbook
from drystone.mcp.scribe.extract import extract_pending
from tests.mcp.test_reading import untrusted_payload
from tests.mcp.test_scribe_extract import _archive, _backend
from tests.mcp.test_scribe_phase_evidence import _review
from tests.mcp.test_scribe_refusals import _project

_REFUSAL = "Could not mark 1.3 as addressed: reviewed item requires collected evidence"


class _RecordingStream(ObjectReceiveStream):
    def __init__(self, stream, replies):
        self.stream = stream
        self.replies = replies

    @property
    def last_context(self):
        return self.stream.last_context

    async def receive(self):
        item = await self.stream.receive()
        if not isinstance(item, Exception) and isinstance(item.message, JSONRPCResponse):
            # Record the server's outbound message before Client parses its tool result.
            # Use the stdio transport's JSON encoding so explicit nulls stay visible.
            self.replies.append(
                json.loads(item.message.model_dump_json(by_alias=True, exclude_unset=True))
            )
        return item

    async def aclose(self):
        await self.stream.aclose()


class _RecordingTransport(InMemoryTransport):
    def __init__(self, server):
        super().__init__(server)
        self.replies = []

    @asynccontextmanager
    async def _connect(self):
        async with super()._connect() as (incoming, outgoing):
            yield _RecordingStream(incoming, self.replies), outgoing


def _assert_no_null(value, path):
    assert value is not None, f"Unexpected null at {path}"
    if isinstance(value, dict):
        for key, child in value.items():
            _assert_no_null(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _assert_no_null(child, f"{path}[{index}]")


def _strict_content(reply):
    assert reply["jsonrpc"] == "2.0"
    result = reply["result"]
    assert not result.get("isError"), result
    content = result["content"]
    _assert_no_null(content, "result.content")
    return content


async def _call_on_wire(client, transport, tool, arguments=None):
    start = len(transport.replies)
    await client.call_tool(tool, arguments)
    # The client may also list tools to look up the result schema.
    (reply,) = (reply for reply in transport.replies[start:] if "content" in reply["result"])
    return reply


@pytest.fixture
def pending_refusal(tmp_path):
    directory, _, server = _project(tmp_path)
    _archive(directory, text="Record 1.3 without evidence.")
    extract_pending(directory, _backend(_review()))
    assert not read_logbook(directory).by_type("item_reviewed")
    return directory, server


def test_dialog_confirmed_closure_appends_refusal_to_strict_plain_data_result(pending_refusal):
    directory, server = pending_refusal
    dialogs = []
    transport = _RecordingTransport(server)

    async def confirm(ctx, params):
        dialogs.append(params.message)
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    async def call():
        async with Client(transport, mode="legacy", elicitation_callback=confirm) as client:
            assert client.protocol_version == "2025-11-25"
            closure_reply = await _call_on_wire(client, transport, "phase_close")
            status_reply = await _call_on_wire(client, transport, "project_status")
        return closure_reply, status_reply

    closure_reply, status_reply = asyncio.run(call())
    (dialog,) = dialogs
    assert dialog.startswith("Close Phase 1")
    assert read_logbook(directory).by_type("phase_closed")
    closure, notice = _strict_content(closure_reply)
    (next_status,) = _strict_content(status_reply)
    assert closure["text"] == (
        "phase-1 closed. Confirmation dialog shown; the auditor chose to close."
    )
    assert 'source="scribe refusal notice">' in notice["text"]
    assert untrusted_payload(notice["text"]) == _REFUSAL
    assert _REFUSAL not in next_status["text"]


def test_phase_alias_rejection_appends_refusal_to_strict_model_result(pending_refusal):
    _, server = pending_refusal
    transport = _RecordingTransport(server)

    async def call():
        async with Client(transport, mode="legacy") as client:
            return await _call_on_wire(client, transport, "phase_reopen", {"phase_id": "missing"})

    rejection, notice = _strict_content(asyncio.run(call()))
    # The alias middleware returns a CallToolResult model before the tool itself runs.
    assert "Unknown or unavailable phase identifier." in rejection["text"]
    assert untrusted_payload(notice["text"]) == _REFUSAL


def test_project_status_merges_refusal_into_strict_plain_data_result(pending_refusal):
    _, server = pending_refusal
    transport = _RecordingTransport(server)

    async def call():
        async with Client(transport, mode="legacy") as client:
            return await _call_on_wire(client, transport, "project_status")

    (status,) = _strict_content(asyncio.run(call()))
    assert 'source="project status">' in status["text"]
    assert untrusted_payload(status["text"]).startswith(f"{_REFUSAL}\n\nProject:")
