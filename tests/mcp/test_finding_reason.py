"""Optional auditor reason on the accept decision."""

import pytest

from drystone.logbook.models import Finding
from drystone.logbook.store import read_logbook
from tests.mcp import test_findings
from tests.mcp.test_confirm import CONFIRMATION_PROTOCOLS, authorize, call_text

audit = test_findings.audit
propose = test_findings.propose
REASON = "Synthetic reason: accepted on the cited inventory"


def _accept_with(server, directory, protocol, content, schemas):
    finding_id = propose(directory, "Reasoned observation")

    async def answer(ctx, params):
        schemas.append(params.requested_schema)
        return authorize(params.message, **content)

    result = call_text(
        server, "finding_accept", {"finding_id": finding_id}, callback=answer, protocol=protocol
    )
    return finding_id, result


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_accept_dialog_offers_optional_reason_and_records_it(audit, protocol):
    directory, server = audit
    schemas = []
    finding_id, result = _accept_with(server, directory, protocol, {"reason": REASON}, schemas)

    assert "accepted" in result
    (schema,) = schemas
    assert "reason" in schema["properties"]
    assert "reason" not in schema.get("required", [])
    (current,) = read_logbook(directory).by_type("finding")
    entry = current.entry
    assert isinstance(entry, Finding)
    assert (entry.finding_id, entry.reason) == (finding_id, REASON)


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_accept_without_reason_is_unchanged(audit, protocol):
    directory, server = audit
    schemas = []
    finding_id, result = _accept_with(server, directory, protocol, {}, schemas)

    assert "accepted" in result
    (current,) = read_logbook(directory).by_type("finding")
    entry = current.entry
    assert isinstance(entry, Finding)
    assert (entry.finding_id, entry.reason, entry.confirmed_by_auditor) == (
        finding_id,
        None,
        True,
    )


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_blank_reason_is_stored_as_absent(audit, protocol):
    directory, server = audit
    _, result = _accept_with(server, directory, protocol, {"reason": "   "}, [])

    assert "accepted" in result
    (current,) = read_logbook(directory).by_type("finding")
    assert current.entry.reason is None


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_reason_is_masked_and_bounded(audit, protocol):
    directory, server = audit
    private = "/Users/example/private/audit-notes.txt"
    _, result = _accept_with(
        server,
        directory,
        protocol,
        {"reason": f"Kept {private} " + "x" * 900},
        [],
    )

    assert "accepted" in result
    (current,) = read_logbook(directory).by_type("finding")
    reason = current.entry.reason
    assert reason is not None
    assert private not in reason
    assert len(reason) <= 500


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_reason_without_decision_still_does_not_authorize(audit, protocol):
    directory, server = audit
    finding_id = propose(directory, "Undecided observation")

    async def answer(ctx, params):
        from mcp.types import ElicitResult

        return ElicitResult(action="accept", content={"reason": REASON})

    result = call_text(
        server, "finding_accept", {"finding_id": finding_id}, callback=answer, protocol=protocol
    )

    assert "accepted" not in result
    assert not read_logbook(directory).by_type("finding")
