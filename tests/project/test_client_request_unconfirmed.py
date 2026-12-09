from datetime import UTC, datetime

import pytest

from drystone.collect.base import CollectionContext, Collector
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.logbook.models import LogbookError
from drystone.logbook.store import append, read_logbook
from drystone.project.coverage import CoverageLine, propose_client_request
from drystone.project.snapshots import take_snapshot


class EvidenceCollector(Collector):
    service = "iam"
    scope = "global"
    produces = {"iam/users": ("iam:ListUsers",)}

    def collect(self, ctx):
        return [
            EvidenceEntry(
                key="iam/users",
                region="global",
                status=CollectionStatus.collected,
                data=[],
                api_calls=("iam:ListUsers",),
                collected_at=ctx.clock(),
            )
        ]


def test_unconfirmed_client_request_proposal_cannot_be_appended(tmp_path):
    context = CollectionContext(
        session=object(),
        account_id="123456789012",
        regions=(),
        clock=lambda: datetime(2026, 10, 8, 12, 30, tzinfo=UTC),
    )
    snapshot = take_snapshot(tmp_path, context, collectors=(EvidenceCollector(),))
    line = CoverageLine(
        key="iam/users",
        region="global",
        status=CollectionStatus.access_denied,
        error_code="AccessDenied",
        error_message="permission denied",
        api_actions=("iam:ListUsers",),
        source_snapshot=snapshot.name,
        affected_points=("1.2",),
        required_points=("1.2",),
    )
    proposal = propose_client_request(line, "1.2")

    assert "confirmed_by_auditor" not in proposal
    with pytest.raises(LogbookError):
        append(tmp_path, proposal)
    assert not any(entry.type == "client_request" for entry in read_logbook(tmp_path).entries)
