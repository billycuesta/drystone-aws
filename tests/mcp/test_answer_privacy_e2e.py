"""Synthetic saved-project privacy across MCP tools, live reads and reports."""

import io
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp.types import ElicitResult

from drystone.core.evidence import CollectionStatus
from drystone.phases.progress import record_resolution
from drystone.project.store import create_project
from tests.facts.test_tables import entry
from tests.mcp.test_live import run_tool
from tests.mcp.test_reading import call_tool, save_full_snapshot
from tests.mcp.test_report_tools import create, reports
from tests.project.test_project_store import make_project


def test_conduct_answer_rule_in_both_languages():
    guide = " ".join(
        (Path(__file__).resolve().parents[2] / "plugins/drystone-audit/conduct.md")
        .read_text(encoding="utf-8")
        .split()
    )
    for sentence in (
        "When the conclusion is a count, state, or absence, answer with counts and descriptions",
        "Only name a resource or identity when it is the object of the finding or the "
        "auditor asks for it",
        "Show a full external account ID locally in chat only when the auditor "
        "explicitly asks for it; never put it in a report",
        "Cuando la conclusión sea un recuento, estado o ausencia, responda con "
        "recuentos y descripciones",
        "Nombre un recurso o identidad solo si es objeto del hallazgo o el auditor lo pide",
        "Muestre el ID completo de una cuenta externa solo en el chat local si el "
        "auditor lo pide expresamente; nunca en un informe",
    ):
        assert sentence in guide


@pytest.mark.parametrize(
    "language,manager,external",
    [
        ("en", "management account", "external account A"),
        ("es", "cuenta de gestión", "cuenta externa A"),
    ],
)
def test_saved_project_privacy_through_tools_live_and_report(
    tmp_path, monkeypatch, language, manager, external
):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    management_id = "210987654321"
    foreign_id = "987654321098"
    email = "contact@example.invalid"
    save_full_snapshot(
        directory,
        project,
        [
            entry(
                "organizations/organization",
                "global",
                {"organization_id": "o-example", "management_account_id": management_id},
                CollectionStatus.collected,
            )
        ],
    )
    call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-1")
    payload = f"{management_id} {foreign_id} {email}"
    record_resolution(directory, "phase-1", "1.1", "blocked", reason=payload)
    tool = call_tool(tmp_path, project.slug, "logbook_read", item_id="1.1")

    from drystone.mcp.server import build_server

    monkeypatch.setattr(
        "drystone.live.uuid4",
        lambda: type("Id", (), {"hex": "123456789012abcdabcdabcdabcdabcd"})(),
    )

    class Session:
        region_name = project.regions[0]

        def client(self, service, *, region_name, config):
            assert service == "sts"
            return self

        def get_caller_identity(self):
            return {
                "Account": project.account_id,
                "Arn": f"arn:aws:iam::{project.account_id}:role/auditor",
                "UserId": "example",
            }

    monkeypatch.setattr("drystone.cli.actions.boto3_session", lambda profile: Session())
    monkeypatch.setattr(
        "drystone.live.subprocess.Popen",
        lambda *args, **kwargs: SimpleNamespace(
            stdout=io.BytesIO(payload.encode()),
            stderr=io.BytesIO(),
            wait=lambda **kw: 0,
            returncode=0,
        ),
    )

    async def approve(_ctx, _params):
        return ElicitResult(action="accept", content={})

    live = run_tool(
        build_server(project.slug, base=tmp_path),
        "aws organizations describe-organization",
        "2025-11-25",
        approve,
    )
    # The report is built from saved facts and a cited agent comment, not live output.
    from drystone.mcp.scribe.context import current_snapshot_citations

    citation = sorted(current_snapshot_citations(directory))[0]
    result = create(
        tmp_path,
        project.slug,
        title="Review",
        items=["1.1"],
        comments=[{"item": "1.1", "text": payload, "citations": [citation]}],
    )
    (html_file,) = reports(tmp_path, project.slug).glob("*.html")
    outputs = (
        tool,
        live,
        result,
        html_file.read_text(),
        html_file.with_suffix(".json").read_text(),
    )
    for output in outputs:
        assert management_id not in output
        assert foreign_id not in output
        assert email not in output
    assert manager in tool and external in tool
    assert manager in live and external in live
    assert "<email>" in tool and "<email>" in live
    assert manager in html_file.read_text() and external in html_file.read_text()
    assert html_file.exists()
