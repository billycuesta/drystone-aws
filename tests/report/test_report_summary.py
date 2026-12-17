"""Phase summary by default: relevant facts from the logbook and the snapshot, never item pages."""

import asyncio
import json

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import append
from drystone.mcp.scribe.context import current_snapshot_citations
from drystone.phases.loader import get_phase
from drystone.project.store import project_dir
from drystone.report import ReportError
from drystone.report import data as report_data
from drystone.report.service import create_report, list_reports
from tests.facts.test_tables import entry
from tests.logbook.test_finding_lifecycle import acceptance, proposal
from tests.mcp.test_report_tools import with_summary
from tests.report.test_report_data import saved_project

PHASE = "phase-7"
PHASE_7_ITEMS = 13


def setup(tmp_path, language="en", extra=()):
    slug = saved_project(tmp_path, language=language, extra=extra)
    return slug, project_dir(slug, base=tmp_path)


def citation(directory):
    """The saved project's own evidence reference, as the logbook stores it."""
    reference = sorted(current_snapshot_citations(directory))[0]
    snapshot, rest = reference.removeprefix("[[evidence:").removesuffix("]]").split("/", 1)
    key, region = rest.rsplit("@", 1)
    return {"snapshot": snapshot, "key": key, "region": region}


def accept(directory, item, title, severity, description="Synthetic finding text."):
    cited = [citation(directory)]
    entry_ = append(
        directory,
        proposal(
            title=title,
            item_id=item,
            severity=severity,
            phase_id=PHASE,
            description=description,
            citations=cited,
        ),
    )
    append(
        directory,
        acceptance(
            entry_.finding_id,
            title=title,
            severity=severity,
            item_id=item,
            phase_id=PHASE,
            description=description,
            citations=cited,
        ),
    )
    return entry_.finding_id


def comment(directory, item, text="Synthetic comment.", cite=True):
    ref = citation(directory)
    token = f"[[evidence:{ref['snapshot']}/{ref['key']}@{ref['region']}]]"
    return {"item": item, "text": text, "citations": [token] if cite else []}


def summary(tmp_path, slug, **request):
    request.setdefault("title", "Phase 7 summary")
    request = with_summary(tmp_path, slug, {"phase": PHASE, **request})
    request.pop("phase")
    return asyncio.run(create_report(slug, tmp_path, phase=PHASE, **request))


def document(tmp_path, slug, created):
    return (project_dir(slug, base=tmp_path) / created.name).read_text(encoding="utf-8")


def sidecar(tmp_path, slug, created):
    path = project_dir(slug, base=tmp_path) / created.name
    return json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))


def shown(tmp_path, slug, created):
    return sidecar(tmp_path, slug, created)["scope"]["items"]


def test_a_phase_request_without_detail_is_a_summary(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "7.3", "Open bucket", "high")

    created = summary(tmp_path, slug, comments=[comment(directory, "7.3")])

    html = document(tmp_path, slug, created)
    assert sidecar(tmp_path, slug, created)["detail"] == "summary"
    assert 'class="item-data"' not in html


def test_summary_has_no_data_rows_or_item_pages(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "7.3", "Open bucket", "high")

    created = summary(tmp_path, slug, comments=[comment(directory, "7.3")])

    html = document(tmp_path, slug, created)
    assert "<pre" not in html
    assert 'class="item-data"' not in html
    assert "row_limit" not in html and 'notice-limit"><strong>' not in html or "7.3" in html


def test_only_medium_or_higher_findings_make_an_item_relevant(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "7.1", "Low one", "low")
    accept(directory, "7.2", "Info one", "info")
    accept(directory, "7.3", "Medium one", "medium")

    created = summary(tmp_path, slug)

    assert shown(tmp_path, slug, created) == ["7.3"]
    assert f"{PHASE_7_ITEMS - 1} items without relevant points" in document(tmp_path, slug, created)


def test_items_are_ordered_by_their_maximum_severity(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "7.1", "Medium", "medium")
    accept(directory, "7.2", "Critical", "critical")
    accept(directory, "7.3", "High", "high")

    created = summary(tmp_path, slug)

    assert shown(tmp_path, slug, created) == ["7.2", "7.3", "7.1"]


def test_findings_are_listed_by_severity_without_their_detail(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "7.2", "Low finding", "low", description="DETAIL-ONLY-LOW")
    accept(directory, "7.2", "Critical finding", "critical", description="DETAIL-ONLY-CRIT")
    accept(directory, "7.2", "Medium finding", "medium")

    created = summary(tmp_path, slug)

    html = document(tmp_path, slug, created)
    order = [html.index(t) for t in ("Critical finding", "Medium finding", "Low finding")]
    assert order == sorted(order)
    assert "DETAIL-ONLY" not in html


def test_a_medium_finding_is_relevant_even_when_evidence_is_not_collected(tmp_path):
    error = entry("organizations/organization", "global", None, status=CollectionStatus.error)
    slug, directory = setup(tmp_path, extra=[error])
    accept(directory, "7.4", "High on a failed item", "high")
    accept(directory, "7.3", "Medium on a collected item", "medium")

    created = summary(tmp_path, slug)

    html = document(tmp_path, slug, created)
    assert shown(tmp_path, slug, created) == ["7.4", "7.3"]
    assert "4 items not collected or with error" in html


def test_uncollected_evidence_alone_never_makes_an_item_relevant(tmp_path):
    error = entry("organizations/organization", "global", None, status=CollectionStatus.error)
    slug, directory = setup(tmp_path, extra=[error])
    accept(directory, "7.4", "Low on a failed item", "low")

    created = summary(tmp_path, slug)

    assert shown(tmp_path, slug, created) == []
    assert "4 items not collected or with error" in document(tmp_path, slug, created)


def test_at_most_eight_relevant_items_are_shown_and_the_rest_are_counted(tmp_path):
    slug, directory = setup(tmp_path)
    for number in range(1, 10):
        accept(directory, f"7.{number}", f"Medium {number}", "medium")

    created = summary(tmp_path, slug)

    assert shown(tmp_path, slug, created) == [f"7.{n}" for n in range(1, 9)]
    assert "and 1 more relevant items; ask for them separately" in document(tmp_path, slug, created)


def test_a_comment_on_a_relevant_item_beyond_the_cap_is_refused(tmp_path):
    slug, directory = setup(tmp_path)
    for number in range(1, 10):
        accept(directory, f"7.{number}", f"Medium {number}", "medium")

    with pytest.raises(ReportError):
        summary(tmp_path, slug, comments=[comment(directory, "7.9")])


def test_a_non_relevant_item_with_a_cited_comment_is_added_and_marked(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "7.3", "Medium one", "medium")

    created = summary(tmp_path, slug, comments=[comment(directory, "7.5")])

    assert shown(tmp_path, slug, created) == ["7.3", "7.5"]
    assert "added by the agent" in document(tmp_path, slug, created)


def test_an_added_item_without_citation_is_refused(tmp_path):
    slug, directory = setup(tmp_path)

    with pytest.raises(ReportError):
        summary(tmp_path, slug, comments=[comment(directory, "7.5", cite=False)])


def test_only_one_item_can_be_added_by_the_agent(tmp_path):
    slug, directory = setup(tmp_path)

    with pytest.raises(ReportError):
        summary(tmp_path, slug, comments=[comment(directory, "7.5"), comment(directory, "7.6")])


def test_an_item_with_evidence_not_collected_can_be_added_on_a_cited_comment(tmp_path):
    error = entry("organizations/organization", "global", None, status=CollectionStatus.error)
    slug, directory = setup(tmp_path, extra=[error])

    created = summary(tmp_path, slug, comments=[comment(directory, "7.4")])

    assert shown(tmp_path, slug, created) == ["7.4"]
    assert "added by the agent" in document(tmp_path, slug, created)


def test_relevant_items_without_comment_get_a_warning(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "7.2", "Critical", "critical")

    created = summary(tmp_path, slug)

    assert any("item has no agent comment: 7.2" in w for w in created.warnings)


def test_the_summary_reads_item_pages_only_for_its_highlights(tmp_path, monkeypatch):
    slug, directory = setup(tmp_path)
    for number in range(1, 10):
        accept(directory, f"7.{number}", f"Medium {number}", "medium")
    reads = []

    def counting(server, slug, root):
        @server.tool(name="phase_facts", structured_output=False)
        def phase_facts(item_id: str, page: int = 1) -> str:
            reads.append(item_id)
            return ""

    monkeypatch.setattr(report_data, "register_reading_tools", counting)

    created = summary(tmp_path, slug, comments=[comment(directory, "7.5")])

    assert reads and set(reads) <= {item.id for item in get_phase("phase-7").items}
    assert 'class="item-data"' not in document(tmp_path, slug, created)


def test_a_new_finding_marks_the_summary_outdated(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "7.3", "Medium one", "medium")
    summary(tmp_path, slug)
    assert [r.state for r in list_reports(slug, tmp_path)] == ["current"]

    accept(directory, "7.2", "Critical two", "critical")

    assert [r.state for r in list_reports(slug, tmp_path)] == ["outdated"]


def test_a_changed_severity_marks_the_summary_outdated(tmp_path):
    slug, directory = setup(tmp_path)
    finding_id = accept(directory, "7.3", "Medium one", "medium")
    summary(tmp_path, slug)

    append(directory, {"type": "finding_edited", "finding_id": finding_id, "severity": "low"})

    assert [r.state for r in list_reports(slug, tmp_path)] == ["outdated"]


@pytest.mark.parametrize("request_", [{"filters": {"severity": "high"}}, {"row_offset": 200}])
def test_summary_refuses_item_page_options(tmp_path, request_):
    slug, _ = setup(tmp_path)

    with pytest.raises(ReportError):
        summary(tmp_path, slug, **request_)


def test_full_keeps_the_item_pages(tmp_path):
    slug, directory = setup(tmp_path)

    request = with_summary(
        tmp_path, slug, {"title": "Phase 4", "phase": "phase-4", "detail": "full"}
    )
    created = asyncio.run(create_report(slug, tmp_path, **request))

    assert sidecar(tmp_path, slug, created)["detail"] == "full"
    assert 'class="item-data"' in document(tmp_path, slug, created)


@pytest.mark.parametrize(
    "language, expected, forbidden",
    [
        ("en", "items without relevant points", "ítems sin puntos relevantes"),
        ("es", "ítems sin puntos relevantes", "items without relevant points"),
    ],
)
def test_summary_text_is_localized(tmp_path, language, expected, forbidden):
    slug, directory = setup(tmp_path, language=language)
    accept(directory, "7.3", "Medium one", "medium")

    html = document(tmp_path, slug, summary(tmp_path, slug))

    assert expected in html
    assert forbidden not in html
