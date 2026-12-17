"""Several phases or all phases in one summary report: general conclusion, one block per phase."""

import asyncio
import json
import re

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import append
from drystone.phases.loader import get_phase, get_phase_title, list_phases
from drystone.project.store import load_project, project_dir
from drystone.report import ReportError
from drystone.report import data as report_data
from drystone.report.service import create_report, list_reports
from tests.facts.test_tables import entry
from tests.logbook.test_finding_lifecycle import acceptance, proposal
from tests.mcp.test_report_tools import executive, with_summary
from tests.report.test_report_data import saved_project
from tests.report.test_report_summary import citation, comment

GENERAL = "OVERALL-CONCLUSION-SYNTHETIC"
PHASE_4_NOTE = "PHASE-FOUR-CONCLUSION-SYNTHETIC"
PHASE_7_NOTE = "PHASE-SEVEN-CONCLUSION-SYNTHETIC"


def setup(tmp_path, language="en", extra=()):
    slug = saved_project(tmp_path, language=language, extra=extra)
    return slug, project_dir(slug, base=tmp_path)


def accept(directory, phase, item, title, severity, description="Synthetic finding text."):
    cited = [citation(directory)]
    found = append(
        directory,
        proposal(
            title=title,
            item_id=item,
            severity=severity,
            phase_id=phase,
            description=description,
            citations=cited,
        ),
    )
    append(
        directory,
        acceptance(
            found.finding_id,
            title=title,
            severity=severity,
            item_id=item,
            phase_id=phase,
            description=description,
            citations=cited,
        ),
    )
    return found.finding_id


PHASES = ["phase-7", "phase-4"]


def intro(tmp_path, slug, text=GENERAL, **scope):
    """The executive summary: it replaces the general conclusion of a phase summary."""
    return executive(tmp_path, slug, text, arguments=scope)


def phase_note(phase, text):
    return {"phase": phase, "block": {"type": "paragraph", "text": text}}


def several(tmp_path, slug, phases=("phase-7", "phase-4"), **request):
    request.setdefault("title", "Several phases")
    request = with_summary(tmp_path, slug, {"phases": list(phases), **request})
    request.pop("phases")
    return asyncio.run(create_report(slug, tmp_path, phases=list(phases), **request))


def html_files(tmp_path, slug):
    return sorted((project_dir(slug, base=tmp_path) / "reports").glob("*.html"))


def html_of(tmp_path, slug, created):
    return (project_dir(slug, base=tmp_path) / created.name).read_text(encoding="utf-8")


def sidecar_of(tmp_path, slug, created):
    path = project_dir(slug, base=tmp_path) / created.name
    return json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))


def title_of(phase, language="en"):
    return f"{phase} {get_phase_title(phase, language)}"


def heading_of(phase, language="en"):
    """The phase title as the section heading of the report (the index links hold it too)."""
    return f"<summary>{title_of(phase, language)}</summary>"


def block_of(html, phase, language="en"):
    """The text of one phase block: from its heading to the next phase heading (or the end)."""
    start = html.index(heading_of(phase, language))
    later = [
        html.index(heading_of(p.id, language))
        for p in list_phases()
        if p.available and p.id != phase and heading_of(p.id, language) in html
    ]
    later = [i for i in later if i > start]
    return html[start : min(later) if later else len(html)]


def test_several_phases_make_one_report_with_the_general_conclusion_first(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "phase-7", "7.3", "Medium seven", "medium")
    accept(directory, "phase-4", "4.1", "High four", "high")

    created = several(tmp_path, slug, free_blocks=[intro(tmp_path, slug, phases=PHASES)])

    html = html_of(tmp_path, slug, created)
    assert len(html_files(tmp_path, slug)) == 1
    assert sidecar_of(tmp_path, slug, created)["scope"]["phases"] == ["phase-4", "phase-7"]
    assert html.count(GENERAL) == 1
    assert html.index(GENERAL) < html.index(title_of("phase-4"))
    assert html.index(title_of("phase-4")) < html.index(title_of("phase-7"))


def test_each_phase_block_holds_only_its_own_items(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "phase-7", "7.3", "Medium seven", "medium")
    accept(directory, "phase-4", "4.1", "High four", "high")

    html = html_of(tmp_path, slug, several(tmp_path, slug))

    assert "4.1" in block_of(html, "phase-4") and "7.3" not in block_of(html, "phase-4")
    assert "7.3" in block_of(html, "phase-7") and "4.1" not in block_of(html, "phase-7")


def test_a_phase_conclusion_sits_in_its_own_block(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "phase-4", "4.1", "High four", "high")

    created = several(
        tmp_path,
        slug,
        free_blocks=[intro(tmp_path, slug, phases=PHASES), phase_note("phase-4", PHASE_4_NOTE)],
    )

    html = html_of(tmp_path, slug, created)
    assert html.count(PHASE_4_NOTE) == 1
    assert PHASE_4_NOTE in block_of(html, "phase-4")
    assert html.index(GENERAL) < html.index(PHASE_4_NOTE)


def test_a_single_phase_has_no_duplicated_conclusion(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "phase-7", "7.3", "Medium seven", "medium")

    created = asyncio.run(
        create_report(
            slug,
            tmp_path,
            title="One",
            phase="phase-7",
            free_blocks=[intro(tmp_path, slug, phase="phase-7")],
        )
    )

    html = html_of(tmp_path, slug, created)
    sidecar = sidecar_of(tmp_path, slug, created)
    assert html.count(GENERAL) == 1
    assert title_of("phase-7") not in html
    assert sidecar["scope"]["phase"] == "phase-7" and "phases" not in sidecar["scope"]


def test_a_list_of_one_phase_is_the_single_phase_report(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "phase-7", "7.3", "Medium seven", "medium")

    created = asyncio.run(
        create_report(
            slug,
            tmp_path,
            title="One",
            phases=["phase-7"],
            free_blocks=[intro(tmp_path, slug, phases=["phase-7"])],
        )
    )

    html = html_of(tmp_path, slug, created)
    assert title_of("phase-7") not in html
    assert html.count(GENERAL) == 1
    assert "phases" not in sidecar_of(tmp_path, slug, created)["scope"]


def test_each_phase_keeps_the_cap_of_eight_and_its_own_limits_line(tmp_path):
    error = entry("organizations/organization", "global", None, status=CollectionStatus.error)
    slug, directory = setup(tmp_path, extra=[error])
    for number in range(1, 10):
        accept(directory, "phase-7", f"7.{number}", f"Medium {number}", "medium")
    accept(directory, "phase-4", "4.1", "Medium four", "medium")

    html = html_of(tmp_path, slug, several(tmp_path, slug))

    assert "Medium 8" in block_of(html, "phase-7")
    assert "Medium 9" not in html
    assert "and 1 more relevant items" in block_of(html, "phase-7")
    assert "and 1 more relevant items" not in block_of(html, "phase-4")
    for phase in ("phase-4", "phase-7"):
        assert "items not collected or with error" in block_of(html, phase)


@pytest.mark.parametrize(
    "language, expected",
    [("en", "several phases"), ("es", "varias fases")],
)
def test_full_is_refused_for_several_phases(tmp_path, language, expected):
    slug, _ = setup(tmp_path, language=language)

    with pytest.raises(ReportError, match=expected):
        several(tmp_path, slug, detail="full")

    assert html_files(tmp_path, slug) == []


def test_an_unknown_phase_is_a_clear_error(tmp_path):
    slug, _ = setup(tmp_path)

    with pytest.raises(ReportError, match="phase-99"):
        several(tmp_path, slug, phases=("phase-7", "phase-99"))

    assert html_files(tmp_path, slug) == []


def test_a_repeated_phase_is_refused(tmp_path):
    slug, _ = setup(tmp_path)

    with pytest.raises(ReportError):
        several(tmp_path, slug, phases=("phase-4", "phase-4"))


def test_phases_with_a_phase_or_items_is_refused(tmp_path):
    slug, _ = setup(tmp_path)

    with pytest.raises(ReportError):
        several(tmp_path, slug, phase="phase-7")
    with pytest.raises(ReportError):
        several(tmp_path, slug, items=["7.3"])


def test_all_phases_covers_every_available_phase(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "phase-7", "7.3", "Medium seven", "medium")

    created = asyncio.run(
        create_report(
            slug,
            tmp_path,
            title="All",
            all_phases=True,
            free_blocks=[intro(tmp_path, slug, all_phases=True)],
        )
    )

    html = html_of(tmp_path, slug, created)
    expected = [p.id for p in list_phases() if p.available]
    assert sidecar_of(tmp_path, slug, created)["scope"]["phases"] == expected
    assert html.count(GENERAL) == 1
    for phase in expected:
        assert title_of(phase) in html


def test_an_agent_added_item_is_allowed_once_per_phase(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "phase-7", "7.3", "Medium seven", "medium")
    accept(directory, "phase-4", "4.1", "Medium four", "medium")

    created = several(
        tmp_path, slug, comments=[comment(directory, "4.2"), comment(directory, "7.5")]
    )

    html = html_of(tmp_path, slug, created)
    assert "added by the agent" in block_of(html, "phase-4")
    assert "added by the agent" in block_of(html, "phase-7")
    assert html.count("added by the agent") == 2
    assert sidecar_of(tmp_path, slug, created)["scope"]["added"] == ["4.2", "7.5"]


def test_a_comment_on_an_item_outside_the_requested_phases_is_refused(tmp_path):
    slug, directory = setup(tmp_path)
    accept(directory, "phase-4", "4.1", "Medium four", "medium")

    with pytest.raises(ReportError):
        several(tmp_path, slug, comments=[comment(directory, "3.1")])


def test_masking_works_across_phases(tmp_path):
    slug, directory = setup(tmp_path)
    own = load_project(slug, base=tmp_path).account_id
    accept(directory, "phase-4", "4.1", "Medium four", "medium")

    created = several(
        tmp_path,
        slug,
        mask_accounts=True,
        title=f"Review {own}",
        comments=[comment(directory, "4.2", text=f"Account {own} holds it.")],
        free_blocks=[
            intro(tmp_path, slug, f"General {own}", phases=PHASES),
            phase_note("phase-7", f"Seven {own}"),
        ],
    )

    html = html_of(tmp_path, slug, created)
    sidecar = json.dumps(sidecar_of(tmp_path, slug, created))
    assert not re.search(rf"(?<!\d){own}(?!\d)", html + sidecar)
    assert "ACCOUNT_" in html
    assert created.name.find(own) == -1


def test_the_summary_reads_item_pages_only_for_the_highlights_of_several_phases(
    tmp_path, monkeypatch
):
    slug, directory = setup(tmp_path)
    for number in range(1, 10):
        accept(directory, "phase-7", f"7.{number}", f"Medium {number}", "medium")
    reads = []

    def counting(server, slug, root):
        @server.tool(name="phase_facts", structured_output=False)
        def phase_facts(item_id: str, page: int = 1) -> str:
            reads.append(item_id)
            return ""

    monkeypatch.setattr(report_data, "register_reading_tools", counting)

    created = several(tmp_path, slug, comments=[comment(directory, "4.2")])

    scope = {item.id for phase in ("phase-4", "phase-7") for item in get_phase(phase).items}
    assert reads and set(reads) <= scope
    assert 'class="item-data"' not in html_of(tmp_path, slug, created)


@pytest.mark.parametrize("phase", ["phase-4", "phase-7"])
def test_a_changed_finding_in_either_phase_marks_the_report_outdated(tmp_path, phase):
    slug, directory = setup(tmp_path)
    found = {
        "phase-4": accept(directory, "phase-4", "4.1", "Medium four", "medium"),
        "phase-7": accept(directory, "phase-7", "7.3", "Medium seven", "medium"),
    }
    several(tmp_path, slug)
    assert [r.state for r in list_reports(slug, tmp_path)] == ["current"]

    append(directory, {"type": "finding_edited", "finding_id": found[phase], "severity": "low"})

    assert [r.state for r in list_reports(slug, tmp_path)] == ["outdated"]


@pytest.mark.parametrize("language", ["en", "es"])
def test_phase_titles_are_localized(tmp_path, language):
    slug, directory = setup(tmp_path, language=language)
    accept(directory, "phase-4", "4.1", "Medium four", "medium")
    accept(directory, "phase-7", "7.3", "Medium seven", "medium")

    html = html_of(tmp_path, slug, several(tmp_path, slug))

    assert title_of("phase-4", language) in html
    assert title_of("phase-7", language) in html
