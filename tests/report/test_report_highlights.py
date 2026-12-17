"""Highlights and the executive summary that names them, end to end through the report tools.

The synthetic phase 4 project has credentials over the age threshold (4.6) and an identity unused
for a long time (4.7), so its scope has highlights; the project of an item with no readable
view has none.
"""

import asyncio
import json
from datetime import timedelta

import pytest

from drystone.mcp.server import build_server
from drystone.project.store import create_project, project_dir
from drystone.report.service import create_report, scope_highlights
from tests.facts.test_tables import entry
from tests.mcp.test_privilege_change import authorization
from tests.mcp.test_reading import (
    NOW,
    REPORT,
    call_server_tool,
    identity_credentials,
    identity_role,
    identity_user,
    save_full_snapshot,
)
from tests.project.test_project_store import make_project
from tests.report.test_report_data import saved_project
from tests.report.test_report_views_identity import _identity_project

AUTH = "iam/authorization_details"
SHOWN = {
    "en": {
        "credential": "Password · 120 days · threshold 90",
        "unused": "120 days unused · threshold 90",
    },
    "es": {
        "credential": "Contraseña · 120 días · umbral 90",
        "unused": "120 días sin uso · umbral 90",
    },
}
NO_HIGHLIGHTS = {
    "en": "No notable findings were detected.",
    "es": "No se han detectado hallazgos destacables.",
}


def ago(days):
    return (NOW - timedelta(days=days)).isoformat()


def threshold_project(tmp_path, language="en"):
    """Synthetic phase 4 identities: several credentials over threshold, and one unused identity."""
    project = make_project(active_phase="phase-4", language=language)
    directory = create_project(project, base=tmp_path)
    auth = authorization(
        identity_user("alice.person"),
        identity_user("svc-deploy"),
        identity_user("carol.reports"),
        identity_user("dan.old"),
        roles=[identity_role("team/ci-runner")],
    )
    report = [
        identity_credentials(
            "alice.person",
            password_enabled="true",
            password_last_changed=ago(120),
            password_last_used=ago(5),
            mfa_active="true",
            access_key_1_active="true",
            access_key_1_last_rotated=ago(200),
            access_key_1_last_used_date=ago(100),
        ),
        identity_credentials(
            "svc-deploy",
            access_key_1_active="true",
            access_key_1_last_rotated=ago(10),
            access_key_1_last_used_date=ago(120),
        ),
        identity_credentials(
            "carol.reports",
            access_key_1_active="true",
            access_key_1_last_rotated=ago(30),
        ),
        identity_credentials(
            "dan.old",
            password_enabled="true",
            password_last_changed=ago(300),
            access_key_1_active="true",
            access_key_1_last_rotated=ago(400),
        ),
    ]
    save_full_snapshot(
        directory,
        project,
        [entry(AUTH, "global", auth), entry(REPORT, "global", report)],
    )
    return project.slug


def call(tmp_path, slug, tool="report_create", **arguments):
    if tool == "report_create":
        arguments.setdefault("title", "Review")
        arguments.setdefault("items", ["4.6", "4.7"])
    return call_server_tool(build_server(slug, base=tmp_path), tool, **arguments)


def finding(*highlights, text="Synthetic finding."):
    return {"highlights": list(highlights), "text": text}


def summary(*findings, assessment="Synthetic assessment of the data."):
    block = {"type": "executive_summary", "assessment": assessment}
    block["closing"] = "Synthetic closing of the data."
    if findings:
        block["findings"] = list(findings)
        block["recommendations"] = "Synthetic recommendations for the data."
    return {"block": block}


def reports(tmp_path, slug):
    return list((project_dir(slug, base=tmp_path) / "reports").glob("*.html"))


def ids(tmp_path, slug):
    found = asyncio.run(scope_highlights(slug, tmp_path, items=["4.6", "4.7"]))
    return [highlight.id for highlight in found]


def summary_html(tmp_path, slug, created_name):
    html = (project_dir(slug, base=tmp_path) / created_name).read_text(encoding="utf-8")
    start = html.index('<section class="executive-summary">')
    return html[start : html.index("</section>", start)]


@pytest.mark.parametrize("language", ["en", "es"])
def test_the_tool_lists_highlights_with_id_severity_text_and_evidence(tmp_path, language):
    slug = threshold_project(tmp_path, language)

    out = call(tmp_path, slug, "report_highlights", items=["4.6", "4.7"])

    assert f"4.6-1 | medium | [name withheld] · {SHOWN[language]['credential']}" in out
    assert f"4.7-1 | medium | [name withheld] · {SHOWN[language]['unused']}" in out
    assert reports(tmp_path, slug) == []


def test_highlights_are_the_same_ids_the_report_accepts(tmp_path):
    slug = threshold_project(tmp_path)
    listed = ids(tmp_path, slug)
    assert listed

    out = call(tmp_path, slug, free_blocks=[summary(finding(listed[0]))])

    assert "reports/" in out
    assert len(reports(tmp_path, slug)) == 1


def test_a_main_finding_renders_its_text_without_its_highlight_id_or_a_pill(tmp_path):
    slug = threshold_project(tmp_path)
    first = ids(tmp_path, slug)[0]

    created = asyncio.run(
        create_report(
            slug,
            tmp_path,
            title="Review",
            items=["4.6", "4.7"],
            free_blocks=[summary(finding(first, text="Credentials over the threshold."))],
        )
    )

    block = summary_html(tmp_path, slug, created.name)
    assert "Credentials over the threshold." in block
    assert first not in block
    assert '<li><span class="pill' not in block
    sidecar = json.loads(
        (project_dir(slug, base=tmp_path) / f"{created.name[:-5]}.json").read_text("utf-8")
    )
    assert sidecar["summary"]["findings"] == [[first]]


def first_summary(tmp_path, slug):
    first = ids(tmp_path, slug)[0]
    created = asyncio.run(
        create_report(
            slug,
            tmp_path,
            title="Review",
            items=["4.6", "4.7"],
            free_blocks=[summary(finding(first, text="Credentials over the threshold."))],
        )
    )
    return summary_html(tmp_path, slug, created.name)


@pytest.mark.parametrize(
    ("language", "label"),
    [("en", "Risk level: Moderate"), ("es", "Nivel de riesgo: Moderado")],
)
def test_the_risk_pill_states_the_scope_level_in_the_report_language(tmp_path, language, label):
    block = first_summary(tmp_path, threshold_project(tmp_path, language))

    assert f'<span class="pill sev-medium">{label}</span>' in block
    assert block.index(label) < block.index("Synthetic closing of the data.")


def test_an_unknown_highlight_id_is_rejected_naming_the_allowed_ids(tmp_path):
    slug = threshold_project(tmp_path)

    out = call(tmp_path, slug, free_blocks=[summary(finding("9.9-9"))])

    assert "unknown highlight id 9.9-9" in out
    assert "4.6-1" in out
    assert reports(tmp_path, slug) == []


def test_a_highlight_used_twice_is_rejected(tmp_path):
    slug = threshold_project(tmp_path)
    first = ids(tmp_path, slug)[0]

    out = call(tmp_path, slug, free_blocks=[summary(finding(first), finding(first, text="Again."))])

    assert f"highlight {first} is used more than once" in out
    assert reports(tmp_path, slug) == []


def test_a_finding_that_cites_instead_of_naming_a_highlight_is_rejected(tmp_path):
    slug = threshold_project(tmp_path)
    cite = "[[evidence:000000000000-19700101T000000000000Z/iam/credential_report@global]]"

    out = call(
        tmp_path,
        slug,
        free_blocks=[summary({"text": "Synthetic finding.", "citations": [cite]})],
    )

    assert "invalid report block" in out
    assert reports(tmp_path, slug) == []


def test_more_than_six_findings_are_rejected_before_the_ids_are_checked(tmp_path):
    slug = threshold_project(tmp_path)
    first = ids(tmp_path, slug)[0]

    out = call(tmp_path, slug, free_blocks=[summary(*[finding(first)] * 7)])

    assert "more than 6 findings" in out
    assert reports(tmp_path, slug) == []


@pytest.mark.parametrize("language", ["en", "es"])
def test_no_highlights_means_a_fixed_sentence_and_no_findings(tmp_path, language):
    slug = saved_project_without_findings(tmp_path, language)

    created = asyncio.run(
        create_report(slug, tmp_path, title="Review", items=["5.3"], free_blocks=[summary()])
    )

    assert NO_HIGHLIGHTS[language] in summary_html(tmp_path, slug, created.name)


def test_no_highlights_refuse_any_finding(tmp_path):
    slug = saved_project_without_findings(tmp_path, "en")
    out = call(tmp_path, slug, items=["5.3"], free_blocks=[summary(finding("5.3-1"))])
    assert "has only an assessment and a closing" in out
    assert reports(tmp_path, slug) == []


@pytest.mark.parametrize(
    ("language", "wording", "named", "scope"),
    [
        ("en", "Low risk overall.", "Low", "Moderate"),
        ("es", "Riesgo bajo en conjunto.", "Bajo", "Moderado"),
    ],
)
def test_a_part_naming_another_level_is_rejected_with_both_levels(
    tmp_path, language, wording, named, scope
):
    slug = threshold_project(tmp_path, language)
    first = ids(tmp_path, slug)[0]

    out = call(tmp_path, slug, free_blocks=[summary(finding(first), assessment=wording)])

    assert named in out and scope in out
    assert reports(tmp_path, slug) == []


def test_the_scope_risk_level_is_stated_by_report_highlights(tmp_path):
    slug = threshold_project(tmp_path)

    out = call(tmp_path, slug, "report_highlights", items=["4.6", "4.7"])

    assert "Risk level of this scope: Moderate" in out


def saved_project_without_findings(tmp_path, language):
    return saved_project(tmp_path, [], language=language)


@pytest.mark.parametrize(
    ("language", "admin", "keys"),
    [
        ("en", "administrator without MFA", "2 active access keys, no console"),
        ("es", "administrador sin MFA", "2 claves de acceso activas, sin consola"),
    ],
)
def test_highlight_texts_name_the_identity_and_its_value(tmp_path, language, admin, keys):
    project = _identity_project(tmp_path, language)
    found = asyncio.run(scope_highlights(project.slug, tmp_path, items=["4.2"]))
    texts = [highlight.text for highlight in found]
    assert any(text.endswith(f" · {admin}") for text in texts)
    assert any(text.endswith(f" · {keys}") for text in texts)
    assert all("4.2 ·" not in text for text in texts)


@pytest.mark.parametrize("language", ["en", "es"])
def test_credential_and_unused_highlights_keep_the_identity_in_the_report_text(tmp_path, language):
    slug = threshold_project(tmp_path, language)
    found = asyncio.run(scope_highlights(slug, tmp_path, items=["4.6", "4.7"]))
    texts = [highlight.text for highlight in found]
    assert f"alice.person · {SHOWN[language]['credential']}" in texts
    assert f"svc-deploy · {SHOWN[language]['unused']}" in texts


def test_active_keys_without_console_password_are_a_warning_highlight_on_4_2(tmp_path):
    project = _identity_project(tmp_path, "en")

    out = call(tmp_path, project.slug, "report_highlights", items=["4.2"])

    assert "4.2-1 | high | [name withheld] · administrator without MFA" in out
    assert "4.2-2 | medium | [name withheld] · 2 active access keys, no console" in out


def test_highlights_withhold_names_from_the_model_as_the_phase_reads_do(tmp_path):
    slug = threshold_project(tmp_path)

    out = call(tmp_path, slug, "report_highlights", items=["4.6", "4.7"])

    assert "alice.person" not in out
    assert "svc-deploy" not in out
    assert "[name" in out
