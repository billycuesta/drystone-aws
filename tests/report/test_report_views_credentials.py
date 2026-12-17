"""Chosen readable views for items 4.6 and 4.7, through report_create with synthetic identities."""

from datetime import timedelta
from html import escape

import pytest

from drystone.mcp.i18n import engine_text
from drystone.mcp.server import build_server
from drystone.project.store import create_project, project_dir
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
from tests.mcp.test_report_tools import with_summary
from tests.project.test_project_store import make_project

AUTH = "iam/authorization_details"


def ago(days):
    return (NOW - timedelta(days=days)).isoformat()


def day(days):
    return (NOW - timedelta(days=days)).date().isoformat()


def _snapshot(tmp_path, language):
    project = make_project(active_phase="phase-4", language=language)
    directory = create_project(project, base=tmp_path)
    auth = authorization(
        identity_user("alice.person"),
        identity_user("svc-deploy"),
        identity_user("carol.reports"),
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
    ]
    save_full_snapshot(
        directory,
        project,
        [entry(AUTH, "global", auth), entry(REPORT, "global", report)],
    )
    return project.slug


def _report_html(tmp_path, language):
    slug = _snapshot(tmp_path, language)
    arguments = with_summary(tmp_path, slug, {"title": "IAM review", "items": ["4.6", "4.7"]})
    call_server_tool(build_server(slug, base=tmp_path), "report_create", **arguments)
    (file,) = (project_dir(slug, base=tmp_path) / "reports").glob("*.html")
    return file.read_text(encoding="utf-8")


def _warn(text):
    """An over-threshold cell: the text in the warning pill."""
    return (text, "sev-high")


def _row(*cells):
    return "<tr>" + "".join(_cell(cell) for cell in cells) + "</tr>"


def _cell(cell):
    if isinstance(cell, tuple):
        text, css = cell
        return f'<td><span class="pill {css}">{escape(text)}</span></td>'
    return f"<td>{escape(cell)}</td>"


def _table(html, caption):
    start = html.index(f"<figcaption>{caption}</figcaption>")
    return html[start : html.index("</table>", start)]


def test_credential_age_table_has_one_row_per_credential_in_english(tmp_path):
    html = _report_html(tmp_path, "en")
    table = _table(html, "Credential age")
    assert '<th scope="col">Credential</th>' in table
    assert '<th scope="col">Age (days)</th>' in table
    assert '<th scope="col">Over threshold</th>' in table
    rows = [
        _row("alice.person", "Password", "Enabled", "Not collected", "120", _warn("Yes")),
        _row("alice.person", "Key 1", "Active", day(100), "200", _warn("Yes")),
        _row("alice.person", "Key 2", "Inactive", "—", "—", "—"),
        _row("carol.reports", "Password", "Disabled", "Not collected", "—", "—"),
        _row("carol.reports", "Key 1", "Active", "No recorded use", "30", "No"),
        _row("carol.reports", "Key 2", "Inactive", "—", "—", "—"),
        _row("svc-deploy", "Password", "Disabled", "Not collected", "—", "—"),
        _row("svc-deploy", "Key 1", "Active", day(120), "10", "No"),
        _row("svc-deploy", "Key 2", "Inactive", "—", "—", "—"),
    ]
    for row in rows:
        assert row in table, row
    assert table.count("<tr>") == len(rows) + 1


def test_inactive_identities_table_has_one_row_per_identity_in_english(tmp_path):
    html = _report_html(tmp_path, "en")
    table = _table(html, "Inactive identities")
    assert '<th scope="col">Days unused</th>' in table
    rows = [
        _row("alice.person", "User", day(5), day(100), "5", "No"),
        _row("svc-deploy", "User", "—", day(120), "120", _warn("Yes")),
        _row("carol.reports", "User", "—", "No recorded use", "No recorded use", "—"),
        _row("ci-runner", "Role", "—", "—", "No recorded use", "—"),
    ]
    for row in rows:
        assert row in table, row
    assert table.count("<tr>") == len(rows) + 1


def test_both_views_sit_above_collapsed_full_item_data_in_english(tmp_path):
    html = _report_html(tmp_path, "en")
    first_table = html.index('<figure class="table readable">')
    assert first_table < html.index('<details class="full-data">')
    assert html.count('<figure class="table readable">') == 2
    assert "No readable table for this item" not in html


def test_credential_age_and_inactive_identities_are_labelled_in_spanish(tmp_path):
    html = _report_html(tmp_path, "es")
    credentials = _table(html, "Antigüedad de credenciales")
    assert '<th scope="col">Credencial</th>' in credentials
    assert '<th scope="col">Antigüedad (días)</th>' in credentials
    assert _row("alice.person", "Contraseña", "Habilitada", "No recogido", "120", _warn("Sí")) in (
        credentials
    )
    identities = _table(html, "Identidades inactivas")
    assert '<th scope="col">Último uso de consola</th>' in identities
    assert _row("ci-runner", "Rol", "—", "—", "Sin uso registrado", "—") in identities
    assert _row(
        "carol.reports", "Usuario", "—", "Sin uso registrado", "Sin uso registrado", "—"
    ) in (identities)


@pytest.mark.parametrize("language", ["en", "es"])
def test_report_text_uses_the_engine_strings(tmp_path, language):
    html = _report_html(tmp_path, language)
    assert engine_text("report.view.col.over", language) in html
    assert engine_text("report.view.caption.identities", language) in html
