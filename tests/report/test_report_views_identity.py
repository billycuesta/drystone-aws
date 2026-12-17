"""Readable views for items 4.2 and 4.4, end to end through report_create with synthetic data."""

import re

import pytest

from drystone.mcp.i18n import engine_text
from drystone.mcp.server import build_server
from drystone.project.store import create_project, project_dir
from drystone.report.readable import ReadableTable, readable_tables
from tests.facts.test_tables import entry
from tests.mcp.test_privilege_change import authorization
from tests.mcp.test_reading import (
    DEVICES,
    REPORT,
    call_server_tool,
    identity_credentials,
    identity_user,
    save_full_snapshot,
)
from tests.mcp.test_report_tools import with_summary
from tests.project.test_project_store import make_project

AUTH = "iam/authorization_details"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
YES_NO = {"en": ("Yes", "No"), "es": ("Sí", "No")}
INVENTORY = {"en": "Identity inventory", "es": "Inventario de identidades"}
MFA = {"en": "Console users and MFA", "es": "Usuarios de consola y MFA"}
HEADERS = {
    "en": (
        ["User", "Type", "Console", "MFA", "Active keys", "Admin", "Direct policies"],
        ["User", "Console", "MFA"],
    ),
    "es": (
        ["Usuario", "Tipo", "Consola", "MFA", "Claves activas", "Admin", "Políticas directas"],
        ["Usuario", "Consola", "MFA"],
    ),
}


def _identity_project(tmp_path, language):
    project = make_project(active_phase="phase-4", language=language)
    directory = create_project(project, base=tmp_path)
    auth = authorization(
        identity_user("ana.admin", AttachedManagedPolicies=[{"PolicyArn": ADMIN_ARN}]),
        identity_user("svc-build"),
        identity_user("max.mfa"),
    )
    report = [
        identity_credentials(
            "ana.admin",
            password_enabled="true",
            access_key_1_active="true",
        ),
        identity_credentials("svc-build", access_key_1_active="true", access_key_2_active="true"),
        identity_credentials("max.mfa", password_enabled="true", mfa_active="true"),
    ]
    devices = {"by_user": {"max.mfa": [{"SerialNumber": "arn:aws:iam::123456789012:mfa/max"}]}}
    save_full_snapshot(
        directory,
        project,
        [
            entry(AUTH, "global", auth),
            entry(REPORT, "global", report),
            entry(DEVICES, "global", devices),
        ],
    )
    return project


def _report_html(tmp_path, slug, language):
    arguments = with_summary(
        tmp_path, slug, {"title": "Identities", "phase": "phase-4", "detail": "full"}
    )
    call_server_tool(build_server(slug, base=tmp_path), "report_create", **arguments)
    (file,) = sorted((project_dir(slug, base=tmp_path) / "reports").glob("*.html"))
    return file.read_text(encoding="utf-8")


def _raw_rows(html, caption):
    start = html.index(f"<figcaption>{caption}</figcaption>")
    block = html[start : html.index("</table>", start)]
    return [
        re.findall(r"<t[hd][^>]*>(.*?)</t[hd]>", row)
        for row in re.findall(r"<tr>(.*?)</tr>", block)
    ]


def _rows(html, caption):
    start = html.index(f"<figcaption>{caption}</figcaption>")
    block = html[start : html.index("</table>", start)]
    return [
        [re.sub(r"<[^>]+>", "", cell) for cell in re.findall(r"<t[hd][^>]*>(.*?)</t[hd]>", row)]
        for row in re.findall(r"<tr>(.*?)</tr>", block)
    ]


@pytest.mark.parametrize("language", ["en", "es"])
def test_item_4_2_and_4_4_tables_read_the_identity_facts(tmp_path, language):
    project = _identity_project(tmp_path, language)
    html = _report_html(tmp_path, project.slug, language)
    inventory, mfa = _rows(html, INVENTORY[language]), _rows(html, MFA[language])
    headers_42, headers_44 = HEADERS[language]
    assert inventory[0] == headers_42
    # Rows follow the identity list, which is sorted by name.
    assert [row[0] for row in inventory[1:]] == ["ana.admin", "max.mfa", "svc-build"]
    # Console, MFA, active keys (all slots known), admin and direct policies.
    yes, no = YES_NO[language]
    # ana.admin holds the admin policy directly, so the direct column is Yes too.
    assert inventory[1][2:] == [yes, no, "1", yes, yes]
    assert inventory[2][2:] == [yes, yes, "0", no, no]
    assert inventory[3][2:] == [no, no, "2", no, no]
    assert mfa[0] == headers_44
    assert mfa[1:] == [
        ["ana.admin", yes, no],
        ["max.mfa", yes, yes],
        ["svc-build", no, no],
    ]


@pytest.mark.parametrize("language", ["en", "es"])
def test_an_administrator_without_mfa_has_a_danger_pill_on_its_mfa_cell(tmp_path, language):
    project = _identity_project(tmp_path, language)
    html = _report_html(tmp_path, project.slug, language)
    no = YES_NO[language][1]
    inventory = _raw_rows(html, INVENTORY[language])
    # ana.admin is the only administrator without MFA: its MFA cell is the one pill of the table.
    assert inventory[1][0] == "ana.admin"
    assert inventory[1][3] == f'<span class="pill sev-critical">{no}</span>'
    assert [cell for row in inventory[1:] for cell in row if "pill" in cell] == [inventory[1][3]]


@pytest.mark.parametrize("language", ["en", "es"])
def test_item_4_4_has_no_pill_because_it_cannot_tell_administrators(tmp_path, language):
    project = _identity_project(tmp_path, language)
    html = _report_html(tmp_path, project.slug, language)
    mfa = _raw_rows(html, MFA[language])
    assert not [cell for row in mfa for cell in row if "pill" in cell]


def test_the_views_show_the_spanish_type_labels(tmp_path):
    project = _identity_project(tmp_path, "es")
    html = _report_html(tmp_path, project.slug, "es")
    types = [row[1] for row in _rows(html, INVENTORY["es"])[1:]]
    assert set(types) <= {"Persona", "Servicio", "Tercero", "—"}
    assert "Sí" in html


def test_views_cap_rows_and_keep_the_total():
    facts = {
        "drystone.facts.iam.identities:identities": {
            "users": [
                {"name": f"user-{n}", "password": {"enabled": True}, "mfa_active": False}
                for n in range(5)
            ]
        }
    }
    (table,) = readable_tables("4.2", facts, "en", 2)
    assert isinstance(table, ReadableTable)
    assert len(table.rows) == 2
    assert table.total == 5
    assert table.rows[0][2:4] == ("Yes", "No")


def test_partial_key_slots_show_a_dash_not_a_count():
    facts = {
        "drystone.facts.iam.identities:identities": {
            "users": [
                {
                    "name": "partial",
                    "access_key_slots": {
                        "1": {"active": True},
                        "2": {"active": None},
                    },
                }
            ]
        }
    }
    (table,) = readable_tables("4.2", facts, "en", 200)
    assert table.rows[0][4] == "—"


def test_a_missing_fact_falls_back_to_the_generic_table():
    facts = {"x:summary": {"ok": True}}
    assert readable_tables("4.4", facts, "en", 200) == readable_tables("9.9", facts, "en", 200)
    assert engine_text("report.view.col.user", "en") == "User"
