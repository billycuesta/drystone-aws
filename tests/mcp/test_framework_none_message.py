"""Automatic phase review for a project without a framework (ticket 01 of the audit restart)."""

from mcp.types import ElicitResult

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project, save_framework
from tests.mcp.test_confirm import call_text
from tests.project.test_project_store import make_project


def audit(tmp_path, framework="none", language="en"):
    project = make_project(framework=framework, language=language)
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    return directory, build_server(project.slug, base=tmp_path)


def recorder(messages):
    async def answer(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="cancel")

    return answer


def test_review_without_framework_names_the_command_and_offers_no_dialog(tmp_path):
    _, server = audit(tmp_path)
    messages = []

    response = call_text(
        server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=recorder(messages)
    )

    assert messages == []
    assert 'drystone project framework acme "PCI DSS v4.0.1"' in response
    assert "no framework" in response.lower() and "without" in response.lower()
    assert "Pending items" in response


def test_review_without_framework_explains_in_spanish(tmp_path):
    _, server = audit(tmp_path, language="es")

    response = call_text(server, "automatic_phase_review", {"phase_id": "phase-1"})

    assert 'drystone project framework acme "PCI DSS v4.0.1"' in response
    assert "marco normativo" in response.lower()


def test_review_offers_the_dialog_once_the_framework_is_set(tmp_path):
    directory, server = audit(tmp_path)
    save_framework("acme", "PCI DSS v4.0.1", base=tmp_path)
    messages = []

    response = call_text(
        server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=recorder(messages)
    )

    assert len(messages) == 1 and "framework" in messages[0].lower()
    assert "not started" in response.lower()
    assert not read_logbook(directory).by_type("review_run_started")
