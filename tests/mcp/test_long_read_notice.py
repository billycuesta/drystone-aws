"""Open multi-page phase_facts reads with a notice naming the page count."""

import re

import pytest

from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.mcp.test_reading import call_server_tool, make_project
from tests.mcp.test_security_control_size import POINT, _large_review


@pytest.mark.parametrize(("language", "notice"), [("en", "Long read: "), ("es", "Lectura larga: ")])
def test_multi_page_read_ends_with_a_notice_naming_the_page_count(tmp_path, language, notice):
    call = _large_review(tmp_path, language, 9)

    output = call("phase_facts", item_id=POINT)
    header, last = output.split("\n")[0], output.split("\n")[-1]

    match = re.fullmatch(r"(?:Page 1 of|Página 1 de) (\d+)", header)
    assert match and int(match[1]) >= 2
    assert last.startswith(notice) and f"{match[1]} " in last
    assert output.count(notice) == 1


def test_single_page_read_has_no_notice(tmp_path):
    project = make_project(language="en")
    create_project(project, base=tmp_path)
    server = build_server(project.slug, base=tmp_path)

    output = call_server_tool(server, "phase_facts", item_id="1.1")

    assert "Long read" not in output and "Lectura larga" not in output
