"""Internet and peered-VPC results are localized, cited and paged by MCP."""

import re

import pytest

from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.facts.test_network_paths import ENIS, REGION, entry
from tests.facts.test_network_routing import IGWS, PEERS, internet_fixture, peered_fixture
from tests.mcp.test_reading import call_server_tool, make_project, save_full_snapshot, unalias


@pytest.mark.parametrize(
    ("language", "verdict", "internet", "page_header"),
    [
        ("en", "Reachability verdict: reachable", "Internet", r"Page 1 of (\d+)"),
        ("es", "Veredicto de alcanzabilidad: alcanzable", "Internet pública", r"Página 1 de (\d+)"),
    ],
)
@pytest.mark.parametrize("mode", ["ingress", "egress", "peering"])
def test_routed_path_mcp(tmp_path, language, verdict, internet, page_header, mode):
    project = make_project(language=language, regions=[REGION])
    directory = create_project(project, base=tmp_path)
    rows = peered_fixture() if mode == "peering" else internet_fixture()
    source, destination = {
        "ingress": ("internet", "i-b"),
        "egress": ("i-b", "internet"),
        "peering": ("i-a", "i-b"),
    }[mode]
    for index in range(10):
        rows[ENIS].append({**rows[ENIS][1], "NetworkInterfaceId": f"eni-extra{index}"})
    snapshot = save_full_snapshot(
        directory, project, tuple(entry(key, value) for key, value in rows.items())
    )
    server = build_server(project.slug, base=tmp_path)

    def call(page):
        return unalias(
            call_server_tool(
                server,
                "network_path",
                source=source,
                destination=destination,
                protocol="tcp",
                port=88,
                page=page,
            )
        )

    first = call(1)
    assert verdict in first
    if mode != "peering":
        assert internet in first
    total = int(re.match(page_header, first)[1])
    assert total > 1
    pages = [first, *(call(page) for page in range(2, total + 1))]
    assert all(len(page) <= 4096 for page in pages)
    rendered = "".join(pages)
    assert "eni-extra9" in rendered
    key, target = (PEERS, "pcx-one") if mode == "peering" else (IGWS, "igw-one")
    assert f"[[evidence:{snapshot}/{key}@{REGION}]]" in rendered
    assert f'"target":"{target}"' in rendered
