"""The network path tool reads and cites a saved snapshot from any phase."""

import re

import pytest

from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.facts.test_network_paths import ENIS, REGION, eni, entry, fixture
from tests.mcp.test_reading import call_server_tool, make_project, save_full_snapshot, unalias


@pytest.mark.parametrize(
    ("language", "verdict", "basis", "policies", "ambiguous"),
    [
        (
            "en",
            "Reachability verdict: reachable",
            "not tested with traffic",
            "governed by policies",
            "Ambiguous",
        ),
        (
            "es",
            "Veredicto de alcanzabilidad: alcanzable",
            "sin probar con tráfico",
            "se rige por políticas",
            "Ambig",
        ),
    ],
)
def test_network_path_mcp(tmp_path, language, verdict, basis, policies, ambiguous):
    project = make_project(language=language, regions=[REGION])
    directory = create_project(project, base=tmp_path)
    rows = fixture()
    rows["lambda/network_configurations"] = [
        {"FunctionName": "outside-vpc"},
        {"FunctionName": "i-a"},
    ]
    rows[ENIS].extend(
        eni(
            f"extra{index}",
            f"10.0.1.{index + 2}",
            "subnet-a",
            ["sg-a"],
            Attachment={"InstanceId": "i-a"},
        )
        for index in range(12)
    )
    rows[ENIS].append(
        eni(
            "orphan",
            "10.0.1.20",
            "subnet-a",
            ["sg-a"],
            InterfaceType="interface",
            Description="RDSNetworkInterface",
        )
    )
    snapshot = save_full_snapshot(
        directory, project, tuple(entry(key, value) for key, value in rows.items())
    )
    server = build_server(project.slug, base=tmp_path)

    def call(source, **options):
        return unalias(
            call_server_tool(
                server, "network_path", source=source, destination="eni-bbb", **options
            )
        )

    selector = f"arn:aws:ec2:{REGION}:{project.account_id}:instance/i-a"
    first = call(selector, protocol="tcp", port=88)
    assert verdict in first and basis in first
    total = int(re.match(r"(?:Page 1 of|Página 1 de) (\d+)", first)[1])
    assert total > 1
    pages = [
        first,
        *(call(selector, protocol="tcp", port=88, page=page) for page in range(2, total + 1)),
    ]
    assert all(len(page) <= 4096 for page in pages)
    assert "eni-extra11" in "".join(pages)
    assert f"[[evidence:{snapshot}/ec2/security_group_rules@{REGION}]]" in "".join(pages)
    assert policies in call("outside-vpc") and verdict not in call("outside-vpc")
    orphan = call("eni-orphan", protocol="tcp", port=88)
    attribution = "unattributed" if language == "en" else "sin atribuir"
    assert verdict in orphan and f"eni-orphan (interface) — {attribution}" in orphan
    assert '"id":"eni-orphan","service":"ec2"' in orphan and "RDSNetworkInterface" not in orphan
    ambiguous_output = call("i-a")
    assert (
        ambiguous in ambiguous_output and "lambda" in ambiguous_output and "ec2" in ambiguous_output
    )
