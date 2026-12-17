"""The offline MCP decision table explains and cites inapplicable security groups."""

import pytest

from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.facts.test_network_paths import ENIS, GROUPS, REGION, entry
from tests.facts.test_network_routing import internet_fixture
from tests.mcp.test_reading import call_server_tool, make_project, save_full_snapshot, unalias


def read_call(server, name, **kwargs):
    """Call a tool; facts in detail mode, and the own-account alias read back as the account id."""
    if name in ("phase_facts",):
        kwargs.setdefault("detail", True)
    return unalias(call_server_tool(server, name, **kwargs))


@pytest.mark.parametrize(
    ("language", "verdict", "layer", "reason"),
    [
        (
            "en",
            "Reachability verdict: reachable",
            "Destination security groups | allow",
            "Security groups do not apply to this interface",
        ),
        (
            "es",
            "Veredicto de alcanzabilidad: alcanzable",
            "Grupos de seguridad de destino | permite",
            "Los grupos de seguridad no se aplican a esta interfaz",
        ),
    ],
)
def test_mcp_explains_sg_exemption(tmp_path, language, verdict, layer, reason):
    project = make_project(language=language, regions=[REGION])
    directory = create_project(project, base=tmp_path)
    rows = internet_fixture()
    rows[ENIS][1].update(InterfaceType="network_load_balancer", Groups=[])
    del rows[GROUPS]
    snapshot = save_full_snapshot(
        directory, project, tuple(entry(key, value) for key, value in rows.items())
    )

    output = read_call(
        build_server(project.slug, base=tmp_path),
        "network_path",
        source="internet",
        destination="eni-bbb",
        protocol="tcp",
        port=88,
    )
    assert verdict in output
    assert f"{layer} | {ENIS}@{REGION} [[evidence:{snapshot}/{ENIS}@{REGION}]]" in output
    assert any(
        reason in line and '"interface_type":"network_load_balancer"' in line
        for line in output.splitlines()
    )
    assert GROUPS not in output


@pytest.mark.parametrize(
    ("language", "verdict", "layer", "reason"),
    [
        (
            "en",
            "Reachability verdict: unreachable",
            "Destination interface | block",
            "NAT gateways do not accept inbound connections",
        ),
        (
            "es",
            "Veredicto de alcanzabilidad: no alcanzable",
            "Interfaz de destino | bloquea",
            "Las puertas de enlace NAT no aceptan conexiones entrantes",
        ),
    ],
)
def test_mcp_explains_nat_destination_block(tmp_path, language, verdict, layer, reason):
    project = make_project(language=language, regions=[REGION])
    directory = create_project(project, base=tmp_path)
    rows = internet_fixture()
    rows[ENIS][1].update(InterfaceType="nat_gateway", Groups=[])
    snapshot = save_full_snapshot(
        directory, project, tuple(entry(key, value) for key, value in rows.items())
    )

    output = read_call(
        build_server(project.slug, base=tmp_path),
        "network_path",
        source="internet",
        destination="eni-bbb",
        protocol="tcp",
        port=88,
    )
    assert verdict in output
    assert f"{layer} | {ENIS}@{REGION} [[evidence:{snapshot}/{ENIS}@{REGION}]]" in output
    assert any(reason in line and '"ports":[]' in line for line in output.splitlines())
