"""Route decisions are monotone when removing entries cannot uncover a fallback."""

from ipaddress import ip_address, ip_network

from hypothesis import given
from hypothesis import strategies as st

from tests.facts.test_network_paths import ENIS, ROUTES, evaluate, fixture
from tests.facts.test_network_routing import PEERS, TGWS, peered_fixture, route, table
from tests.properties.test_network_paths_properties import ports

_TARGETS = (
    {"GatewayId": "local"},
    {"state": "blackhole", "GatewayId": "local"},
    {"VpcPeeringConnectionId": "pcx-deleted"},
    {"VpcPeeringConnectionId": "pcx-one"},
    {"TransitGatewayId": "tgw-one"},
)


@given(ipv6=st.booleans(), peered=st.booleans(), data=st.data())
def test_removing_a_nonshadowing_route_never_opens_a_path(ipv6, peered, data):
    peering = peered_fixture(ipv6=ipv6)
    rows = peering if peered else fixture(ipv6=ipv6)
    rows[PEERS] = [
        *peering[PEERS],
        {"VpcPeeringConnectionId": "pcx-deleted", "Status": {"Code": "deleted"}},
    ]
    rows[TGWS] = [{"TransitGatewayId": "tgw-one", "State": "available"}]
    source, destination = rows[ENIS]
    address = ip_address(
        destination["Ipv6Addresses"][0]["Ipv6Address"] if ipv6 else destination["PrivateIpAddress"]
    )
    # Flipping the highest bit gives a nonmatching network at every generated prefix.
    other = type(address)(int(address) ^ (1 << (address.max_prefixlen - 1)))
    prefixes = data.draw(
        st.lists(st.integers(1, address.max_prefixlen), min_size=5, max_size=5, unique=True),
        label="distinct prefixes",
    )
    matches = data.draw(
        st.sets(st.integers(0, 4), min_size=1), label="routes that match the destination"
    )
    remove = data.draw(st.integers(0, 4), label="route to remove")
    networks = [
        ip_network(f"{address if index in matches else other}/{prefix}", strict=False)
        for index, prefix in enumerate(prefixes)
    ]
    routes = [route(str(cidr), **target) for cidr, target in zip(networks, _TARGETS, strict=True)]
    # Vary only the forward table, keeping the return route usable in both topologies.
    forward = table("rtb-generated", source["VpcId"], source["SubnetId"], *routes)
    if peered:
        rows[ROUTES][0] = forward
    else:
        rows[ROUTES].append(forward)
    before = evaluate(rows, protocol="tcp")
    removed = networks.pop(remove)
    forward["Routes"].pop(remove)
    after = evaluate(rows, protocol="tcp")
    if not (
        address in removed
        and any(address in cidr and cidr.prefixlen < removed.prefixlen for cidr in networks)
    ):
        assert ports(after) <= ports(before)


@given(prefix=st.integers(17, 32), port=st.integers(85, 90), gap=st.booleans())
def test_selected_blackhole_never_yields_reachable(prefix, port, gap):
    rows = fixture()
    rows[ROUTES][0]["Routes"].append(
        route(f"10.0.2.1/{prefix}", state="blackhole", VpcPeeringConnectionId="pcx-one")
    )
    rows[PEERS] = None if gap else []
    assert evaluate(rows, protocol="tcp", port=port)["verdict"] == "unreachable"
