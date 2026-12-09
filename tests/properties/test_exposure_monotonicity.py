from hypothesis import given
from hypothesis import strategies as st

from tests.facts.test_exposure import exposure_fixture, fact
from tests.facts.test_network_paths import ACLS, GROUPS, acl_rule, group


def reachable(rows):
    return {
        (row["values"]["resource"], protocol, port)
        for row in fact("2.4", rows)["rows"]
        for protocol, ranges in row["values"]["allowed"].items()
        for start, end in ranges
        for port in range(start, end + 1)
    }


@given(
    start=st.integers(1, 1024),
    width=st.integers(0, 100),
    deny=st.integers(1, 1124),
    ipv6=st.booleans(),
    layer=st.sampled_from(("sg", "acl_ingress", "acl_return")),
)
def test_removing_an_allow_cannot_add_effective_exposure(start, width, deny, ipv6, layer):
    rows = exposure_fixture(ipv6=ipv6)
    peer = {"CidrIpv6": "::/0"} if ipv6 else {"CidrIpv4": "0.0.0.0/0"}
    rules = rows[GROUPS]
    rules.append(group("sgr-more", "sg-a", False, start, start + width, **peer))
    acls = rows[ACLS][0]["Entries"]
    acls[:1] = [
        acl_rule(80, False, start, start + width, ipv6=ipv6),
        acl_rule(90, False, deny, deny, action="deny", ipv6=ipv6),
        acl_rule(100, False, 22, 22, ipv6=ipv6),
    ]
    before = reachable(rows)
    if layer == "sg":
        rules.pop()
    else:
        acls.pop(0 if layer == "acl_ingress" else -1)
    assert reachable(rows) <= before
