"""A customer prefix list has the same semantics as its matching CIDR rules."""

from hypothesis import given
from hypothesis import strategies as st

from tests.facts.test_network_paths import GROUPS, evaluate, fixture
from tests.facts.test_network_prefix_lists import LISTS, customer, use_prefix_group


@given(st.sets(st.integers(0, 5), max_size=6))
def test_customer_prefix_list_matches_equivalent_sg_rules(octets):
    cidrs = [f"10.0.{octet}.0/24" for octet in sorted(octets)]
    rows = fixture()
    use_prefix_group(rows, "pl-customer")
    rows[LISTS] = [customer(*cidrs)]
    result = evaluate(rows, protocol="tcp", port=88)
    rows[LISTS][0]["Entries"].reverse()
    assert result == evaluate(rows, protocol="tcp", port=88)
    template = rows[GROUPS].pop(0)
    template.pop("PrefixListId")
    rows[GROUPS].extend(
        dict(template, SecurityGroupRuleId=f"sgr-{index}", CidrIpv4=cidr)
        for index, cidr in enumerate(cidrs)
    )
    expanded = evaluate(rows, protocol="tcp", port=88)
    assert (result["verdict"], result["allowed"]) == (expanded["verdict"], expanded["allowed"])
