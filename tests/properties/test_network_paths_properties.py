"""Monotonicity and locality of the offline network path calculation."""

from hypothesis import given
from hypothesis import strategies as st

from tests.facts.test_network_paths import ACLS, GROUPS, acl_rule, eni, evaluate, fixture


def ports(result):
    return {
        (row["protocol"], port)
        for row in result["allowed"]
        for start, end in row["ports"]
        for port in range(start, end + 1)
    }


@given(start=st.integers(80, 95), end=st.integers(80, 95), number=st.sampled_from([1, 200]))
def test_adding_deny_never_opens_a_path(start, end, number):
    rows = fixture()
    before = evaluate(rows)
    rows[ACLS][1]["Entries"].append(
        acl_rule(number, False, min(start, end), max(start, end), action="deny")
    )
    assert ports(evaluate(rows)) <= ports(before)


@given(index=st.integers(0, 1), port=st.integers(80, 95))
def test_removing_allow_never_opens_a_path(index, port):
    rows = fixture()
    before = evaluate(rows, protocol="tcp", port=port)
    rows[GROUPS].pop(index)
    assert ports(evaluate(rows, protocol="tcp", port=port)) <= ports(before)


@given(port=st.integers(80, 95), protocol=st.sampled_from(["tcp", "6", "udp"]))
def test_reachable_has_ports_and_results_are_deterministic(port, protocol):
    rows = fixture()
    result = evaluate(rows, protocol=protocol, port=port)
    assert result["verdict"] != "reachable" or ports(result)
    for records in rows.values():
        records.reverse()
    assert evaluate(rows, protocol=protocol, port=port) == result


@given(name=st.text(alphabet="0123456789", min_size=1, max_size=10))
def test_unrelated_evidence_does_not_close_a_gap(name):
    rows = fixture()
    rows[ACLS] = None
    assert evaluate(rows)["verdict"] == "unknown"
    rows["ec2/vpcs"] = [{"VpcId": f"vpc-{name}"}]
    rows["inventory/ec2_instances"] = {"resources": [{"InstanceId": f"i-{name}"}]}
    rows["ec2/network_interfaces"].append(eni(name, "10.20.30.40", "subnet-other", []))
    assert evaluate(rows)["verdict"] == "unknown"
