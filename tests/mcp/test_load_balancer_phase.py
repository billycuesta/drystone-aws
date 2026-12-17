import re
from copy import deepcopy

import pytest

from drystone.logbook.citations import check_citation
from drystone.logbook.store import read_logbook
from tests.facts.test_load_balancer_exposure import V2, load_balancer_fixture
from tests.facts.test_network_paths import ENIS, GROUPS, group
from tests.facts.test_network_paths import REGION as FIXTURE_REGION
from tests.mcp.test_reading import call_server_tool, unalias
from tests.mcp.test_segmentation_phase import REGION, prepared


def read_call(server, name, **kwargs):
    """Call a tool; facts in detail mode, and the own-account alias read back as the account id."""
    if name in ("phase_facts",):
        kwargs.setdefault("detail", True)
    return unalias(call_server_tool(server, name, **kwargs))


@pytest.mark.parametrize(
    ("language", "summary", "first_leg", "second_leg", "stopped"),
    [
        (
            "en",
            "Summary",
            "Internet → load balancer",
            "Load balancer → target",
            "Entry point reachable, targets not reachable",
        ),
        (
            "es",
            "Resumen",
            "Internet → balanceador",
            "Balanceador → destino",
            "Punto de entrada alcanzable, destinos no alcanzables",
        ),
    ],
)
def test_phase_2_load_balancer_facts_and_tls_proposal(
    tmp_path, language, summary, first_leg, second_leg, stopped
):
    rows = load_balancer_fixture()
    row = rows[V2][0]
    row["LoadBalancerArn"] = row["LoadBalancerArn"].replace(FIXTURE_REGION, REGION)
    rows["ec2/security_group_rules"].pop()
    server, directory = prepared(tmp_path, rows, language=language)
    read_call(server, "phase_start", phase_id=2)
    (state,) = read_logbook(directory).findings().values()
    assert state.undecided
    proposal = state.proposal
    assert (proposal.category, proposal.item_id, proposal.severity) == (
        "obsolete_tls_accepted",
        "2.11",
        "medium",
    )
    assert "listener-web" in proposal.description and "TLSv1" in proposal.description
    assert proposal.citations and all(
        check_citation(directory, citation).status.value == "collected"
        for citation in proposal.citations
    )
    tls = read_call(server, "phase_facts", item_id="2.11", region=REGION)
    assert summary in tls and "TLSv1.2" in tls and "example-cipher" in tls
    assert "/elbv2/load_balancers@" in tls
    assert "listener-web" not in read_call(
        server, "phase_facts", item_id="2.11", region="us-west-2"
    )
    entry_points = read_call(server, "phase_facts", item_id="2.1")
    assert "web.example.test" in entry_points
    result = "\n".join(
        read_call(server, "phase_facts", item_id="2.4", page=page) for page in range(1, 5)
    )
    assert all(
        text in result for text in (first_leg, second_leg, stopped, "listener-web", "i-b", "8080")
    )


def four_target_alb():
    rows = load_balancer_fixture()
    lb = rows[V2][0]
    arn_base = f"arn:aws:elasticloadbalancing:{REGION}:123456789012:"
    path = "app/public-web-load-balancer/1234567890abcdef"
    front, backend = rows[ENIS]
    front["Description"] = f"ELB {path}"
    lb["LoadBalancerArn"] = f"{arn_base}loadbalancer/{path}"
    (listener,) = lb["Listeners"]
    listener["ListenerArn"] = f"{arn_base}listener/{path}/0000000000000001"
    lb["Listeners"].append(
        dict(listener, Port=8443, ListenerArn=f"{arn_base}listener/{path}/0000000000000002")
    )
    rows[GROUPS].append(group("sgr-front-alt", "sg-a", False, 8443, 8443, CidrIpv4="0.0.0.0/0"))
    for i in range(2, 5):
        target = deepcopy(backend)
        target.update(
            NetworkInterfaceId=f"eni-backend-{i}",
            PrivateIpAddress=f"10.0.2.{i}",
            Attachment={"InstanceId": f"i-backend-{i}"},
        )
        rows[ENIS].append(target)
        lb["TargetGroups"][0]["Targets"].append({"Target": {"Id": f"i-backend-{i}", "Port": 8080}})
    return rows


def test_2_4_compacts_pages_without_dropping_decisions(tmp_path):
    rows = four_target_alb()
    server, _ = prepared(tmp_path, rows, language="en")

    def page(number):
        return unalias(read_call(server, "phase_facts", item_id="2.4", page=number))

    first = page(1)
    total = int(re.match(r"Page 1 of (\d+)\n", first)[1])
    assert total < 6  # Same fixture rendered on six pages at 140b3740.
    pages = [first, *(page(number) for number in range(2, total + 1))]
    lb = rows[V2][0]
    assert first.count(lb["LoadBalancerArn"]) == 1
    decisions = []
    for rendered in pages:
        for listener in lb["Listeners"]:
            arn = listener["ListenerArn"]
            protocol_port = f"HTTPS/{listener['Port']}"
            short = f"public-web-load-balancer {protocol_port}"
            if arn in rendered or short in rendered:
                assert rendered.count(arn) == 1
                assert short not in rendered[: rendered.index(arn)]
                rendered = rendered.replace(f"{arn} ({protocol_port})", short)
        decisions.extend(line for line in rendered.splitlines() if "(tcp):" in line)

    expected = []
    for port, rule in ((443, "sgr-front"), (8443, "sgr-front-alt")):
        label = f"listener public-web-load-balancer HTTPS/{port}"
        expected.extend(
            f"Internet → load balancer, {label}; internet → eni-aaa (tcp): {decision}."
            for decision in (
                "Route table — allow; internet gateway (rtb-main, igw-a)",
                "Destination network ACL — allow; 100 (acl-a)",
                f"Destination security groups — allow; {rule} (sg-a)",
            )
        )
        targets = [
            ("i-b", "eni-bbb"),
            *((f"i-backend-{i}", f"eni-backend-{i}") for i in range(2, 5)),
        ]
        expected.extend(
            f"Load balancer → target {target} (HTTP/8080), {label}; "
            f"eni-aaa → {eni} (tcp): {decision}."
            for target, eni in targets
            for decision in (
                "Source security groups — allow; sgr-back (sg-a)",
                "Source network ACL — allow; 100 (acl-a)",
                "Route table — allow; local route (rtb-main, local)",
                "Destination network ACL — allow; 100 (acl-b)",
                "Destination security groups — allow; sgr-target (sg-b)",
            )
        )
    assert decisions == expected
    assert set(re.findall(r"\[\[evidence:[^]]+\]\]", "\n".join(pages))) == {
        f"[[evidence:123456789012-20250101T000000000000Z/{key}@{REGION}]]"
        for key in (
            "ec2/internet_gateways",
            "ec2/network_acls",
            "ec2/network_interfaces",
            "ec2/route_tables",
            "ec2/security_group_rules",
            "ec2/subnets",
            "elb/load_balancers",
            V2,
            "inventory/ec2_addresses",
            "inventory/ec2_instances",
        )
    }


def test_2_11_listener_details_use_protocol_and_port_after_first_arn(tmp_path):
    rows = four_target_alb()
    server, _ = prepared(tmp_path, rows, language="en")
    tls = read_call(server, "phase_facts", item_id="2.11")
    for listener in rows[V2][0]["Listeners"]:
        arn = listener["ListenerArn"]
        assert tls.count(arn) == 1
        assert (
            f"public-web-load-balancer HTTPS/{listener['Port']} — cipher suites: example-cipher."
            in tls[tls.index(arn) :].splitlines()
        )
