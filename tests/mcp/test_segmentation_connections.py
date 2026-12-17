import pytest

from tests.mcp.test_reading import call_server_tool, unalias
from tests.mcp.test_segmentation_phase import prepared


def read_call(server, name, **kwargs):
    """Call a tool; facts in detail mode, and the own-account alias read back as the account id."""
    if name in ("phase_facts",):
        kwargs.setdefault("detail", True)
    return unalias(call_server_tool(server, name, **kwargs))


@pytest.mark.parametrize(
    ("language", "summary", "principal"),
    [("en", "Summary", "Allowed principal"), ("es", "Resumen", "Principal autorizado")],
)
def test_connections_summary_and_private_link_permissions(tmp_path, language, summary, principal):
    balancer = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/test/abc"
    rows = {
        "ec2/vpc_endpoint_service_configurations": [
            {
                "ServiceId": "vpce-svc-one",
                "ServiceState": "Available",
                "NetworkLoadBalancerArns": [balancer],
                "AllowedPrincipalsStatus": "collected",
                "AllowedPrincipals": [
                    {"Principal": "*", "PrincipalType": "All"},
                    {
                        "Principal": "arn:aws:iam::098765432109:role/auditor",
                        "PrincipalType": "Role",
                    },
                ],
            },
        ],
        "elbv2/endpoint_service_load_balancers": [
            {
                "LoadBalancerArn": balancer,
                "VpcId": "vpc-one",
            },
        ],
        "ec2/vpcs": [{"VpcId": "vpc-one"}],
    }
    server, _ = prepared(tmp_path, rows, language=language)
    assert "Phase started." in read_call(server, "phase_start", phase_id=3)
    first = read_call(server, "phase_facts", item_id="3.8", vpc="vpc-one")
    assert summary in first and "PrivateLink" in first and "[[evidence:" in first
    details = read_call(server, "phase_facts", item_id="3.8", page=2, vpc="vpc-one")
    assert all(
        value in details
        for value in (
            "vpce-svc-one",
            "vpc-one",
            f"{principal} *",
            "cuenta externa A" if language == "es" else "external account A",
            "[[evidence:",
        )
    )
    excluded = read_call(server, "phase_facts", item_id="3.8", vpc="vpc-other", page=2)
    assert "vpce-svc-one" not in excluded


def test_principals_are_paged_with_citations_and_no_row_loss(tmp_path):
    principals = [f"arn:aws:iam::098765432109:role/auditor-{i:03d}" for i in range(90)]
    rows = {
        "ec2/vpc_endpoint_service_configurations": [
            {
                "ServiceId": "vpce-svc-many",
                "AllowedPrincipalsStatus": "collected",
                "AllowedPrincipals": [
                    {"Principal": arn, "PrincipalType": "Role"} for arn in principals
                ],
            }
        ],
    }
    server, _ = prepared(tmp_path, rows, language="en")
    read_call(server, "phase_start", phase_id=3)
    opts = {"item_id": "3.8", "region": "us-east-1"}
    first = read_call(server, "phase_facts", **opts)
    total = int(first.splitlines()[0].rsplit(" ", 1)[-1])
    assert total > 2 and "Details start on page 2" in first
    details = [read_call(server, "phase_facts", **opts, page=page) for page in range(2, total + 1)]
    assert all(
        len(page) <= 4096 and "/ec2/vpc_endpoint_service_configurations@us-east-1]]" in page
        for page in details
    )
    rendered = "\n".join(details)
    assert all(
        rendered.count(arn.replace("098765432109", "external-account-a")) == 1 for arn in principals
    )
