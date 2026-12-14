"""Synthetic, saved network evidence for verified manual path regression tests."""

from drystone.facts.attack_paths import opaque_node
from drystone.mcp.reading import _attack_candidates
from drystone.phases.loader import get_phase
from drystone.project.store import load_project
from tests.facts.test_network_paths import fixture as network_fixture
from tests.mcp.test_administrative_permissions import BROAD, inline
from tests.mcp.test_data_store_inventory import EAST, review
from tests.mcp.test_reading import entry
from tests.mcp.test_workload_roles import authorization, instance, role_detail


def supported_network(tmp_path, language):
    first, second = instance(1), instance(2)
    second["IamInstanceProfile"] = {
        "Arn": "arn:aws:iam::123456789012:instance-profile/admin",
        "Id": "AIPAXAMPLE2",
    }
    role_a = role_detail()
    role_b = role_detail(
        role_arn="arn:aws:iam::123456789012:role/administrator",
        role_id="AROAXAMPLE2",
        arn=second["IamInstanceProfile"]["Arn"],
        id_=second["IamInstanceProfile"]["Id"],
    )
    role_b["RolePolicyList"] = [inline("Admin", BROAD)]
    network = network_fixture()
    for number, host in enumerate((first, second)):
        network["ec2/network_interfaces"][number]["Attachment"]["InstanceId"] = host["InstanceId"]
    directory, _, tool, _ = review(
        tmp_path,
        language,
        [entry("inventory/ec2_instances", EAST, {"count": 2, "resources": [first, second]})],
        full=[
            authorization(role_a, role_b),
            *(entry(key, EAST, value) for key, value in network.items()),
        ],
    )
    project = load_project(directory.name, base=directory.parent)
    item = next(item for item in get_phase("phase-8").items if item.id == "8.5")
    _, origins = _attack_candidates(directory, item, project)
    link = next(
        link for link in origins if link.mechanism == "network_reach" and link.status == "verified"
    )
    link = link.model_copy(
        update={
            "source": opaque_node(project.account_id, link.source),
            "target": opaque_node(project.account_id, link.target),
        }
    )
    return directory, tool, link
