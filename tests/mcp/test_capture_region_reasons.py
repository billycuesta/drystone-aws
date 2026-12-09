import pytest
from mcp.types import ElicitResult

from drystone.collect.aws import inventory
from drystone.core.evidence import CollectionStatus
from drystone.facts.inventory import propose_inventory
from drystone.project.store import create_project
from tests.cli.snapshot_support import FakeSession
from tests.facts.test_tables import entry as make_entry
from tests.mcp.test_capture_inventory import call_capture, capture_server
from tests.mcp.test_confirm import AUDITOR_REFUSAL, CONFIRMATION_PROTOCOLS, call_text
from tests.project.test_project_store import make_project


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_proposed_regions_explain_each_reason_in_status_and_dialog(
    tmp_path, monkeypatch, language, protocol
):
    project = make_project(language=language, regions=("eu-central-1", "us-east-1", "ap-east-1"))
    create_project(project, base=tmp_path)

    def collect(ctx, *, progress):
        def entry(*args):
            return make_entry(*args).model_copy(update={"collected_at": ctx.clock()})

        regions = entry(
            "inventory/regions",
            "global",
            [
                {"RegionName": region, "OptInStatus": "opt-in-not-required"}
                for region in ("us-east-1", "us-west-2", "eu-central-1", "eu-west-1")
            ]
            + [{"RegionName": "ap-east-1", "OptInStatus": "not-opted-in"}],
        )
        regional = (
            entry("inventory/ec2_instances", "us-east-1", {"count": 1}),
            entry("inventory/ec2_volumes", "us-west-2", {"count": 2}),
            entry("inventory/ec2_instances", "us-west-2", {"count": 6}),
            entry("inventory/lambda_functions", "us-west-2", {"count": 2}),
            entry("inventory/ec2_vpcs", "us-west-2", {"count": 3}),
            entry("inventory/rds_instances", "us-west-2", None, CollectionStatus.access_denied),
            entry(
                "inventory/ec2_vpcs",
                "eu-central-1",
                {"count": 1, "resources": [{"VpcId": "vpc-123", "IsDefault": True}]},
            ),
        )
        return (regions, *regional), propose_inventory(regions, regional, ())

    monkeypatch.setattr(inventory, "collect_inventory", collect)
    server = capture_server(project, tmp_path, FakeSession(), lambda *_: None)
    assert "Inventory job started" in call_capture(server, "snapshot_inventory")
    status = call_capture(server, "snapshot_status").splitlines()
    assert "Status: awaiting_regions" in status
    regions = "us-east-1, us-west-2, eu-central-1"
    if language == "en":
        label = "Proposed regions"
        reasons = [
            "  us-east-1: resources: 1 (EC2 instances); previously confirmed",
            "  us-west-2: resources: 13 (EC2 instances, VPCs, EBS volumes)",
            "  eu-central-1: previously confirmed",
        ]
    else:
        label = "Regiones propuestas"
        reasons = [
            "  us-east-1: recursos: 1 (instancias de EC2); confirmada previamente",
            "  us-west-2: recursos: 13 (instancias de EC2, VPC, volúmenes de EBS)",
            "  eu-central-1: confirmada previamente",
        ]
    prompts = []

    async def decline(ctx, params):
        prompts.append(params.message.splitlines())
        assert params.requested_schema["properties"]["regions"]["default"] == regions
        return ElicitResult(action="decline")

    assert call_text(server, "snapshot_regions_confirm", protocol=protocol, callback=decline) == (
        AUDITOR_REFUSAL
    )
    [prompt] = prompts
    assert prompt[1:5] == [f'{label}: "{regions}"', *reasons]
    start = status.index(f"{label}: {regions}") + 1
    assert status[start : start + 3] == reasons
