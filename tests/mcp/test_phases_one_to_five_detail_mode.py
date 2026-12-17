"""Phases 1, 2, 3 and 5 facts withhold names by default and return them only in detail mode."""

import re

import pytest

from drystone.mcp.i18n import engine_text
from drystone.mcp.reading import _withhold_rendered_names, _withholds_names
from drystone.phases.loader import get_phase
from drystone.project.store import create_project
from tests.facts.test_exposure import exposure_fixture
from tests.facts.test_tables import entry
from tests.mcp.test_phase_four_detail_mode import TRUST
from tests.mcp.test_privilege_change import authorization
from tests.mcp.test_reading import call_tool, identity_role, identity_user, save_full_snapshot
from tests.mcp.test_segmentation_phase import REGION, topology
from tests.project.test_project_store import make_project

AUTH = "iam/authorization_details"
ARN_ACCOUNT = "arn:aws:{}:{}:123456789012:"
ITEMS = {
    "phase-1": [f"1.{number}" for number in range(1, 10)],
    "phase-2": [f"2.{number}" for number in range(1, 15)],
    "phase-3": [f"3.{number}" for number in range(1, 13)],
    "phase-5": [f"5.{number}" for number in range(1, 11)],
}
# Synthetic names seeded in every phase's evidence, and the one detail mode must return.
SEEDED = ("lb-audit-sample", "bucket-audit-sample", "user-audit-sample", "role-audit-sample")
DETAIL_NAME = {
    "phase-1": "auditor-sample",
    "phase-2": "lb-audit-sample",
    "phase-3": "fw-audit-sample",
    "phase-5": "user-audit-sample",
}
# Phases 1 and 5 end their JSON summaries with the notice; phases 2 and 3 render text pages.
NOTICE_PHASES = ("phase-1", "phase-5")
# No phase 3 fact renders a resource name yet, so its detail check covers only the notice.
NAMED_DETAIL_PHASES = ("phase-1", "phase-2", "phase-5")


def _seeded(tmp_path, phase, active=None):
    project = make_project(active_phase=active or phase, language="en", regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    rows = {}
    if phase in ("phase-1", "phase-3"):
        rows.update(
            topology(
                interfaces=[{"VpcId": "vpc-one", "NetworkInterfaceId": "eni-one"}],
            )
        )
        rows["ec2/vpcs"][0]["Tags"] = [{"Key": "Name", "Value": "vpc-name-sample"}]
        rows["network-firewall/firewalls"] = [
            {
                "FirewallName": "fw-audit-sample",
                "FirewallArn": (
                    "arn:aws:network-firewall:us-east-1:123456789012:firewall/fw-audit-sample"
                ),
                "VpcId": "vpc-one",
            }
        ]
    if phase == "phase-2":
        rows.update(exposure_fixture(ipv6=True))
        rows["elbv2/load_balancers"] = [
            {
                "LoadBalancerName": "lb-audit-sample",
                "LoadBalancerArn": (
                    "arn:aws:elasticloadbalancing:us-east-1:123456789012:"
                    "loadbalancer/app/lb-audit-sample/0123456789abcdef"
                ),
                "DNSName": "lb-audit-sample.example.com",
                "Scheme": "internet-facing",
                "Type": "application",
                "VpcId": "vpc-one",
                "SecurityGroups": ["sg-a"],
            }
        ]
        rows["s3/bucket_public_access"] = [{"Name": "bucket-audit-sample"}]
    if phase == "phase-5":
        rows[AUTH] = authorization(
            identity_user("user-audit-sample"),
            roles=[identity_role("team/role-audit-sample", AssumeRolePolicyDocument=TRUST)],
        )
    entries = [entry(key, "global" if key == AUTH else REGION, data) for key, data in rows.items()]
    save_full_snapshot(
        directory,
        project,
        entries,
        collected_by=f"arn:aws:iam::{project.account_id}:role/auditor-sample",
    )
    return project


@pytest.mark.parametrize("phase", sorted(ITEMS))
def test_default_facts_withhold_seeded_names_and_customer_arns(tmp_path, phase):
    project = _seeded(tmp_path, phase)
    summary = call_tool(tmp_path, project.slug, "phase_facts")
    if phase in NOTICE_PHASES:
        assert engine_text("facts.names.withheld", "en") in summary
    outputs = {"summary": summary}
    for item in ITEMS[phase]:
        outputs[item] = call_tool(tmp_path, project.slug, "phase_facts", item_id=item)
    if phase == "phase-1":
        # The caller's own identity is the subject of item 1.1 and stays visible there only.
        collector = f"arn:aws:iam::{project.account_id}:role/auditor-sample"
        assert collector in outputs["1.1"]
        assert collector not in outputs["summary"]
    for where, out in outputs.items():
        for name in SEEDED:
            assert name not in out, (where, name)
        if where != "1.1":
            assert ARN_ACCOUNT.format("iam", "") not in out, where
        assert ARN_ACCOUNT.format("elasticloadbalancing", "us-east-1") not in out, where


@pytest.mark.parametrize("phase", sorted(ITEMS))
def test_detail_mode_returns_seeded_names_and_says_they_were_requested(tmp_path, phase):
    project = _seeded(tmp_path, phase)
    summary = call_tool(tmp_path, project.slug, "phase_facts", detail=True)
    if phase in NOTICE_PHASES:
        assert engine_text("facts.names.requested", "en") in summary
    assert engine_text("facts.names.withheld", "en") not in summary
    found = set()
    for item in ITEMS[phase]:
        out = call_tool(tmp_path, project.slug, "phase_facts", item_id=item, detail=True)
        assert "[name " not in out and "[ARN withheld]" not in out, item
        found.update(name for name in (*SEEDED, DETAIL_NAME[phase]) if name in out)
    if phase in NAMED_DETAIL_PHASES:
        assert DETAIL_NAME[phase] in found


def test_identity_filter_needs_detail_mode_in_phase_five(tmp_path):
    project = _seeded(tmp_path, "phase-5")
    default = call_tool(
        tmp_path, project.slug, "phase_facts", item_id="5.1", identity="user-audit-sample"
    )
    assert engine_text("facts.names.identity_filter", "en") in default
    assert "user-audit-sample" not in default
    detailed = call_tool(
        tmp_path,
        project.slug,
        "phase_facts",
        item_id="5.1",
        identity="user-audit-sample",
        detail=True,
    )
    assert engine_text("facts.names.identity_filter", "en") not in detailed
    assert engine_text("facts.names.identity_unsupported", "en") not in detailed


@pytest.mark.parametrize("phase_id", ["phase-1", "phase-2", "phase-3", "phase-4", "phase-5"])
def test_phases_one_to_five_withhold_names_unless_detail_is_requested(phase_id):
    assert _withholds_names(get_phase(phase_id), detail=False) is True
    assert _withholds_names(get_phase(phase_id), detail=True) is False


def test_phase_six_facts_are_name_withheld_by_default():
    assert _withholds_names(get_phase("phase-6"), detail=False) is True


def test_rendered_withholding_keeps_citations_and_resource_ids():
    citation = "[[evidence:123456789012-20250101T000000000000Z/ec2/vpcs@us-east-1]]"
    text = (
        f"{citation} lb-audit-sample.example.com. "
        "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/lb-audit-sample "
        "vpc-00000001 lb-audit-sample"
    )
    names = {"lb-audit-sample", "lb-audit-sample.example.com"}
    assert _withhold_rendered_names(text, names) == (
        f"{citation} [name withheld]. [ARN withheld] vpc-00000001 [name withheld]"
    )


def test_withholding_exempts_only_aws_resource_ids_and_well_formed_citations():
    snapshot = "123456789012-20250101T000000000000Z"
    names = {"lb-audit-sample", "vpc-00000001x", "ec2"}
    # A name that merely has id-like shape is still withheld; a real id stays visible.
    assert _withhold_rendered_names("lb-audit-sample vpc-00000001", names) == (
        "[name withheld] vpc-00000001"
    )
    # Text in double brackets that is not a citation is scrubbed, citations pass unchanged.
    malformed = "[[evidence:x ec2 lb-audit-sample]]"
    assert _withhold_rendered_names(malformed, names) == (
        "[[evidence:x [name withheld] [name withheld]]]"
    )
    citation = f"[[evidence:{snapshot}/ec2/vpcs@us-east-1]]"
    assert _withhold_rendered_names(citation, names) == citation


KEY_CASES = (
    ("phase-1", "ec2/vpcs", REGION, "vpc-name-sample"),
    ("phase-2", "elbv2/load_balancers", REGION, "lb-audit-sample"),
    ("phase-2", "s3/bucket_public_access", REGION, "bucket-audit-sample"),
    ("phase-3", "network-firewall/firewalls", REGION, "fw-audit-sample"),
    ("phase-5", "iam/authorization_details", "global", "user-audit-sample"),
)


@pytest.mark.parametrize(("phase", "key", "region", "name"), KEY_CASES)
def test_raw_key_reads_withhold_names_whatever_phase_is_active(tmp_path, phase, key, region, name):
    project = _seeded(tmp_path, phase, active="phase-9")
    default = call_tool(tmp_path, project.slug, "read_evidence", key=key, region=region)
    assert name not in default
    assert ARN_ACCOUNT.format("iam", "") not in default
    assert engine_text("facts.names.withheld", "en") in default
    assert re.search(r"\[name \d+\]|\[name withheld\]", default)
    detailed = call_tool(
        tmp_path, project.slug, "read_evidence", key=key, region=region, detail=True
    )
    assert name in detailed
    assert engine_text("facts.names.requested", "en") in detailed
