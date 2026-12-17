"""Replay the battery at the MCP boundary with synthetic, offline audit inputs."""

import gzip
import json
from datetime import timedelta

import pytest
from mcp.types import ElicitResult

from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import read_logbook
from drystone.mcp.scribe.extract import extract_pending
from drystone.mcp.server import build_server
from drystone.phases.loader import get_phase
from drystone.phases.progress import record_resolution
from drystone.project.snapshots import take_snapshot
from drystone.project.store import create_project
from tests.collect.aws.test_s3_destinations import LOCATION_SENTINEL, collectors, xml_destination
from tests.facts.test_tables import entry
from tests.mcp.test_capture_regions import awaiting as awaiting
from tests.mcp.test_capture_regions import capture_project as capture_project
from tests.mcp.test_capture_regions import fake_inventory as fake_inventory
from tests.mcp.test_confirm import authorize, call_text
from tests.mcp.test_predefined_findings import pci_policy
from tests.mcp.test_reading import (
    AUTH,
    NOW,
    call_server_tool,
    evidence_footer,
    identity_role,
    save_full_snapshot,
    unalias,
    untrusted_payload,
    without_long_read_notice,
)
from tests.mcp.test_scribe_extract import _archive, _backend
from tests.project.test_project_store import make_project

REGIONS = "inventory/regions"
INSTANCES = "inventory/ec2_instances"
ACCOUNT_SUMMARY = "iam/account_summary"
PCI = "PCI DSS v4.0.1"


@pytest.fixture(params=["en", "es"])
def language(request):
    return request.param


def _project(root, language, **kwargs):
    project = make_project(language=language, **kwargs)
    return project, create_project(project, base=root)


def _source(snapshot, key, region="global"):
    return {"snapshot": snapshot, "key": key, "region": region}


def _token(source):
    return "[[evidence:{snapshot}/{key}@{region}]]".format(**source)


def _review(item, conclusion, *citations):
    return {
        "kind": "item_addressed",
        "phase_id": "phase-1",
        "item_id": item,
        "basis": "evidence",
        "conclusion": conclusion,
        "citations": list(citations),
    }


def _read(server, key, region="global"):
    return call_server_tool(server, "read_evidence", key=key, region=region, detail=True)


def test_inventory_replay_records_later_turns_and_closes_with_coverage(tmp_path, language):
    project, directory = _project(tmp_path, language)
    region = project.regions[0]
    arn = f"arn:aws:iam::{project.account_id}:role/SyntheticAuditor"
    denied, disabled = "iam/roles", "guardduty/detectors"
    entries = [
        entry(ACCOUNT_SUMMARY, "global", {}),
        entry(REGIONS, "global", [{"RegionName": region, "OptInStatus": "opt-in-not-required"}]),
        entry(INSTANCES, region, {"count": 0, "resources": []}),
        entry(denied, "global", None, CollectionStatus.access_denied),
        entry(disabled, region, None, CollectionStatus.service_disabled),
    ]
    original = save_full_snapshot(directory, project, entries, collected_by=arn)
    server = build_server(project.slug, base=tmp_path)
    assert "Phase started." in call_server_tool(server, "phase_start", phase_id="phase 1")

    (identity,) = (row.entry for row in read_logbook(directory).by_type("item_reviewed"))
    assert identity.item_id == "1.1" and arn in identity.conclusion
    for tool, args in (("phase_facts", {"item_id": "1.1"}), ("project_status", {})):
        output = unalias(call_server_tool(server, tool, **args))
        assert arn in output and "STS" in output and "before snapshot collection" in output
        assert output.splitlines()[-1] == _token(_source(original, "snapshot/manifest"))
    candidate = (
        "No audit identity was recorded in the snapshot."
        if language == "en"
        else "La instantánea no registra la identidad de auditoría."
    )
    _archive(directory, turn="identity", text="No live read, please.", assistant=candidate)
    extract_pending(
        directory,
        _backend({"kind": "note", "phase_id": "phase-1", "item_id": "1.1", "text": candidate}),
    )
    (discrepancy,) = read_logbook(directory).by_type("discrepancy")
    assert (discrepancy.entry.target_id, discrepancy.entry.turn_id) == (identity.id, "identity")
    assert candidate in discrepancy.entry.auditor_statement
    assert discrepancy.entry.evidence_statement == identity.conclusion
    assert discrepancy.entry.citations == identity.citations
    assert not read_logbook(directory).by_type("note")
    assert not read_logbook(directory).by_type("live_read")

    regions_source = _source(original, REGIONS)
    _archive(directory, turn="read-regions", result=_read(server, REGIONS))
    extract_pending(directory, _backend())
    assert tuple(row.entry for row in read_logbook(directory).by_type("item_reviewed")) == (
        identity,
    )
    conclusion = f"The saved region inventory shows {region} enabled."
    _archive(directory, turn="conclude-regions", text=conclusion)
    extract_pending(directory, _backend(_review("1.3", conclusion, regions_source)))
    reviews = {
        row.entry.item_id: row.entry for row in read_logbook(directory).by_type("item_reviewed")
    }
    assert reviews["1.1"] == identity
    recorded = reviews["1.3"]
    assert (recorded.basis, recorded.conclusion) == ("evidence", conclusion)
    assert [citation.model_dump() for citation in recorded.citations] == [regions_source]
    turns = {
        row["turn_id"]: row
        for row in map(json.loads, (directory / "mcp/turns.jsonl").read_text().splitlines())
    }
    assert turns["read-regions"]["citations"] == [_token(regions_source)]
    assert not turns["conclude-regions"]["citations"]

    _archive(directory, turn="read-resources", result=_read(server, INSTANCES, region))
    extract_pending(directory, _backend())
    newer = NOW + timedelta(days=1)
    current = save_full_snapshot(
        directory,
        project,
        [e.model_copy(update={"collected_at": newer}) for e in entries],
        started_at=newer,
        collected_by=arn,
    )
    assert current != original
    resources = "The collected instance inventory is empty in the reviewed region."
    _archive(directory, turn="stale-conclusion", text=resources)
    extract_pending(
        directory, _backend(_review("1.4", resources, _source(original, INSTANCES, region)))
    )
    assert all(
        row.entry.item_id != "1.4" for row in read_logbook(directory).by_type("item_reviewed")
    )

    reason = "citation is from a replaced snapshot"
    first_response = call_text(server, "project_status")
    assert first_response.count(reason) == 1, first_response
    # The repeat delivery is suppressed even if the server is rebuilt between turns.
    server = build_server(project.slug, base=tmp_path)
    assert reason not in call_server_tool(server, "project_status")
    status = call_server_tool(server, "phase_status")
    ui_file = directory / "mcp/ui_state.json"
    (notice,) = json.loads(ui_file.read_text())["phase"]["item_refusals"]
    assert "1.4" in notice and reason in notice
    assert first_response.count(notice) == 1 and notice in status

    fresh = _source(current, INSTANCES, region)
    read = _read(server, INSTANCES, region)
    assert unalias(read).splitlines()[-1] == _token(fresh)
    _archive(directory, turn="read-replacement", result=read)
    gap_sources = (_source(current, denied), _source(current, disabled, region))
    coverage = unalias(call_server_tool(server, "phase_facts", item_id="1.7"))
    assert all(term in coverage for term in ("access_denied", "service_disabled")), coverage
    assert all(_token(source) in coverage.splitlines() for source in gap_sources)
    _archive(
        directory, turn="read-coverage", result=coverage, result_tool="mcp__drystone__phase_facts"
    )
    extract_pending(directory, _backend())
    gap_conclusion = "IAM roles were denied and GuardDuty was disabled; coverage is incomplete."
    _archive(directory, turn="record-current", text=f"{resources} {gap_conclusion}")
    extract_pending(
        directory,
        _backend(_review("1.4", resources, fresh), _review("1.7", gap_conclusion, *gap_sources)),
    )
    for item, expected, sources in (
        ("1.4", resources, [fresh]),
        ("1.7", gap_conclusion, list(gap_sources)),
    ):
        (review,) = (
            row.entry
            for row in read_logbook(directory).by_type("item_reviewed")
            if row.entry.item_id == item
        )
        assert (review.basis, review.conclusion) == ("evidence", expected)
        assert [citation.model_dump() for citation in review.citations] == sources
    resolved = call_server_tool(server, "phase_status")
    assert notice not in resolved
    assert "1.4 | Resources by type and region | required | reviewed | evidence" in resolved
    assert "1.7 | Snapshot coverage | required | reviewed | evidence" in resolved
    assert not json.loads(ui_file.read_text())["phase"].get("item_refusals")

    prompts = []

    async def confirm(ctx, params):
        prompts.append(params.message)
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    closure = call_text(server, "phase_close", callback=confirm)
    assert len(prompts) == 1
    assert "phase-1 closed" in closure
    assert "Confirmation dialog shown; the auditor chose to close." in closure
    (closed,) = read_logbook(directory).by_type("phase_closed")
    assert "1.7" not in closed.entry.declared_limitations
    assert "1.2" in closed.entry.declared_limitations  # An untreated control still counts.
    assert call_server_tool(server, "phase_reopen", phase_id="fase 1") == "phase-1 reopened"
    assert "Status: in_progress" in call_server_tool(server, "phase_status", phase_id=1)
    assert read_logbook(directory).by_type("phase_closed") == (closed,)


@pytest.mark.parametrize("selector", [1, "fase 1", "title"])
def test_phase_discovery_and_start_aliases(tmp_path, language, selector):
    project, directory = _project(tmp_path, language)
    save_full_snapshot(directory, project, ())
    server = build_server(project.slug, base=tmp_path)
    titles = (
        ("Inventory", "IAM and user management", "Permissions")
        if language == "en"
        else ("Inventario", "IAM y gestión de usuarios", "Permisos")
    )
    catalog = [f"phase-{number}: {title}" for number, title in zip((1, 4, 5), titles, strict=True)]
    initial = call_server_tool(server, "project_status")
    assert "Active phase: none" in initial
    state = "not started" if language == "en" else "sin iniciar"
    assert all(f"{phase} — {state}" in initial for phase in catalog)
    before = read_logbook(directory).entries
    unknown = call_server_tool(server, "phase_start", phase_id="no-such-phase")
    assert all(phase in unknown for phase in catalog), unknown
    assert "Phase started." not in unknown
    assert read_logbook(directory).entries == before

    result = call_server_tool(
        server, "phase_start", phase_id=titles[0] if selector == "title" else selector
    )
    assert "Phase started." in result and "phase-1: Inventory" in result  # D18
    (started,) = read_logbook(directory).by_type("phase_started")
    assert started.entry.phase_id == "phase-1"
    assert "Active phase: phase-1" in call_server_tool(server, "project_status")


@pytest.mark.parametrize("weak", [False, True], ids=["12-4-90", "below-pci-thresholds"])
def test_pci_password_proposal_uses_project_baseline(tmp_path, language, weak):
    project, directory = _project(tmp_path, language, framework=PCI)
    key = "iam/password_policy"
    data = pci_policy(
        **({"MinimumPasswordLength": 11, "PasswordReusePrevention": 3} if weak else {})
    )
    snapshot = save_full_snapshot(directory, project, [entry(key, "global", data)])
    server = build_server(project.slug, base=tmp_path)
    assert "Phase started." in call_server_tool(server, "phase_start", phase_id=4)
    proposals = [
        state.proposal
        for state in read_logbook(directory).findings().values()
        if state.proposal.category == "weak_password_policy"
    ]
    if not weak:
        assert proposals == []
        return

    (proposal,) = proposals
    assert (proposal.phase_id, proposal.item_id) == ("phase-4", "4.5")
    thresholds = (
        ("12 characters", "last 4 passwords", "90 days")
        if language == "en"
        else ("12 caracteres", "últimas 4", "90 días")
    )
    for term in (PCI, "8.3.6", "8.3.7", "8.3.9", *thresholds):
        assert term in proposal.description
    assert [citation.model_dump() for citation in proposal.citations] == [_source(snapshot, key)]


@pytest.mark.parametrize(
    ("xml_location", "region"), [("eu-central-1", "eu-central-1"), ("", "us-east-1")]
)
def test_bucket_location_matches_mcp_evidence_and_decoded_raw(
    tmp_path, language, xml_location, region
):
    project, directory = _project(tmp_path, language)
    # The real botocore parser runs over a fake HTTP response; no live collection.
    with xml_destination(xml_location, region) as (ctx, _):
        snapshot = take_snapshot(directory, ctx, collectors=collectors()).name
    server = build_server(project.slug, base=tmp_path)
    key = "s3/trail_destinations"
    output = _read(server, key)
    payload, *footer = evidence_footer(output)
    assert footer == [_token(_source(snapshot, key))]
    # The names notice comes first only when the entry returns names; this bucket has none.
    block = payload.split("\n", 1)[1]
    if not block.startswith("<drystone-untrusted"):
        block = block.split("\n", 1)[1]
    (bucket,) = json.loads(untrusted_payload(block))["data"]
    assert (bucket["region"], bucket["location"]["status"]) == (region, "readable")
    archived = directory / "snapshots" / snapshot
    index = json.loads((archived / "raw/index.json").read_text())
    (location,) = [row for row in index if row["operation"] == "GetBucketLocation"]
    with gzip.open(archived / location["path"], "rt", encoding="utf-8") as stream:
        raw = json.load(stream)
    assert raw["response"] == {"LocationConstraint": bucket["region"]}
    assert (location["status"], raw["status"], raw["coverage"]) == (
        "success",
        "success",
        "readable",
    )
    assert LOCATION_SENTINEL not in output and LOCATION_SENTINEL not in json.dumps(raw)


def test_large_permission_fact_answers_from_page_one_and_filters(tmp_path, language):
    project, directory = _project(tmp_path, language)
    count = 2600

    def allow(action, resource="*", **fields):
        return {"Effect": "Allow", "Action": action, "Resource": resource, **fields}

    def role(name, policy, statements):
        return identity_role(
            name,
            RolePolicyList=[{"PolicyName": policy, "PolicyDocument": {"Statement": statements}}],
        )

    network = [
        allow(
            "ec2:DeleteFlowLogs",
            f"arn:aws:ec2:us-east-1:{project.account_id}:flow-log/fl-{i:017x}",
            Condition={"StringLike": {"aws:ResourceTag/Review": "synthetic-segment-" * 9 + "*"}},
        )
        for i in range(count)
    ]
    network[-1]["Sid"] = "LastNetworkStatement"
    auth = entry(
        AUTH,
        "global",
        {
            "RoleDetailList": [
                role("network-operator", "NetworkPolicy", network),
                role("log-operator", "LogPolicy", [allow("cloudtrail:StopLogging")]),
                identity_role("no-signal"),
            ],
            "UserDetailList": [],
            "GroupDetailList": [],
            "Policies": [],
        },
    )
    source = _source(save_full_snapshot(directory, project, [auth]), AUTH)
    server = build_server(project.slug, base=tmp_path)
    assert "Phase started." in call_server_tool(server, "phase_start", phase_id=5)

    def fact(**arguments):
        text = call_server_tool(server, "phase_facts", item_id="5.9", detail=True, **arguments)
        assert len(text) <= 4096
        payload, *footer = evidence_footer(without_long_read_notice(text))
        assert footer == [_token(source)]
        header, block = payload.split("\n", 1)
        return header, untrusted_payload(block)

    header, summary = fact(page=1)
    assert header.startswith("Page 1 of ") and int(header.rsplit(" ", 1)[1]) > 300, header
    assert "Permissions summary" in summary
    assert f"identities=3 | policies=2 | signals={count + 1} | row gaps=0" in summary
    assert f"Families: logging=1, network={count}" in summary
    for name, signals in (("network-operator", count), ("log-operator", 1), ("no-signal", 0)):
        assert f'Identity "role/{name}" | signals={signals} | gaps=0 | pages=' in summary
    assert "LastNetworkStatement" not in summary

    for filters in ({"identity": "log-operator"}, {"policy": "LogPolicy"}, {"family": "logging"}):
        header, first = fact(**filters)
        assert header in {"Page 1 of 1", "Page 1 of 2"}, (filters, header)
        pages = first if header.endswith("of 1") else first + fact(page=2, **filters)[1]
        assert all(
            term in pages for term in ("log-operator", "LogPolicy", "cloudtrail:StopLogging")
        )
        assert all(
            term not in pages
            for term in ("network-operator", "NetworkPolicy", "ec2:DeleteFlowLogs")
        )


def test_completed_phase_closes_directly(tmp_path, language):
    project, directory = _project(tmp_path, language)
    save_full_snapshot(directory, project, ())
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=1)
    for item in get_phase("phase-1").items:
        record_resolution(
            directory, "phase-1", item.id, "not_applicable", reason="Outside synthetic scope"
        )
    before = read_logbook(directory).entries

    async def unexpected_dialog(ctx, params):
        pytest.fail(f"Completed phase requested confirmation: {params.message}")

    response = call_text(server, "phase_close", callback=unexpected_dialog)
    assert "phase-1 closed" in response
    assert "No confirmation dialog was shown; Drystone closed the phase directly." in response
    *prior, closed = read_logbook(directory).entries
    assert tuple(prior) == before
    assert closed.type == "phase_closed" and not closed.declared_limitations


@pytest.mark.parametrize("awaiting", ["en", "es"], indirect=True)
def test_confirmed_region_decision_is_recorded_once_across_tool_and_scribe(awaiting):
    server, _, _, directory = awaiting

    async def confirm(ctx, params):
        return authorize(params.message, regions="us-east-1, us-west-2")

    response = call_text(server, "snapshot_regions_confirm", callback=confirm)
    assert response == "Confirmed region scope was recorded and saved."
    (official,) = read_logbook(directory).by_type("scope_decision")
    assert official.entry.origin == "auditor" and official.entry.confirmed_by_auditor
    assert "Confirmed regions: us-east-1, us-west-2." in official.entry.text
    _archive(
        directory,
        turn="confirm-regions",
        text="Confirm both regions.",
        result=response,
        result_tool="mcp__drystone__snapshot_regions_confirm",
    )
    extract_pending(
        directory,
        _backend(
            {"kind": "scope_decision", "text": "Both regions were approved.", "explicit": True}
        ),
    )
    assert read_logbook(directory).by_type("scope_decision") == (official,)
    assert "Status: completed" in call_server_tool(server, "snapshot_status")
