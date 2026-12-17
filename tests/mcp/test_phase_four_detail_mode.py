"""Phase 4 facts withhold identity and role names unless detail is requested."""

import json
import re

import pytest

from drystone.facts.iam.identities import FACT as IDENTITIES_FACT
from drystone.logbook.store import append
from drystone.mcp.i18n import engine_text
from drystone.mcp.reading import _withhold_names, _withholds_names
from drystone.phases.loader import get_phase
from drystone.project.store import create_project
from tests.facts.test_tables import entry
from tests.mcp.test_privilege_change import authorization
from tests.mcp.test_reading import (
    call_tool,
    identity_role,
    identity_user,
    save_full_snapshot,
    unalias,
)
from tests.project.test_project_store import make_project

AUTH = "iam/authorization_details"
NAMES = ("alice.person", "svc-deploy", "team/ci-runner", "ci-runner")
TRUST = {
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "ecs-tasks.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ]
}


def _phase_four(tmp_path, language):
    project = make_project(active_phase="phase-4", language=language)
    directory = create_project(project, base=tmp_path)
    auth = authorization(
        identity_user("alice.person"),
        identity_user("svc-deploy"),
        roles=[identity_role("team/ci-runner", AssumeRolePolicyDocument=TRUST)],
    )
    snapshot = save_full_snapshot(directory, project, [entry(AUTH, "global", auth)])
    return project, snapshot


@pytest.mark.parametrize("language", ["en", "es"])
def test_default_phase_four_facts_withhold_names_and_arns(tmp_path, language):
    project, snapshot = _phase_four(tmp_path, language)
    outputs = {
        "summary": call_tool(tmp_path, project.slug, "phase_facts"),
        "item 4.2": call_tool(tmp_path, project.slug, "phase_facts", item_id="4.2"),
    }
    for where, out in outputs.items():
        for name in NAMES:
            assert name not in out, (where, name)
        assert "arn:aws:iam::" not in out, where
        assert "[name 1]" in out, where
        assert f"{snapshot}/{AUTH}@global" in unalias(out), where
    item = outputs["item 4.2"]
    assert '"proposed_class": "service"' in item
    assert "Role trust names an AWS service principal." in item
    assert engine_text("facts.names.withheld", language) in item


def test_detail_mode_returns_names_and_says_they_were_requested(tmp_path):
    project, _ = _phase_four(tmp_path, "en")
    for kwargs in ({"item_id": "4.2"}, {}):
        out = call_tool(tmp_path, project.slug, "phase_facts", detail=True, **kwargs)
        for name in ("alice.person", "svc-deploy", "team/ci-runner"):
            assert name in out
        assert "arn:aws:iam::123456789012:user/alice.person" in out
        assert "[name 1]" not in out
        assert engine_text("facts.names.requested", "en") in out
        assert engine_text("facts.names.withheld", "en") not in out


def test_default_summary_uses_one_placeholder_per_name_across_facts(tmp_path):
    project, _ = _phase_four(tmp_path, "en")
    out = call_tool(tmp_path, project.slug, "phase_facts")
    body = out[out.index("{") : out.rindex("}") + 1]
    facts = json.loads(body)
    identities = facts[IDENTITIES_FACT]
    assert [user["name"] for user in identities["users"]] == ["[name 1]", "[name 3]"]
    assert [role["name"] for role in identities["roles"]] == ["[name 2]"]
    assert facts["name_disclosure"] == engine_text("facts.names.withheld", "en")


def test_withholding_replaces_every_occurrence_of_a_collected_name():
    fact = {
        "users": {"alice.person": {"enabled": True}},
        "gaps": {"iam/credential_report": ["alice.person: no usable credential report row."]},
        "users_list": [
            {"name": "alice.person", "arn": "arn:aws:iam::123456789012:user/alice.person"}
        ],
        "policy": "arn:aws:iam::aws:policy/AdministratorAccess",
    }
    withheld = _withhold_names(fact)
    assert withheld["users"] == {"[name 1]": {"enabled": True}}
    assert withheld["gaps"]["iam/credential_report"] == [
        "[name 1]: no usable credential report row."
    ]
    assert withheld["users_list"] == [{"name": "[name 1]", "arn": "[ARN withheld]"}]
    assert withheld["policy"] == "arn:aws:iam::aws:policy/AdministratorAccess"


def test_only_registered_phases_withhold_names():
    assert _withholds_names(get_phase("phase-4"), detail=False) is True
    assert _withholds_names(get_phase("phase-4"), detail=True) is False
    unregistered = get_phase("phase-1").model_copy(update={"id": "phase-0"})
    assert _withholds_names(unregistered, detail=False) is False


SEEDED = ("alice.person", "svc-deploy", "ci-runner", "carol.reports", "rita.mfa")
PHASE_FOUR_ITEMS = tuple(f"4.{number}" for number in range(1, 11))


def _seeded_phase_four(tmp_path, language="en"):
    from tests.mcp.test_reading import DEVICES, REPORT, identity_credentials

    project = make_project(active_phase="phase-4", language=language)
    directory = create_project(project, base=tmp_path)
    auth = authorization(
        identity_user("alice.person"),
        identity_user("svc-deploy"),
        roles=[identity_role("team/ci-runner", AssumeRolePolicyDocument=TRUST)],
    )
    entries = [
        entry(AUTH, "global", auth),
        entry(REPORT, "global", [identity_credentials("carol.reports", password_enabled="true")]),
        entry(DEVICES, "global", {"by_user": {"rita.mfa": []}}),
    ]
    snapshot = save_full_snapshot(directory, project, entries)
    return project, snapshot


def test_every_phase_four_item_withholds_seeded_names_by_default(tmp_path):
    project, _ = _seeded_phase_four(tmp_path)
    for item_id in PHASE_FOUR_ITEMS:
        out = call_tool(tmp_path, project.slug, "phase_facts", item_id=item_id)
        for name in SEEDED:
            assert name not in out, (item_id, name)
        assert "arn:aws:iam::" not in out, item_id
    summary = call_tool(tmp_path, project.slug, "phase_facts")
    for name in SEEDED:
        assert name not in summary, name
    detail = call_tool(tmp_path, project.slug, "phase_facts", detail=True)
    assert "alice.person" in detail and "rita.mfa" in detail


@pytest.mark.parametrize(
    "key", ["iam/authorization_details", "iam/credential_report", "iam/mfa_devices"]
)
def test_raw_identity_evidence_withholds_names_and_detail_returns_them(tmp_path, key):
    project, _ = _seeded_phase_four(tmp_path)
    default = call_tool(tmp_path, project.slug, "read_evidence", key=key, region="global")
    assert re.search(r"\[name \d+\]", default)
    assert "arn:aws:iam::" not in default
    assert engine_text("facts.names.withheld", "en") in default
    for name in SEEDED:
        assert name not in default, name
    detailed = call_tool(
        tmp_path, project.slug, "read_evidence", key=key, region="global", detail=True
    )
    assert engine_text("facts.names.requested", "en") in detailed
    assert not re.search(r"\[name \d+\]", detailed)
    assert "alice.person" in detailed or "carol.reports" in detailed or "rita.mfa" in detailed


def test_raw_artefact_with_a_session_arn_is_withheld_by_default(tmp_path):
    project = make_project(active_phase="phase-4", language="en")
    directory = create_project(project, base=tmp_path)
    arn = f"arn:aws:sts::{project.account_id}:assumed-role/audit-session/operator-session"
    path = "live/identity/run.json"
    artefact = directory / path
    artefact.parent.mkdir(parents=True)
    result = {"command": "aws sts get-caller-identity", "outcome": "success", "exit_code": 0}
    artefact.write_text(
        json.dumps(
            {
                **result,
                "account_id": project.account_id,
                "stdout": json.dumps({"Arn": arn, "Account": project.account_id}),
                "truncated": False,
            }
        ),
        encoding="utf-8",
    )
    append(directory, {"type": "live_read", "citations": [{"path": path}], **result})
    default = call_tool(tmp_path, project.slug, "read_evidence", path=path)
    assert "arn:aws:sts::" not in default
    assert "operator-session" not in default and "audit-session" not in default
    assert "[ARN withheld]" in default
    detailed = call_tool(tmp_path, project.slug, "read_evidence", path=path, detail=True)
    assert arn in detailed
    assert engine_text("facts.names.requested", "en") in detailed


def test_topics_expose_no_phase_four_names(tmp_path):
    # Topics map only to phase 1 items (1.3-1.7); none of them is a phase 4 fact.
    project, _ = _seeded_phase_four(tmp_path)
    for topic in ("regions", "resources", "network", "security_services", "coverage"):
        out = call_tool(tmp_path, project.slug, "phase_facts", topic=topic)
        for name in SEEDED:
            assert name not in out, (topic, name)


def test_identity_filter_requires_detail_mode(tmp_path):
    project, _ = _seeded_phase_four(tmp_path)
    default = call_tool(
        tmp_path, project.slug, "phase_facts", item_id="4.2", identity="alice.person"
    )
    assert engine_text("facts.names.identity_filter", "en") in default
    assert "alice.person" not in default
    detailed = call_tool(
        tmp_path, project.slug, "phase_facts", item_id="4.2", identity="alice.person", detail=True
    )
    assert engine_text("facts.names.identity_unsupported", "en") in detailed
    assert "alice.person" not in detailed


def test_error_text_scrubs_names_and_customer_arns():
    from drystone.mcp.reading import _withhold_text_block

    text = "Unavailable: alice.person arn:aws:iam::123456789012:user/alice.person"
    scrubbed = _withhold_text_block(text, {"alice.person"})
    assert "alice.person" not in scrubbed and "123456789012" not in scrubbed
    assert scrubbed == "Unavailable: [name 1] [ARN withheld]"


def test_phase_four_identity_key_is_withheld_while_phase_nine_is_active(tmp_path):
    project, _ = _seeded_phase_four(tmp_path)
    call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-1")
    for phase_id in (
        "phase-2",
        "phase-3",
        "phase-4",
        "phase-5",
        "phase-6",
        "phase-7",
        "phase-8",
        "phase-9",
    ):
        call_tool(tmp_path, project.slug, "phase_start", phase_id=phase_id)
    assert "Active phase: phase-9" in call_tool(tmp_path, project.slug, "project_status")
    default = call_tool(tmp_path, project.slug, "read_evidence", key=AUTH, region="global")
    assert "Names withheld" in default
    for name in SEEDED:
        assert name not in default, name
    assert "arn:aws:iam::" not in default
    detailed = call_tool(
        tmp_path, project.slug, "read_evidence", key=AUTH, region="global", detail=True
    )
    assert engine_text("facts.names.requested", "en") in detailed
    assert "alice.person" in detailed and "svc-deploy" in detailed
