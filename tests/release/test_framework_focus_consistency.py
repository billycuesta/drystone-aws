"""Each shipped control's review focus lists every evidence type its guidance names (ADR 0003)."""

import json
import re
from pathlib import Path

import pytest

from drystone.mcp.review_focus import evidence_types

ROOT = Path(__file__).resolve().parents[2]
FRAMEWORKS = ROOT / "frameworks"


def shipped_references() -> list[Path]:
    return sorted(FRAMEWORKS.glob("*/phase-*.json"))


def effective_focus(data: dict, control: dict) -> set[str]:
    """A control's own review_focus replaces the top-level one for that control."""
    focus = control.get("review_focus", data.get("review_focus")) or {}
    return set(focus.get("evidence", ()))


def named_evidence(control: dict) -> set[str]:
    text = "\n".join([control.get("guidance", ""), *control.get("testing_procedures", [])])
    return {
        key for key in evidence_types() if re.search(rf"(?<![\w/]){re.escape(key)}(?![\w/])", text)
    }


def unlisted_evidence(data: dict) -> list[str]:
    """One line per control that names evidence outside its effective focus."""
    problems = []
    for control in data["controls"]:
        missing = named_evidence(control) - effective_focus(data, control)
        if missing:
            problems.append(f"{control['id']}: {sorted(missing)}")
    return problems


@pytest.mark.skipif(not FRAMEWORKS.is_dir(), reason="release tree ships without adapted controls")
def test_shipped_control_focus_lists_every_evidence_type_it_names():
    references = shipped_references()
    assert references, "no shipped phase reference under frameworks/"
    problems = {}
    for path in references:
        found = unlisted_evidence(json.loads(path.read_text(encoding="utf-8")))
        if found:
            problems[path.name] = found
    assert problems == {}


def test_control_naming_evidence_outside_its_own_focus_is_flagged():
    data = {
        "review_focus": {"evidence": ["iam/account_summary"]},
        "controls": [
            {
                "id": "x.1",
                "guidance": "Read iam/account_summary and ec2/network_acls.",
                "testing_procedures": [],
            },
            {
                "id": "x.2",
                "guidance": "Read iam/account_summary.",
                "testing_procedures": ["x.2.a: check ec2/network_acls."],
                "review_focus": {"evidence": ["ec2/network_acls"]},
            },
            {
                "id": "x.3",
                "guidance": "Read iam/account_summary.",
                "testing_procedures": [],
            },
        ],
    }

    assert unlisted_evidence(data) == [
        "x.1: ['ec2/network_acls']",
        "x.2: ['iam/account_summary']",
    ]
