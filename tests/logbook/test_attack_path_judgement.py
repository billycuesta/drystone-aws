"""Attack path judgement is explicit and manual links remain typed."""

import pytest
from pydantic import ValidationError

from drystone.facts.attack_paths import PathLink, path_id
from drystone.logbook.models import AttackPath

BASE = {
    "type": "attack_path",
    "seq": 1,
    "id": "a" * 32,
    "ts": "2025-01-01T00:00:00Z",
    "text": "candidate",
    "origin": "auditor",
    "confirmed_by_auditor": True,
}
LINK = {
    "type": "identity",
    "source": "iam:user/test",
    "target": "iam:role/admin",
    "mechanism": "policy_escalation",
    "evidence": ["iam/users"],
    "status": "deduced",
    "region": "global",
}


def test_legacy_entry_and_manual_link_validation():
    assert AttackPath.model_validate(BASE).manual_links == ()
    assert len(AttackPath.model_validate({**BASE, "manual_links": [LINK]}).manual_links) == 1
    with pytest.raises(ValidationError):
        AttackPath.model_validate(
            {**BASE, "manual_links": [{**LINK, "source": "test@example.org"}]}
        )
    with pytest.raises(ValidationError):
        AttackPath.model_validate({**BASE, "manual_links": [{**LINK, "credential": "secret"}]})


def test_deduced_link_cannot_be_confirmed():
    with pytest.raises(ValidationError):
        AttackPath.model_validate(
            {
                **BASE,
                "state": "confirmed",
                "reason": "auditor review",
                "evidence_fingerprint": "a" * 64,
                "path_id": path_id(LINK["source"], LINK["target"], [PathLink.model_validate(LINK)]),
                "manual_links": [LINK],
            }
        )
