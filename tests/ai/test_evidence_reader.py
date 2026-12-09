"""Model-facing evidence reader contract."""

import base64
import json
from datetime import UTC, datetime
from unittest.mock import patch

import pytest

from drystone.ai.evidence_reader import EvidenceReadError, EvidenceRequest, read_evidence
from drystone.ai.safety import CredentialLeakError, credential_gate
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.logbook.citations import CitationCheck
from drystone.project.snapshots import SnapshotView


def entry(data, *, status=CollectionStatus.collected):
    return EvidenceEntry(
        key="ec2/launch_templates",
        region="eu-central-1",
        status=status,
        data=data,
        api_calls=("ec2:DescribeLaunchTemplates",),
        collected_at=datetime.now(UTC),
    )


def snapshot_result(data, *, max_chars=12000):
    record = entry(data)
    view = SnapshotView({(record.key, record.region): (record, "snap-1")})
    with patch("drystone.ai.evidence_reader.read_snapshot_entry", return_value=record):
        return read_evidence(
            "/unused",
            view,
            EvidenceRequest(key=record.key, region=record.region),
            max_chars=max_chars,
        )


def test_nested_metadata_removed():
    result = snapshot_result(
        {"outer": [{"ResponseMetadata": {"secret": "x"}, "ok": 1}], "ResponseMetadata": {}}
    )
    assert "ResponseMetadata" not in result
    assert '"ok":1' in result
    assert '"status":"collected"' in result


def test_user_data_decoded_and_secret_masked():
    script = "#!/bin/sh\nexport password=mysecretvalue\n"
    result = snapshot_result(
        {"LaunchTemplateData": {"UserData": base64.b64encode(script.encode()).decode()}}
    )
    assert "decoded from base64" in result
    assert "#!/bin/sh" in result
    assert "mysecretvalue" not in result
    assert "<secret: 13 chars, looks like a secret field>" in result


def test_binary_user_data_marker():
    result = snapshot_result({"UserData": base64.b64encode(b"\xff\xfe").decode()})
    assert "<binary user data: 2 bytes>" in result


def test_invalid_base64_user_data_not_disclosed():
    result = snapshot_result({"UserData": "not valid base64!!!"})
    assert "not valid base64!!!" not in result
    assert "<binary user data:" in result


def test_cap_reports_total_and_truncates():
    result = snapshot_result({"name": "x" * 200}, max_chars=90)
    assert len(result) <= 90
    assert "truncated" in result
    assert "total" in result


@pytest.mark.parametrize(
    "key,region",
    [
        ("iam/users", "eu-central-1"),
        ("ec2/launch_templates", "us-east-1"),
        ("../bad", "eu-central-1"),
        ("ec2/launch_templates", "../bad"),
    ],
)
def test_refuses_unknown_or_unsafe_snapshot_request(key, region):
    record = entry([])
    view = SnapshotView({(record.key, record.region): (record, "snap-1")})
    with pytest.raises(EvidenceReadError):
        read_evidence("/unused", view, EvidenceRequest(key=key, region=region))


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "live/../outside",
        "live/./x",
        "other/x",
        "live\\x",
        "live/\x00x",
        "live/x/../../y",
        "",
        "inputs/../x",
    ],
)
def test_refuses_unsafe_artefact_path(path):
    with pytest.raises(EvidenceReadError):
        read_evidence("/unused", SnapshotView({}), EvidenceRequest(path=path))


def test_refuses_symlinked_artefact():
    with patch(
        "drystone.ai.evidence_reader.check_citation",
        return_value=CitationCheck(False, reason="symlink"),
    ):
        with pytest.raises(EvidenceReadError):
            read_evidence("/unused", SnapshotView({}), EvidenceRequest(path="live/link"))


def test_artefact_masks_secrets():
    with (
        patch("drystone.ai.evidence_reader.check_citation", return_value=CitationCheck(True)),
        patch(
            "drystone.ai.evidence_reader._read_regular",
            return_value=b"Authorization: Bearer token123",
        ),
    ):
        result = read_evidence("/unused", SnapshotView({}), EvidenceRequest(path="inputs/note.txt"))
    assert "token123" not in result
    assert "<secret: 15 chars, looks like an authorization value>" in result


def test_final_output_passes_credential_gate():
    with patch("drystone.ai.evidence_reader.credential_gate", wraps=credential_gate) as gate:
        result = snapshot_result({"name": "safe"})
    gate.assert_called_once_with(result)


def test_credential_gate_failure_blocks_reader():
    record = entry({"name": "safe"})
    view = SnapshotView({(record.key, record.region): (record, "snap-1")})
    with (
        patch("drystone.ai.evidence_reader.read_snapshot_entry", return_value=record),
        patch(
            "drystone.ai.evidence_reader.credential_gate",
            side_effect=CredentialLeakError("remaining credential"),
        ),
        pytest.raises(CredentialLeakError),
    ):
        read_evidence("/unused", view, EvidenceRequest(key=record.key, region=record.region))


def test_json_artefact_userdata_is_decoded_and_masked():
    script = "#!/bin/sh\nexport password=artefact-secret-value\n"
    encoded = base64.b64encode(script.encode()).decode()
    content = json.dumps({"LaunchTemplateData": {"UserData": encoded}}).encode()
    with (
        patch("drystone.ai.evidence_reader.check_citation", return_value=CitationCheck(True)),
        patch("drystone.ai.evidence_reader._read_regular", return_value=content),
    ):
        result = read_evidence(
            "/unused", SnapshotView({}), EvidenceRequest(path="references/template.json")
        )
    assert script.splitlines()[0] in result
    assert encoded not in result
    assert "artefact-secret-value" not in result
    assert "<secret: 21 chars, looks like a secret field>" in result


def test_refuses_snapshot_symlink():
    record = entry([])
    view = SnapshotView({(record.key, record.region): (record, "snap-1")})
    with patch("drystone.ai.evidence_reader.read_snapshot_entry", return_value=None):
        with pytest.raises(EvidenceReadError):
            read_evidence("/unused", view, EvidenceRequest(key=record.key, region=record.region))
