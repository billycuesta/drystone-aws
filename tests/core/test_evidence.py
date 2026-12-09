"""Tests for evidence collection snapshots and their on-disk representation."""

import json
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter

import pytest
from pydantic import ValidationError

from drystone.core.evidence import (
    CollectionStatus,
    EvidenceEntry,
    EvidenceSnapshot,
    SnapshotManifest,
    load_snapshot,
    save_snapshot,
)

NOW = datetime(2026, 10, 8, 12, 0, tzinfo=UTC)


def make_manifest(**overrides: object) -> SnapshotManifest:
    values = {
        "account_id": "123456789012",
        "partition": "aws",
        "regions": ("eu-west-1", "us-east-1"),
        "started_at": NOW,
        "finished_at": NOW,
        "drystone_version": "0.1.0",
    }
    return SnapshotManifest(**(values | overrides))


def make_entry(**overrides: object) -> EvidenceEntry:
    values = {
        "key": "iam/account_summary",
        "region": "global",
        "status": CollectionStatus.collected,
        "data": {"AccountMFAEnabled": 1},
        "api_calls": ("iam:GetAccountSummary",),
        "collected_at": NOW,
    }
    return EvidenceEntry(**(values | overrides))


def make_snapshot(entries: tuple[EvidenceEntry, ...] | None = None) -> EvidenceSnapshot:
    if entries is None:
        entries = (make_entry(),)
    return EvidenceSnapshot(manifest=make_manifest(), entries=entries)


def test_valid_manifest_and_entry() -> None:
    entry = make_entry()
    manifest = make_manifest()

    assert entry.region == "global"
    assert entry.api_calls == ("iam:GetAccountSummary",)
    assert manifest.account_id == "123456789012"
    assert make_entry(api_calls=("access-analyzer:ListAnalyzers",))


def test_api_calls_are_required() -> None:
    values = {
        "key": "iam/account_summary",
        "region": "global",
        "status": CollectionStatus.collected,
        "data": {},
        "collected_at": NOW,
    }

    with pytest.raises(ValidationError):
        EvidenceEntry(**values)


@pytest.mark.parametrize(
    "overrides",
    [
        {"account_id": "123"},
        {"partition": "aws-iso"},
        {"regions": ("not-a-region",)},
        {"regions": ("eu-west-1", "eu-west-1")},
        {"started_at": "2026-10-08T12:00:00"},
        {"finished_at": "2026-10-08T14:00:00+02:00"},
        {"started_at": datetime(2026, 10, 8, 13, tzinfo=UTC)},
        {"drystone_version": ""},
        {"finished_at": datetime(2026, 10, 8, 11, tzinfo=UTC)},
        {"unexpected": "field"},
    ],
)
def test_invalid_manifest_is_rejected(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        make_manifest(**overrides)


@pytest.mark.parametrize(
    "overrides",
    [
        {"key": "iam"},
        {"region": "unknown-region"},
        {"status": "unknown"},
        {"status": CollectionStatus.access_denied, "data": {}},
        {"status": CollectionStatus.service_disabled, "data": []},
        {"status": CollectionStatus.error, "data": {}},
        {"status": CollectionStatus.access_denied, "data": None},
        {"status": CollectionStatus.access_denied, "data": None, "error_code": "Denied"},
        {"status": CollectionStatus.error, "data": None, "error_message": "failed"},
        {"data": None},
        {"error_code": "unexpected"},
        {"api_calls": ()},
        {"api_calls": ("GetAccountSummary",)},
        {"api_calls": ("iam: GetAccountSummary",)},
        {"collected_at": "2026-10-08T12:00:00"},
        {"collected_at": "2026-10-08T14:00:00+02:00"},
        {"api_calls": ("",)},
        {"unexpected": "field"},
    ],
)
def test_invalid_entry_is_rejected(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        make_entry(**overrides)


@pytest.mark.parametrize(
    ("status", "data", "error_code", "error_message"),
    [
        (CollectionStatus.collected, [], None, None),
        (CollectionStatus.access_denied, None, "AccessDenied", "Request was denied"),
        (CollectionStatus.service_disabled, None, None, None),
        (CollectionStatus.error, None, "Throttling", "Request failed"),
    ],
)
def test_collection_outcomes(
    status: CollectionStatus,
    data: object,
    error_code: str | None,
    error_message: str | None,
) -> None:
    entry = make_entry(
        status=status,
        data=data,
        error_code=error_code,
        error_message=error_message,
    )

    assert entry.status is status
    assert entry.model_dump(mode="json")["data"] == data


def test_frozen_and_duplicate_entries_are_rejected() -> None:
    entry = make_entry()
    with pytest.raises(ValidationError):
        entry.status = CollectionStatus.error  # type: ignore[misc]
    with pytest.raises(ValidationError, match="duplicate"):
        make_snapshot((entry, make_entry()))


@pytest.mark.parametrize(
    "entry_overrides",
    [
        {"region": "us-west-2"},
        {"collected_at": datetime(2026, 10, 7, 12, tzinfo=UTC)},
        {"collected_at": datetime(2026, 10, 9, 12, tzinfo=UTC)},
    ],
)
def test_snapshot_rejects_entries_outside_manifest_scope(
    entry_overrides: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        make_snapshot((make_entry(**entry_overrides),))


def test_snapshot_lookup_regions_and_missing_keys() -> None:
    snapshot = make_snapshot(
        (
            make_entry(),
            make_entry(region="eu-west-1", data=[]),
            make_entry(key="s3/bucket_encryption", region="eu-west-1", data={}),
        )
    )

    assert snapshot.get("iam/account_summary") == snapshot.entries[0]
    assert snapshot.get("iam/account_summary", "ap-southeast-2") is None
    assert snapshot.regions_for("iam/account_summary") == ("eu-west-1", "global")
    assert snapshot.missing(
        ["iam/account_summary", "s3/bucket_encryption", "ec2/instances"], "eu-west-1"
    ) == ["ec2/instances"]


def test_not_collected_is_distinct_from_collected_empty() -> None:
    snapshot = make_snapshot((make_entry(data=[]),))

    assert snapshot.get("iam/account_summary").data == ()  # type: ignore[union-attr]
    assert snapshot.get("iam/credential_report") is None
    assert snapshot.missing(["iam/credential_report"], "global") == ["iam/credential_report"]


def test_data_mutation_through_snapshot_lookup_fails_loudly() -> None:
    snapshot = make_snapshot((make_entry(data={"a": [{"b": ["original"]}]}),))
    entry = snapshot.get("iam/account_summary")
    assert entry is not None

    with pytest.raises(TypeError):
        entry.data["a"] = ()
    with pytest.raises(AttributeError):
        entry.data["a"].append("tampered")
    with pytest.raises(TypeError):
        entry.data["a"][0]["b"] = ()
    with pytest.raises(AttributeError):
        entry.data["a"][0]["b"].append("tampered")

    assert snapshot.get("iam/account_summary").model_dump(mode="json")["data"] == {  # type: ignore[union-attr]
        "a": [{"b": ["original"]}]
    }


def test_data_access_is_fast_for_large_payload() -> None:
    groups = [{"GroupId": f"sg-{index:08d}"} for index in range(5000)]
    entry = make_entry(data={"SecurityGroups": groups})

    started = perf_counter()
    for index in range(1000):
        assert entry.data["SecurityGroups"][index % 5000]["GroupId"]

    assert perf_counter() - started < 0.5


def test_entries_with_equal_data_remain_equal() -> None:
    assert make_entry(data={"a": [{"b": [1, 2]}]}) == make_entry(data={"a": [{"b": [1, 2]}]})


def test_round_trip_save_and_load(tmp_path: Path) -> None:
    snapshot = make_snapshot(
        (
            make_entry(data=[]),
            make_entry(
                key="s3/bucket_encryption",
                region="eu-west-1",
                status=CollectionStatus.access_denied,
                data=None,
                api_calls=("s3:GetEncryptionConfiguration",),
                error_code="AccessDenied",
                error_message="Not authorized",
            ),
        )
    )

    save_snapshot(snapshot, tmp_path)
    loaded = load_snapshot(tmp_path)

    assert loaded == snapshot
    manifest_text = (tmp_path / "manifest.json").read_text(encoding="utf-8")
    assert manifest_text.endswith("\n")
    assert '"account_id": "123456789012"' in manifest_text
    assert (tmp_path / "evidence" / "iam" / "account_summary" / "global.json").is_file()


def test_save_refuses_nonempty_directory_without_removing_files(tmp_path: Path) -> None:
    existing_file = tmp_path / "keep.txt"
    existing_file.write_text("preserve", encoding="utf-8")

    with pytest.raises(FileExistsError):
        save_snapshot(make_snapshot(), tmp_path)

    assert existing_file.read_text(encoding="utf-8") == "preserve"


def test_load_rejects_entry_path_key_mismatch(tmp_path: Path) -> None:
    snapshot = make_snapshot()
    save_snapshot(snapshot, tmp_path)
    entry_path = tmp_path / "evidence" / "iam" / "account_summary" / "global.json"
    payload = json.loads(entry_path.read_text(encoding="utf-8"))
    payload["key"] = "s3/bucket_encryption"
    entry_path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="path does not match"):
        load_snapshot(tmp_path)


def test_load_rejects_entry_path_region_mismatch(tmp_path: Path) -> None:
    snapshot = make_snapshot()
    save_snapshot(snapshot, tmp_path)
    entry_path = tmp_path / "evidence" / "iam" / "account_summary" / "global.json"
    payload = json.loads(entry_path.read_text(encoding="utf-8"))
    payload["region"] = "eu-west-1"
    entry_path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="path does not match"):
        load_snapshot(tmp_path)
