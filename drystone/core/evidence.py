"""Immutable evidence snapshots and deterministic JSON persistence."""

import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    PrivateAttr,
    TypeAdapter,
    field_serializer,
    field_validator,
    model_validator,
)

from drystone.core.patterns import AWS_REGION, EVIDENCE_KEY, IAM_ACTION

_JSON_VALUE_ADAPTER = TypeAdapter(JsonValue)


def _freeze_json(value: JsonValue) -> JsonValue:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze_json(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_json(item) for item in value)
    return value


def _thaw_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw_json(item) for item in value]
    return value


class CollectionStatus(StrEnum):
    """Outcome of collecting one evidence key in one region."""

    collected = "collected"
    access_denied = "access_denied"
    service_disabled = "service_disabled"
    error = "error"


def _is_utc(value: datetime) -> bool:
    return value.tzinfo is not None and value.utcoffset() == timedelta(0)


class EvidenceEntry(BaseModel):
    """One saved collection outcome for an evidence key and region.

    ``data`` is recursively frozen once during validation. Attempts to mutate
    it raise ``TypeError`` or ``AttributeError`` so the collected evidence
    remains stable for all consumers.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    key: str = Field(pattern=EVIDENCE_KEY)
    region: str
    status: CollectionStatus
    data: Any
    api_calls: tuple[str, ...] = Field(min_length=1)
    error_code: str | None = None
    error_message: str | None = None
    collected_at: datetime

    @field_validator("data", mode="before")
    @classmethod
    def copy_input_data(cls, value: JsonValue) -> JsonValue:
        return _freeze_json(_JSON_VALUE_ADAPTER.validate_python(value))

    @field_serializer("data")
    def serialize_data(self, value: Any) -> JsonValue:
        return _thaw_json(value)

    @field_validator("region")
    @classmethod
    def validate_region(cls, value: str) -> str:
        if value != "global" and not AWS_REGION.fullmatch(value):
            raise ValueError("region must be 'global' or a valid AWS region")
        return value

    @field_validator("api_calls")
    @classmethod
    def validate_api_calls(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any(not IAM_ACTION.fullmatch(call) for call in value):
            raise ValueError("api_calls must contain valid IAM actions")
        return value

    @field_validator("collected_at")
    @classmethod
    def collected_at_must_be_utc(cls, value: datetime) -> datetime:
        if not _is_utc(value):
            raise ValueError("collected_at must be timezone-aware UTC")
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def validate_status_data_and_errors(self) -> "EvidenceEntry":
        if self.status is CollectionStatus.collected:
            if self.data is None:
                raise ValueError("collected evidence requires data")
            if self.error_code is not None or self.error_message is not None:
                raise ValueError("collected evidence cannot contain error details")
        else:
            if self.data is not None:
                raise ValueError("data must be None unless status is collected")
            if self.status in (CollectionStatus.access_denied, CollectionStatus.error):
                if not self.error_code or not self.error_message:
                    raise ValueError("access_denied and error statuses require error details")
        return self


class SnapshotManifest(BaseModel):
    """Account and time scope for an evidence snapshot."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    account_id: str = Field(pattern=r"^[0-9]{12}$")
    partition: Literal["aws", "aws-us-gov", "aws-cn"]
    regions: tuple[str, ...]
    started_at: datetime
    finished_at: datetime
    drystone_version: str = Field(min_length=1)
    collected_by: str | None = None
    profile: str | None = None
    schema_version: int = 1
    host: str | None = None
    drystone_commit: str | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)

    @field_validator("regions")
    @classmethod
    def validate_regions(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any(not AWS_REGION.fullmatch(region) for region in value):
            raise ValueError("manifest regions must be valid AWS regions")
        if len(value) != len(set(value)):
            raise ValueError("manifest regions must be unique")
        return value

    @field_validator("started_at", "finished_at")
    @classmethod
    def timestamps_must_be_utc(cls, value: datetime) -> datetime:
        if not _is_utc(value):
            raise ValueError("manifest timestamps must be timezone-aware UTC")
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def finished_after_started(self) -> "SnapshotManifest":
        if self.finished_at < self.started_at:
            raise ValueError("finished_at must be greater than or equal to started_at")
        return self


class EvidenceSnapshot(BaseModel):
    """Manifest and immutable entries for a collected evidence snapshot."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    manifest: SnapshotManifest
    entries: tuple[EvidenceEntry, ...]
    _entry_index: dict[tuple[str, str], EvidenceEntry] = PrivateAttr(default_factory=dict)

    def model_post_init(self, __context: Any) -> None:
        self._entry_index = {(entry.key, entry.region): entry for entry in self.entries}

    @model_validator(mode="after")
    def reject_duplicate_entries(self) -> "EvidenceSnapshot":
        pairs = [(entry.key, entry.region) for entry in self.entries]
        if len(pairs) != len(set(pairs)):
            raise ValueError("duplicate (key, region) evidence entries are not allowed")
        for entry in self.entries:
            if entry.region != "global" and entry.region not in self.manifest.regions:
                raise ValueError(
                    f"entry region {entry.region!r} is outside the manifest region scope"
                )
            if not self.manifest.started_at <= entry.collected_at <= self.manifest.finished_at:
                raise ValueError("entry collected_at must be within the manifest time window")
        return self

    def get(self, key: str, region: str = "global") -> EvidenceEntry | None:
        """Return the collection record, or None if the key was not collected."""
        return self._entry_index.get((key, region))

    def regions_for(self, key: str) -> tuple[str, ...]:
        """Return the regions with a collection record for ``key`` in sorted order."""
        return tuple(sorted(entry.region for entry in self.entries if entry.key == key))

    def missing(self, required_keys: tuple[str, ...] | list[str], region: str) -> list[str]:
        """Return required keys with no collection record for ``region``."""
        return [key for key in required_keys if self.get(key, region) is None]


def save_snapshot(snapshot: EvidenceSnapshot, directory: Path) -> None:
    """Write a snapshot as sorted, indented JSON files under ``directory``."""
    directory = Path(directory)
    if directory.exists() and (not directory.is_dir() or any(directory.iterdir())):
        raise FileExistsError(f"snapshot directory must be empty: {directory}")
    evidence_dir = directory / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    _write_json(directory / "manifest.json", snapshot.manifest.model_dump(mode="json"))
    for entry in sorted(snapshot.entries, key=lambda item: (item.key, item.region)):
        service, resource = entry.key.split("/", maxsplit=1)
        path = evidence_dir / service / resource / f"{entry.region}.json"
        _write_json(path, entry.model_dump(mode="json"))


def load_snapshot(directory: Path) -> EvidenceSnapshot:
    """Load a snapshot and verify every entry agrees with its path."""
    directory = Path(directory)
    with (directory / "manifest.json").open(encoding="utf-8") as manifest_file:
        manifest = SnapshotManifest.model_validate(json.load(manifest_file))

    entries: list[EvidenceEntry] = []
    evidence_dir = directory / "evidence"
    for path in sorted(evidence_dir.rglob("*.json")):
        if path.name.startswith("._"):
            continue  # AppleDouble companion; verify lists it as ignored metadata
        relative = path.relative_to(evidence_dir)
        if len(relative.parts) != 3:
            raise ValueError(f"invalid evidence path: {relative}")
        service, resource, filename = relative.parts
        if path.suffix != ".json":
            raise ValueError(f"invalid evidence filename: {relative}")
        with path.open(encoding="utf-8") as entry_file:
            entry = EvidenceEntry.model_validate(json.load(entry_file))
        expected_path = (service, resource, f"{entry.region}.json")
        if entry.key != f"{service}/{resource}" or relative.parts != expected_path:
            raise ValueError(f"evidence path does not match entry key/region: {relative}")
        if filename != f"{entry.region}.json":
            raise ValueError(f"evidence path does not match entry region: {relative}")
        entries.append(entry)
    return EvidenceSnapshot(manifest=manifest, entries=tuple(entries))


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as json_file:
        json.dump(value, json_file, indent=2, sort_keys=True, ensure_ascii=False)
        json_file.write("\n")
