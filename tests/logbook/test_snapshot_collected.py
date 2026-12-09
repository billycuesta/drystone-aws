from datetime import UTC, datetime

from drystone.logbook.models import ENTRY_ADAPTER


def base_entry():
    return {
        "schema_version": 1,
        "seq": 1,
        "id": "0" * 32,
        "ts": datetime(2025, 1, 1, tzinfo=UTC),
        "type": "snapshot_collected",
        "snapshot": "snap",
    }


def test_old_snapshot_collected_entry_loads_with_defaults():
    entry = ENTRY_ADAPTER.validate_python(base_entry())
    assert entry.kind == "full"
    assert entry.parent is None
    assert entry.regions == ()
    assert entry.root_hash is None


def test_snapshot_collected_entry_roundtrips_new_fields():
    entry = ENTRY_ADAPTER.validate_python(
        base_entry()
        | {
            "kind": "complement",
            "parent": "original",
            "regions": ["us-east-1"],
            "root_hash": "a" * 64,
        }
    )
    assert entry.kind == "complement"
    assert entry.parent == "original"
    assert entry.regions == ("us-east-1",)
    assert entry.root_hash == "a" * 64
