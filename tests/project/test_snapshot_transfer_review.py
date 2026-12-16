"""Review-return regressions for effective-current import and new-project rollback."""

import io
from datetime import UTC, datetime, timedelta

import pytest

from drystone.cli.main import main
from drystone.project import transfer
from drystone.project.snapshots import current_snapshot
from drystone.project.store import create_project
from drystone.project.transfer import export, import_snapshot
from tests.project.test_project_store import make_project
from tests.project.test_snapshot_transfer import FakeCipher, capture
from tests.project.test_snapshot_transfer_return import sealed


@pytest.mark.parametrize(
    "language,phrase",
    [("en", "Linked inventory is missing"), ("es", "Falta el inventario vinculado")],
)
def test_export_refuses_missing_linked_inventory_even_with_complement(
    tmp_path, monkeypatch, language, phrase
):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    root = tmp_path / "drystone" / "projects"
    monkeypatch.setattr(transfer, "GpgCipher", FakeCipher)
    source = create_project(make_project("source", language=language), base=root)
    capture(source, "full", "full", inventory_snapshot="missing")
    capture(source, "retry", "complement", parent="full")
    destination = tmp_path / "must-not-exist.gpg"
    output, errors = io.StringIO(), io.StringIO()
    assert (
        main(
            ["snapshot", "export", "source", "--output", str(destination)],
            out=output,
            err=errors,
        )
        == 1
    )
    assert phrase in errors.getvalue()
    assert not destination.exists()
    assert not any(tmp_path.glob(".snapshot-export-*"))


def test_overlapping_capture_times_do_not_mark_unchanged_current_full(tmp_path, monkeypatch):
    source = tmp_path / "source"
    target = tmp_path / "target"
    source.mkdir()
    target.mkdir()
    # Anchor in the past: imports refuse capture times in the future.
    now = datetime.now(UTC) - timedelta(hours=1)
    sealed(target, "current", now + timedelta(minutes=20), value={"items": ["current"]})
    sealed(target, "last-appended-but-older", now - timedelta(minutes=20))
    sealed(source, "between", now, value={"items": ["between"]})
    encrypted = tmp_path / "between.gpg"
    export(source, destination=encrypted, cipher=FakeCipher())
    applied = []
    monkeypatch.setattr(
        transfer, "apply_new_snapshot", lambda *_args, **_kwargs: applied.append(True)
    )
    result = import_snapshot(
        encrypted, target, account_id="123456789012", partition="aws", cipher=FakeCipher()
    )
    assert result.imported == ("between",)
    assert current_snapshot(target).snapshot_names == {"current"}
    assert applied == []


def test_older_imports_then_newer_import_apply_flags_once(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    # Anchor in the past: imports refuse capture times in the future.
    now = datetime.now(UTC) - timedelta(hours=1)
    sealed(target, "baseline", now)
    applied = []
    original = transfer.apply_new_snapshot

    def recorded(*args, **kwargs):
        applied.append(next(iter(kwargs["current_snapshot_view"].snapshot_names)))
        return original(*args, **kwargs)

    monkeypatch.setattr(transfer, "apply_new_snapshot", recorded)
    for name, when, expected in (
        ("older", now - timedelta(minutes=20), []),
        ("less-old", now - timedelta(minutes=10), []),
        ("newest", now + timedelta(minutes=10), ["newest"]),
    ):
        source = tmp_path / f"source-{name}"
        source.mkdir()
        sealed(source, name, when)
        encrypted = tmp_path / f"{name}.gpg"
        export(source, destination=encrypted, cipher=FakeCipher())
        import_snapshot(
            encrypted, target, account_id="123456789012", partition="aws", cipher=FakeCipher()
        )
        assert applied == expected
    assert current_snapshot(target).snapshot_names == {"newest"}


def test_failed_new_import_restores_missing_projects_root(tmp_path, monkeypatch):
    monkeypatch.setattr(transfer.tempfile, "tempdir", str(tmp_path))
    source = tmp_path / "source"
    source.mkdir()
    sealed(source, "full", datetime.now(UTC))
    archive = tmp_path / "full.gpg"
    export(source, destination=archive, cipher=FakeCipher())
    root = tmp_path / "projects"
    assert not root.exists()

    def fail_logbook(*_args, **_kwargs):
        raise OSError("simulated logbook failure")

    monkeypatch.setattr(transfer, "append", fail_logbook)
    with pytest.raises(OSError, match="simulated logbook failure"):
        import_snapshot(archive, None, new="offline", base=root, cipher=FakeCipher())
    assert not root.exists()
    assert not any(tmp_path.glob("drystone-import-*"))
