"""Importing a project without AWS access and refusing live operations."""

import io
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from drystone.cli.main import main
from drystone.mcp.server import build_server
from drystone.project import models, transfer
from drystone.project.store import create_project, load_project, save_language
from drystone.project.transfer import export
from tests.mcp.test_reading import call_server_tool
from tests.project.test_project_store import make_project
from tests.project.test_snapshot_transfer import FakeCipher
from tests.project.test_snapshot_transfer_return import sealed, stable


def test_new_import_without_credentials_reads_same_phases_and_refuses_existing_name(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.setattr(transfer, "GpgCipher", FakeCipher)
    source = create_project(
        make_project("source", language="en"), base=tmp_path / "drystone" / "projects"
    )
    sealed(source, "captured", datetime.now(UTC))
    file = tmp_path / "captured.gpg"
    export(source, destination=file, cipher=FakeCipher())
    monkeypatch.setattr(
        "drystone.cli.main.actions.boto3_session", lambda *_: pytest.fail("STS called")
    )
    out, err = io.StringIO(), io.StringIO()
    assert main(["snapshot", "import", str(file), "--new", "Imported Audit"], out=out, err=err) == 0
    assert "captured" in out.getvalue()
    root = tmp_path / "drystone" / "projects"
    imported = load_project("imported-audit", base=root)
    assert imported.imported is True
    assert (imported.account_id, imported.partition, imported.profile) == (
        "123456789012",
        "aws",
        None,
    )
    original_server = build_server("source", base=root)
    imported_server = build_server("imported-audit", base=root)
    assert "Imported project (offline" in call_server_tool(imported_server, "project_status")
    for phase, item in (("phase-1", "1.1"), ("phase-4", "4.3")):
        call_server_tool(original_server, "phase_start", phase_id=phase)
        call_server_tool(imported_server, "phase_start", phase_id=phase)
        assert stable(call_server_tool(original_server, "phase_facts", item_id=item)) == stable(
            call_server_tool(imported_server, "phase_facts", item_id=item)
        )
    before = (root / "imported-audit" / "logbook.jsonl").read_bytes()
    out, err = io.StringIO(), io.StringIO()
    assert main(["snapshot", "import", str(file), "--new", "Imported Audit"], out=out, err=err) == 1
    assert "already exists" in err.getvalue()
    assert (root / "imported-audit" / "logbook.jsonl").read_bytes() == before


@pytest.mark.parametrize(
    "language,advice",
    [("en", "capture on the computer with access"), ("es", "captura en el equipo con acceso")],
)
def test_imported_project_refuses_all_aws_tools_in_its_language(
    tmp_path, monkeypatch, language, advice
):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr(transfer, "GpgCipher", FakeCipher)
    root = tmp_path / "drystone" / "projects"
    source = create_project(make_project("source"), base=root)
    sealed(source, "captured", datetime.now(UTC))
    file = tmp_path / "captured.gpg"
    export(source, destination=file, cipher=FakeCipher())
    monkeypatch.setattr(models, "load_config", lambda: SimpleNamespace(language=language))
    out, err = io.StringIO(), io.StringIO()
    assert main(["snapshot", "import", str(file), "--new", "offline"], out=out, err=err) == 0
    project = load_project("offline", base=root)
    assert project.language == language
    if language == "es":
        repeated_out, repeated_err = io.StringIO(), io.StringIO()
        assert (
            main(
                ["snapshot", "import", str(file), "--new", "offline"],
                out=repeated_out,
                err=repeated_err,
            )
            == 1
        )
        assert "ya existe" in repeated_err.getvalue()
    server = build_server("offline", base=root)
    for tool, kwargs in (
        ("snapshot_inventory", {}),
        ("snapshot_full", {}),
        ("snapshot_retry", {}),
        ("aws_run", {"command": "aws sts get-caller-identity"}),
    ):
        message = call_server_tool(server, tool, **kwargs).lower()
        assert advice in message, (tool, message)
        assert "import" in message, (tool, message)
    assert not (root / "offline" / "capture").exists()
    save_language("offline", language, base=root)


def test_failure_after_new_project_creation_rolls_back_everything(tmp_path, monkeypatch):
    monkeypatch.setattr(transfer.tempfile, "tempdir", str(tmp_path))
    root = tmp_path / "projects"
    source = create_project(make_project("source"), base=root)
    sealed(source, "captured", datetime.now(UTC))
    archive = tmp_path / "captured.gpg"
    export(source, destination=archive, cipher=FakeCipher())

    def fail_logbook(*_args, **_kwargs):
        raise OSError("simulated logbook failure")

    monkeypatch.setattr(transfer, "append", fail_logbook)
    with pytest.raises(OSError, match="simulated logbook failure"):
        transfer.import_snapshot(archive, None, new="Uncreated", base=root, cipher=FakeCipher())
    assert {directory.name for directory in root.iterdir()} == {"source"}
    assert not any(tmp_path.glob("drystone-import-*"))


def test_failed_new_import_leaves_no_project_or_temp_files(tmp_path, monkeypatch):
    monkeypatch.setattr(transfer.tempfile, "tempdir", str(tmp_path))
    root = tmp_path / "projects"
    root.mkdir()
    archive = tmp_path / "bad.gpg"
    archive.write_bytes(b"not a tar")
    with pytest.raises(ValueError):
        transfer.import_snapshot(archive, None, new="Uncreated", base=root, cipher=FakeCipher())
    assert list(root.iterdir()) == []
    assert not any(tmp_path.glob("drystone-import-*"))
