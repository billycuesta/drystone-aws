"""Ticket 01 return: observable cross-project snapshot behaviour."""

import io
import os
import re
from datetime import UTC, datetime, timedelta

import pytest

from drystone.audit.integrity import write_hashes
from drystone.cli.main import build_parser, main
from drystone.core.evidence import (
    CollectionStatus,
    EvidenceEntry,
    EvidenceSnapshot,
    SnapshotManifest,
    save_snapshot,
)
from drystone.logbook.store import append, read_logbook
from drystone.mcp.findings import propose_finding
from drystone.mcp.server import build_server
from drystone.phases.loader import get_phase
from drystone.phases.progress import (
    close_phase,
    record_finding,
    record_resolution,
    start_phase,
    summarize_phase,
)
from drystone.project.coverage import summarize_coverage
from drystone.project.snapshots import current_snapshot
from drystone.project.store import create_project
from drystone.project.transfer import GpgCipher, export, import_snapshot
from tests.mcp.test_reading import call_server_tool
from tests.project.test_project_store import make_project
from tests.project.test_snapshot_transfer import FakeCipher


def sealed(
    directory, name, when, *, account="123456789012", status=CollectionStatus.collected, value=None
):
    evidence = EvidenceEntry(
        key="iam/identity_providers",
        region="global",
        status=status,
        data=(value if value is not None else {}) if status == CollectionStatus.collected else None,
        collected_at=when,
        api_calls=("iam:ListIdentityProviders",),
        **(
            {"error_code": "AccessDenied", "error_message": "denied"}
            if status != CollectionStatus.collected
            else {}
        ),
    )
    account_summary = EvidenceEntry(
        key="iam/account_summary",
        region="global",
        status=CollectionStatus.collected,
        data={"AccountMfaEnabled": 1},
        api_calls=("iam:GetAccountSummary",),
        collected_at=when,
    )
    snapshot = EvidenceSnapshot(
        manifest=SnapshotManifest(
            account_id=account,
            partition="aws",
            regions=("us-east-1",),
            started_at=when,
            finished_at=when,
            drystone_version="test",
            parameters={"kind": "full", "output": name},
        ),
        entries=(evidence, account_summary),
    )
    folder = directory / "snapshots" / name
    save_snapshot(snapshot, folder)
    root = write_hashes(folder).root
    append(
        directory,
        {
            "type": "snapshot_collected",
            "snapshot": name,
            "kind": "full",
            "regions": ["us-east-1"],
            "root_hash": root,
            "captured_at": when,
        },
    )
    return name


def transfer(source, target, file):
    export(source, destination=file, cipher=FakeCipher())
    return import_snapshot(
        file, target, cipher=FakeCipher(), account_id="123456789012", partition="aws"
    )


def stable(text):
    return re.sub(r'nonce="[^"]+"', 'nonce="fixed"', text)


def test_phase_one_and_later_phase_reads_match_over_mcp(tmp_path):
    source = create_project(make_project("source", language="en"), base=tmp_path)
    target = create_project(make_project("target", language="en"), base=tmp_path)
    sealed(source, "captured", datetime.now(UTC), status=CollectionStatus.access_denied)
    transfer(source, target, tmp_path / "transfer.gpg")
    original = build_server("source", base=tmp_path)
    imported = build_server("target", base=tmp_path)
    for phase, item in (("phase-1", "1.1"), ("phase-4", "4.3")):
        call_server_tool(original, "phase_start", phase_id=phase)
        call_server_tool(imported, "phase_start", phase_id=phase)
        a = stable(call_server_tool(original, "phase_facts", item_id=item))
        b = stable(call_server_tool(imported, "phase_facts", item_id=item))
        assert a == b
        assert (
            "iam/account_summary | global | collected" in a
            if item == "1.1"
            else "access_denied" in a
        ), (item, a)


def test_recorded_gap_survives_transfer(tmp_path):
    source = create_project(make_project("source"), base=tmp_path)
    target = create_project(make_project("target"), base=tmp_path)
    sealed(source, "gap", datetime.now(UTC), status=CollectionStatus.access_denied)
    before = summarize_coverage(current_snapshot(source))
    transfer(source, target, tmp_path / "gap.gpg")
    after = summarize_coverage(current_snapshot(target))
    assert before == after
    assert any(line.status == "access_denied" for line in after.lines)


def test_newer_import_marks_closed_phase_and_accepted_finding(tmp_path):
    source = create_project(make_project("source"), base=tmp_path)
    target = create_project(make_project("target"), base=tmp_path)
    when = datetime.now(UTC)
    old = sealed(target, "old", when - timedelta(minutes=1), value={"items": ["old"]})
    phase = get_phase("phase-1")
    start_phase(target, phase.id)
    citations = [{"snapshot": old, "key": "iam/identity_providers", "region": "global"}]
    record_resolution(
        target, phase.id, "1.1", "reviewed", conclusion="Checked.", citations=citations
    )
    finding = {"title": "Observation", "severity": "medium", "description": "Details"}
    accepted = propose_finding(
        target, phase_id=phase.id, item_id="1.1", **finding, citations=citations
    )
    record_finding(
        target,
        phase.id,
        "1.1",
        {
            **finding,
            "finding_id": accepted,
            "verification": "verified",
            "citations": citations,
            "affected_resources": (),
            "rationale": "",
            "reproduction_steps": (),
            "recommendation": "",
            "status": "open",
            "severity_change_condition": "",
        },
        origin="auditor",
    )
    close_phase(target, phase.id)
    assert not summarize_phase(phase.id, read_logbook(target), target).later_evidence
    assert not read_logbook(target).findings()[accepted].needs_revalidation
    sealed(source, "new", when + timedelta(minutes=1), value={"items": ["new"]})
    transfer(source, target, tmp_path / "new.gpg")
    view = read_logbook(target)
    assert summarize_phase(phase.id, view, target).later_evidence
    assert view.findings()[accepted].needs_revalidation
    assert view.findings()[accepted].snapshot_mark is not None


@pytest.mark.parametrize(
    "language,success,refusal",
    [
        ("en", "Imported:", "Account or partition mismatch"),
        ("es", "Importados:", "Cuenta o partición incorrecta"),
    ],
)
def test_cli_results_and_refusals_use_project_language(
    tmp_path, monkeypatch, language, success, refusal
):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr("drystone.project.transfer.GpgCipher", FakeCipher)
    root = tmp_path / "drystone" / "projects"
    source = create_project(make_project("source", language=language), base=root)
    create_project(make_project("target", language=language), base=root)
    create_project(make_project("other", language=language, account_id="999999999999"), base=root)
    sealed(source, "captured", datetime.now(UTC))
    file = tmp_path / "export.gpg"
    out, err = io.StringIO(), io.StringIO()
    assert main(["snapshot", "export", "source", "--output", str(file)], out=out, err=err) == 0
    assert (
        "Exportación de snapshot:" if language == "es" else "Snapshot export:"
    ) in out.getvalue()
    assert " / " not in out.getvalue()
    out, err = io.StringIO(), io.StringIO()
    assert main(["snapshot", "import", str(file), "target"], out=out, err=err) == 0
    assert success in out.getvalue() and " / " not in out.getvalue()
    out, err = io.StringIO(), io.StringIO()
    assert main(["snapshot", "import", str(file), "other"], out=out, err=err) == 1
    assert refusal in err.getvalue() and " / " not in err.getvalue()


@pytest.mark.parametrize(
    "args",
    [
        ["snapshot", "export", "source", "--passphrase", "secret"],
        ["snapshot", "import", "file", "target", "--passphrase", "secret"],
    ],
)
def test_cli_rejects_passphrase_arguments(args):
    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(args)
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "language,phrase",
    [
        ("en", "Output already exists"),
        ("es", "El archivo de salida ya existe"),
    ],
)
def test_cli_refusal_preserves_path_with_slash_separator(tmp_path, monkeypatch, language, phrase):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    root = tmp_path / "drystone" / "projects"
    source = create_project(make_project("source", language=language), base=root)
    sealed(source, "captured", datetime.now(UTC))
    output = tmp_path / "folder " / " file.gpg"
    output.parent.mkdir()
    output.write_bytes(b"existing")
    assert " / " in str(output)
    out, err = io.StringIO(), io.StringIO()
    assert main(["snapshot", "export", "source", "--output", str(output)], out=out, err=err) == 1
    assert phrase in err.getvalue()
    assert str(output) in err.getvalue()
    assert output.read_bytes() == b"existing"


def test_gpg_uses_own_prompt_without_passphrase_or_batch(monkeypatch, tmp_path):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))

        class Result:
            returncode = 0

        return Result()

    def fake_popen(argv, **kwargs):
        calls.append((argv, kwargs))
        # Like gpg, report a symmetric, integrity-protected decryption on --status-fd.
        os.write(
            kwargs["pass_fds"][0],
            b"[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] END_DECRYPTION\n",
        )

        class Process:
            stdout = io.BytesIO(b"archive")

            def wait(self):
                return 0

            def poll(self):
                return 0

        return Process()

    monkeypatch.setattr("drystone.project.transfer.subprocess.run", fake_run)
    monkeypatch.setattr("drystone.project.transfer.subprocess.Popen", fake_popen)
    cipher = GpgCipher()
    cipher.encrypt(io.BytesIO(b"archive"), tmp_path / "encrypted")
    with (tmp_path / "decrypted").open("wb") as destination:
        cipher.decrypt(tmp_path / "encrypted", destination)
    assert len(calls) == 2
    for argv, kwargs in calls:
        assert argv[0] == "gpg"
        assert not any("passphrase" in str(arg) or arg == "--batch" for arg in argv)
        assert "env" not in kwargs and "input" not in kwargs
