"""Chain-of-custody manifest fields: profile, drystone commit and host redaction."""

import json
import platform
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from drystone.collect import session as session_mod
from drystone.collect.base import CollectionContext
from drystone.collect.session import drystone_commit
from drystone.core.evidence import load_snapshot
from drystone.project.snapshots import take_snapshot

COMMIT = "0123456789abcdef0123456789abcdef01234567"
IDENTITY_ARN = "arn:aws:iam::123456789012:user/auditor"


def _collect(tmp_path, **kwargs):
    context = CollectionContext(
        session=object(),
        account_id="123456789012",
        regions=("eu-west-1",),
        collected_by=IDENTITY_ARN,
        **kwargs,
    )
    name, _ = take_snapshot(tmp_path, context, collectors=())
    return load_snapshot(tmp_path / "snapshots" / name)


def _direct_url(monkeypatch, text):
    dist = SimpleNamespace(read_text=lambda name: text)
    monkeypatch.setattr(session_mod.importlib.metadata, "distribution", lambda name: dist)


def _no_checkout(monkeypatch):
    monkeypatch.setattr(session_mod, "_checkout_root", lambda: None)


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


# --- profile -------------------------------------------------------------


def test_collect_records_profile_in_manifest(tmp_path, monkeypatch):
    snapshot = _collect(tmp_path, profile="audit")
    assert snapshot.manifest.profile == "audit"


def test_collect_without_profile_keeps_null(tmp_path, monkeypatch):
    snapshot = _collect(tmp_path)
    assert snapshot.manifest.profile is None


# --- host redaction ------------------------------------------------------


def test_host_stored_by_default(tmp_path, monkeypatch):
    assert _collect(tmp_path).manifest.host == platform.node()


def test_host_redacted_when_requested(tmp_path, monkeypatch):
    snapshot = _collect(tmp_path, redact_host=True)
    assert snapshot.manifest.host == "<redacted>"


def test_redacted_manifest_roundtrips(tmp_path, monkeypatch):
    loaded = _collect(tmp_path, profile="audit", redact_host=True)
    assert loaded.manifest.host == "<redacted>"
    assert loaded.manifest.profile == "audit"


# --- drystone commit -----------------------------------------------------


def test_commit_from_direct_url(monkeypatch):
    _direct_url(monkeypatch, json.dumps({"vcs_info": {"vcs": "git", "commit_id": COMMIT}}))
    assert drystone_commit() == COMMIT


@pytest.mark.parametrize(
    "text", [None, "", "not json", "[]", '{"vcs_info": {"commit_id": "zz; rm -rf"}}', "{}"]
)
def test_commit_none_when_direct_url_unusable(monkeypatch, text):
    _direct_url(monkeypatch, text)
    _no_checkout(monkeypatch)
    assert drystone_commit() is None


def test_commit_none_when_distribution_missing(monkeypatch):
    def missing(name):
        raise session_mod.importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(session_mod.importlib.metadata, "distribution", missing)
    _no_checkout(monkeypatch)
    assert drystone_commit() is None


def test_commit_from_clean_git_checkout(tmp_path, monkeypatch):
    _git(tmp_path, "init", "-q")
    (tmp_path / "f").write_text("x")
    _git(tmp_path, "add", "f")
    _git(tmp_path, "commit", "-q", "-m", "init")
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=tmp_path, capture_output=True, text=True, check=True
    ).stdout.strip()
    _direct_url(monkeypatch, None)
    monkeypatch.setattr(session_mod, "_checkout_root", lambda: tmp_path)
    assert drystone_commit() == head


def _commit_repo(tmp_path):
    """A checkout with a tracked package file, a tracked top-level file, one commit."""
    _git(tmp_path, "init", "-q")
    (tmp_path / "drystone").mkdir()
    (tmp_path / "drystone" / "mod.py").write_text("x")
    (tmp_path / "README.md").write_text("x")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "init")


def test_commit_marks_dirty_package_source(tmp_path, monkeypatch):
    _commit_repo(tmp_path)
    (tmp_path / "drystone" / "mod.py").write_text("changed")
    _direct_url(monkeypatch, None)
    monkeypatch.setattr(session_mod, "_checkout_root", lambda: tmp_path)
    result = drystone_commit()
    assert result is not None and result.endswith("+dirty")
    assert len(result) == 40 + len("+dirty")


def test_commit_marks_untracked_file_inside_the_package_as_dirty(tmp_path, monkeypatch):
    _commit_repo(tmp_path)
    (tmp_path / "drystone" / "new_module.py").write_text("x")
    _direct_url(monkeypatch, None)
    monkeypatch.setattr(session_mod, "_checkout_root", lambda: tmp_path)
    result = drystone_commit()
    assert result is not None and result.endswith("+dirty")


def test_commit_ignores_untracked_and_changed_files_outside_the_package(tmp_path, monkeypatch):
    _commit_repo(tmp_path)
    (tmp_path / "odd").mkdir()
    (tmp_path / "odd" / "notes.md").write_text("x")
    (tmp_path / "uv.lock").write_text("x")
    (tmp_path / "README.md").write_text("changed")
    _direct_url(monkeypatch, None)
    monkeypatch.setattr(session_mod, "_checkout_root", lambda: tmp_path)
    result = drystone_commit()
    assert result is not None and "+dirty" not in result
    assert len(result) == 40


def test_commit_none_when_git_fails(tmp_path, monkeypatch):
    def boom(*args, **kwargs):
        raise subprocess.TimeoutExpired("git", 1)

    _direct_url(monkeypatch, None)
    monkeypatch.setattr(session_mod, "_checkout_root", lambda: tmp_path)
    monkeypatch.setattr(session_mod.subprocess, "run", boom)
    assert drystone_commit() is None


def test_commit_none_when_git_output_malformed(tmp_path, monkeypatch):
    def fake(argv, **kwargs):
        return SimpleNamespace(returncode=0, stdout="not-a-hash\n")

    _direct_url(monkeypatch, None)
    monkeypatch.setattr(session_mod, "_checkout_root", lambda: tmp_path)
    monkeypatch.setattr(session_mod.subprocess, "run", fake)
    assert drystone_commit() is None


def test_commit_none_when_git_missing(tmp_path, monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError("git")

    _direct_url(monkeypatch, None)
    monkeypatch.setattr(session_mod, "_checkout_root", lambda: tmp_path)
    monkeypatch.setattr(session_mod.subprocess, "run", missing)
    assert drystone_commit() is None


def test_manifest_records_commit(tmp_path, monkeypatch):
    monkeypatch.setattr("drystone.collect.base.drystone_commit", lambda: COMMIT)
    assert _collect(tmp_path).manifest.drystone_commit == COMMIT


def test_manifest_commit_null_when_unresolved(tmp_path, monkeypatch):
    monkeypatch.setattr("drystone.collect.base.drystone_commit", lambda: None)
    assert _collect(tmp_path).manifest.drystone_commit is None
