"""Exercise the shared crash boundary with generated synthetic private data."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from drystone.core.runlog import RunLog
from drystone.crash import bundle
from drystone.crash.gate import known_value_gate, privacy_gate
from drystone.project import store
from drystone.project.models import NO_FRAMEWORK, ProjectModel


@settings(max_examples=35, database=None)
@given(
    token=st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=3, max_size=12),
    sequence=st.integers(min_value=1000, max_value=9999),
    raw_command=st.booleans(),
)
def test_shared_report_drops_generated_customer_data(
    token: str, sequence: int, raw_command: bool
) -> None:
    with TemporaryDirectory() as directory, pytest.MonkeyPatch.context() as monkeypatch:
        root = Path(directory)
        home = root / f"Synthetic Home {token} & (West) [A]"
        name = f"Synthetic Project {token} & (West) [B]"
        slug = f"sample-project-{token}"
        profile = f"sample-profile-{token}"
        account = f"00000000{sequence}"
        host = f"workstation-{token}.example.invalid"
        email = f"auditor-{token}@example.invalid"
        snapshot = home / f"evidence {token} & (Archive) [C]" / "snapshot.json"
        source = home / f"work {token} & (Source) [D]" / f"{slug}.py"
        private = (str(home), name, slug, profile, account, host, email, str(snapshot), str(source))
        detail = "Synthetic failure: " + " | ".join(private)

        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("XDG_DATA_HOME", str(root / "data"))
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setattr(bundle, "git_commit", lambda: None)
        now = datetime.now(UTC)
        store.create_project(
            ProjectModel(
                slug=slug,
                name=name,
                account_id=account,
                partition="aws",
                profile=profile,
                framework=NO_FRAMEWORK,
                created_at=now,
                last_opened_at=now,
            )
        )
        source.parent.mkdir(parents=True)
        source.write_text(f"raise RuntimeError({detail!r})\n", encoding="utf-8")
        code = compile(source.read_text(encoding="utf-8"), str(source), "exec")
        command = slug if raw_command else "verify"
        args = [command, "--profile", profile, *private]
        with RunLog(command=command, args=args, directory=root / "logs") as runlog:
            runlog.run_start(version="0.0.0")
            runlog.event("collector", level="error", detail=detail, nested={name: private})
            runlog.event(slug, level=profile, detail=detail)
            try:
                exec(code, {"__name__": slug.replace("-", "_")})
            except RuntimeError as exc:
                runlog.exception(exc)
                crash = bundle.write_crash_bundle(
                    exc, runlog=runlog, command=command, args=args, bundle_dir=root / "crash"
                )

        report = crash.shared_report_path.read_text(encoding="utf-8")
        assert all(value not in report for value in private)
        assert "Synthetic failure" not in report
        assert f"Command: `{'unknown' if raw_command else 'verify'}`" in report
        assert "- `collector` (error)" in report
        assert "- `unknown` (unknown)" in report
        assert "- `exception` (error)" in report
        privacy_gate(report)
        known_value_gate(report, crash.redactor.known_values)
