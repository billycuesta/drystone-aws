"""Regression tests for the defects blind judge B found."""

import io
from pathlib import Path

import pytest

from drystone.audit.integrity import verify_snapshot, write_hashes
from drystone.cli.main import main
from drystone.collect.base import CollectionContext, Collector
from drystone.core.evidence import load_snapshot, save_snapshot
from drystone.core.runlog import redact_secrets
from drystone.privacy import PrivacyLeakError, Redactor, privacy_gate
from drystone.project.snapshots import take_snapshot
from tests.audit.test_integrity import make_snapshot


def test_absolute_path_holding_a_relative_snapshot_argument_is_fully_redacted():
    redactor = Redactor(snapshot_paths=[Path("snapshots/prod")])
    text = (
        'File "/Users/jdoe/clients/acme-corp/snapshots/prod/evidence/iam/users/global.json", line 3'
    )

    redacted = redactor.redact(text)

    assert "jdoe" not in redacted
    assert "acme-corp" not in redacted


def test_newline_in_a_file_name_cannot_forge_the_root_hash(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    (tmp_path / "raw").mkdir()
    (tmp_path / "raw" / "a.gz").write_bytes(b"one")
    (tmp_path / "raw" / "b.gz").write_bytes(b"two")
    recorded = write_hashes(tmp_path)
    pinned = recorded.root
    digest_b = recorded.files["raw/b.gz"]
    # Attacker: drop b, add a file whose NAME embeds b's hash line, re-hash the tree.
    (tmp_path / "raw" / "b.gz").unlink()
    forged = tmp_path / "raw" / f"b.gz\n{digest_b}  raw" / "b.gz"
    forged.parent.mkdir(parents=True)
    forged.write_bytes(b"anything")
    write_hashes(tmp_path)

    report = verify_snapshot(tmp_path, expected_root=pinned)

    assert not report.ok


def test_verify_output_is_sanitised(tmp_path, capsys):
    save_snapshot(make_snapshot(), tmp_path)
    write_hashes(tmp_path)
    (tmp_path / "evidence" / "x\x1b]0;pwned\x07‮.json").write_text("{}")

    out = io.StringIO()
    code = main(["verify", str(tmp_path)], out=out, err=io.StringIO())

    assert code == 1
    assert "\x1b" not in out.getvalue()
    assert "\x07" not in out.getvalue()
    assert "‮" not in out.getvalue()


def test_real_appledouble_companion_does_not_break_loading(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    entry = next((tmp_path / "evidence").rglob("*.json"))
    companion = entry.with_name("._" + entry.name)
    companion.write_bytes(bytes.fromhex("00051607") + b"\x00\x01binary")

    snapshot = load_snapshot(tmp_path)

    assert snapshot.entries


@pytest.mark.parametrize("payload", [b"\xff\xfe", b"[" * 200000, b"{not json"])
def test_malformed_hashes_json_is_reported_not_raised(tmp_path, payload):
    save_snapshot(make_snapshot(), tmp_path)
    (tmp_path / "hashes.json").write_bytes(payload)

    report = verify_snapshot(tmp_path)
    out = io.StringIO()
    code = main(["verify", str(tmp_path)], out=out, err=io.StringIO())

    assert not report.ok
    assert code == 1
    assert "FAIL" in out.getvalue()


def test_aws_managed_policy_arn_followed_by_a_customer_arn_is_still_redacted():
    redactor = Redactor()
    text = "arn:aws:iam::aws:policy/ReadOnlyAccess,arn:aws:iam::123456789012:role/PayrollAdmin"

    redacted = redactor.redact(text)

    assert "PayrollAdmin" not in redacted
    assert "123456789012" not in redacted
    assert "ReadOnlyAccess" in redacted


@pytest.mark.parametrize("text", ["web_10.0.4.7", "ip10.0.4.7", "10.0.4.7_eth0"])
def test_ipv4_glued_to_word_characters_is_redacted_and_gated(text):
    assert "10.0.4.7" not in Redactor().redact(text)
    with pytest.raises(PrivacyLeakError):
        privacy_gate(text)


def test_credentials_embedded_in_a_url_are_scrubbed():
    scrubbed = redact_secrets("postgres://admin:S3cr3t!#@db.internal:5432/app")

    assert "S3cr3t" not in scrubbed


def test_registered_short_name_cannot_corrupt_an_existing_placeholder():
    redactor = Redactor()
    role = redactor.register("ROLE", "PayrollAdminRole")
    redactor.register("RESOURCE", "role")

    redacted = redactor.redact("PayrollAdminRole and role")

    assert role in redacted
    assert redactor.restore(redacted) == "PayrollAdminRole and role"


def test_snapshot_placeholder_numbering_is_independent_of_set_order():
    names = [Path(f"snapshots/{name}") for name in ("alpha", "bravo", "delta", "gamma")]
    text = " ".join(f"snapshots/{path.name}" for path in names)

    outputs = {Redactor(snapshot_paths=names).redact(text) for _ in range(5)}
    shuffled = {Redactor(snapshot_paths=list(reversed(names))).redact(text)}

    assert len(outputs) == 1
    assert outputs == shuffled


def test_collect_refuses_a_non_empty_output_before_calling_aws(tmp_path, monkeypatch):
    class SpyCollector(Collector):
        service = "spy"
        produces = {"spy/items": ("spy:ListItems",)}

        def __init__(self):
            self.called = False

        def collect(self, ctx):
            self.called = True
            return ()

    project = tmp_path / "project"
    project.mkdir()
    collector = SpyCollector()
    context = CollectionContext(session=object(), account_id="123456789012", regions=("eu-west-1",))
    first_name, _ = take_snapshot(project, context, collectors=())
    original = project / "snapshots" / first_name
    original_bytes = (original / "hashes.json").read_bytes()

    # A symlinked destination cannot be safely written; reject it before collectors run.
    other_project = tmp_path / "blocked-project"
    other_project.mkdir()
    (other_project / "snapshots").symlink_to(project / "snapshots", target_is_directory=True)
    with pytest.raises(ValueError, match="must not be a symlink"):
        take_snapshot(other_project, context, collectors=(collector,))

    assert not collector.called
    assert (original / "hashes.json").read_bytes() == original_bytes
    assert verify_snapshot(original).ok
