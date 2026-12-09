"""Output files inside a snapshot must never be written through a symlink."""

from pathlib import Path

from drystone.audit.integrity import write_hashes
from drystone.core.evidence import save_snapshot
from drystone.core.files import atomic_write_text
from tests.audit.test_integrity import make_snapshot


def _plant(link: Path, outside: Path) -> None:
    outside.write_text("precious", encoding="utf-8")
    link.symlink_to(outside)


def test_atomic_write_replaces_a_symlink_instead_of_following_it(tmp_path):
    outside = tmp_path / "outside.txt"
    link = tmp_path / "out.json"
    _plant(link, outside)

    atomic_write_text(link, "new content\n")

    assert outside.read_text(encoding="utf-8") == "precious"
    assert not link.is_symlink()
    assert link.read_text(encoding="utf-8") == "new content\n"


def test_atomic_write_honors_explicit_mode(tmp_path):
    target = tmp_path / "private.txt"
    atomic_write_text(target, "private", mode=0o600)
    assert target.stat().st_mode & 0o777 == 0o600


def test_atomic_write_creates_parent_and_leaves_no_temp_files(tmp_path):
    target = tmp_path / "a" / "b" / "file.txt"

    atomic_write_text(target, "x")

    assert target.read_text(encoding="utf-8") == "x"
    assert [p.name for p in target.parent.iterdir()] == ["file.txt"]


def test_snapshot_hashes_output_does_not_follow_planted_symlink(tmp_path):
    snapshot_dir = tmp_path / "snap"
    save_snapshot(make_snapshot(), snapshot_dir)
    outside = tmp_path / "outside.txt"
    _plant(snapshot_dir / "hashes.json", outside)

    write_hashes(snapshot_dir)

    assert outside.read_text(encoding="utf-8") == "precious"
    assert not (snapshot_dir / "hashes.json").is_symlink()
