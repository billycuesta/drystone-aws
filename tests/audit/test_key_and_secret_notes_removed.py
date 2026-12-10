"""The old key and secrets manager audit notes are folded into phase 7 and gone."""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NOTES = [
    f"audit/{name}.md"
    for name in ("kms", "kms-catalog", "secretsmanager", "secretsmanager-catalog")
]


def test_notes_are_deleted():
    assert [n for n in NOTES if (ROOT / n).exists()] == []


def test_no_tracked_file_refers_to_the_notes():
    tracked = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    needles = [Path(n).name for n in NOTES]
    offenders = []
    for rel in tracked:
        path = ROOT / rel
        if rel == "tests/audit/test_key_and_secret_notes_removed.py" or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if any(needle in text for needle in needles):
            offenders.append(rel)
    assert offenders == []
