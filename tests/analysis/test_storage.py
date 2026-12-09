"""Read-only analysis contract and safe history persistence."""

from dataclasses import fields
from pathlib import Path

import pytest

from drystone.analysis import (
    AnalysisDocument,
    AnalysisSection,
    AnalysisVersion,
    read_analysis,
    read_analysis_version,
    write_analysis_document,
)


def test_empty_document_and_exact_contract(tmp_path: Path) -> None:
    assert read_analysis(tmp_path, "phase-1") is None
    assert [f.name for f in fields(AnalysisSection)] == [
        "item_id",
        "title",
        "stale",
        "stale_reasons",
    ]
    assert [f.name for f in fields(AnalysisVersion)] == ["version_id", "written_at", "item_id"]
    assert [f.name for f in fields(AnalysisDocument)] == [
        "phase_id",
        "markdown",
        "sections",
        "versions",
    ]
    assert all(
        cls.__dataclass_params__.frozen
        for cls in (AnalysisSection, AnalysisVersion, AnalysisDocument)
    )


def test_write_recovers_after_current_replacement_before_index_update(tmp_path, monkeypatch):
    import drystone.analysis as analysis

    first = "# Analysis\n\n## 1.1 Inventory\n\nFirst.\n"
    failed_write = "# Analysis\n\n## 1.1 Inventory\n\nWritten before index failure.\n"
    next_write = "# Analysis\n\n## 1.1 Inventory\n\nRecovered and updated.\n"
    first_version = write_analysis_document(tmp_path, "phase-1", first, item_id="1.1")
    index_path = tmp_path / "analysis" / "history" / "phase-1" / "versions.json"
    write = analysis.atomic_write_text
    failed = False

    def fail_index_after_current(path, text, **kwargs):
        nonlocal failed
        if Path(path) == index_path and not failed:
            failed = True
            raise OSError("simulated version index failure")
        return write(path, text, **kwargs)

    monkeypatch.setattr(analysis, "atomic_write_text", fail_index_after_current)
    with pytest.raises(OSError, match="simulated version index failure"):
        write_analysis_document(tmp_path, "phase-1", failed_write, item_id="1.1")

    partial = read_analysis(tmp_path, "phase-1")
    assert partial is not None
    assert partial.markdown == failed_write
    assert partial.versions == (first_version,)
    monkeypatch.setattr(analysis, "atomic_write_text", write)

    write_analysis_document(tmp_path, "phase-1", next_write, item_id="1.2")
    recovered = read_analysis(tmp_path, "phase-1")
    assert recovered is not None
    assert recovered.markdown == next_write
    assert len(recovered.versions) == 3
    recovered_write = recovered.versions[1]
    assert recovered_write.item_id is None
    assert read_analysis_version(tmp_path, "phase-1", recovered_write.version_id) == failed_write


def test_sections_versions_and_private_history(tmp_path: Path) -> None:
    first = "# Analysis\n\n## 1.1 Inventory\n\nInitial conclusion.\n\n## Findings\n\nNone.\n"
    second = (
        "# Analysis\n\n## 1.1 Inventory\n\nRevised.\n\n```md\n## 1.2 Fake\n```\n\n## Findings\n"
    )
    v1 = write_analysis_document(tmp_path, "phase-1", first, item_id="1.1")
    v2 = write_analysis_document(tmp_path, "phase-1", second, item_id="1.1")
    document = read_analysis(tmp_path, "phase-1")
    assert document is not None
    assert document.markdown == second
    assert document.sections == (
        AnalysisSection("1.1", "1.1 Inventory", False, ()),
        AnalysisSection(None, "Findings", False, ()),
    )
    assert document.versions == (v1, v2)
    assert v1.version_id < v2.version_id
    assert v1.written_at.endswith("+00:00")
    assert read_analysis_version(tmp_path, "phase-1", v1.version_id) == first
    assert read_analysis_version(tmp_path, "phase-1", v2.version_id) == second
    assert (tmp_path / "analysis").stat().st_mode & 0o777 == 0o700
    assert (tmp_path / "analysis" / "history" / "phase-1").stat().st_mode & 0o777 == 0o700
    for path in (tmp_path / "analysis").rglob("*"):
        if path.is_file():
            assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "version_id",
    [
        "../x",
        "../../escape",
        "/tmp/x",
        "bad.md",
        "20260101T000000000000Z-zzzzzzzz",
        "20260101T000000000000Z-12345678/../x",
    ],
)
def test_version_id_rejects_traversal(tmp_path: Path, version_id: str) -> None:
    with pytest.raises(ValueError, match="version"):
        read_analysis_version(tmp_path, "phase-1", version_id)


@pytest.mark.parametrize("phase_id", ["../x", "phase-1/../../x", "phase-99"])
def test_phase_id_rejects_unsafe_or_unknown(tmp_path: Path, phase_id: str) -> None:
    with pytest.raises(ValueError, match="phase"):
        read_analysis(tmp_path, phase_id)
