import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_adapted_controls.py"
SOURCE = "the entity keeps every inbound and outbound rule under documented change control always"


@pytest.fixture
def gate():
    spec = importlib.util.spec_from_file_location("check_adapted_controls", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def reference(tmp_path, text, **extra):
    path = tmp_path / "phase-1.json"
    control = {"id": "1.2.1", "text": text, **extra}
    path.write_text(json.dumps({"framework": "x", "version": "1", "controls": [control]}))
    return path


def run(gate, tmp_path, *files):
    source = tmp_path / "source.txt"
    source.write_text(SOURCE)
    return gate.main(["--source", str(source), *map(str, files)])


def test_eight_copied_words_fail(gate, tmp_path, capsys):
    copy = "every inbound and outbound rule under documented change"
    path = reference(tmp_path, f"Check that {copy}.")
    assert run(gate, tmp_path, path) == 1
    assert ".controls[0].text" in capsys.readouterr().out


def test_seven_copied_words_pass(gate, tmp_path):
    copy = "every inbound and outbound rule under documented"
    path = reference(tmp_path, f"Check that {copy} review.")
    assert run(gate, tmp_path, path) == 0


def test_copies_are_found_in_nested_fields_and_markdown(gate, tmp_path):
    path = reference(tmp_path, "Own words.", testing_procedures=[SOURCE.upper()])
    readme = tmp_path / "README.md"
    readme.write_text(f"> {SOURCE}")
    assert run(gate, tmp_path, path) == 1
    assert run(gate, tmp_path, readme) == 1


def test_ids_and_review_focus_are_not_checked(gate, tmp_path):
    path = reference(tmp_path, "Own words.", review_focus={"evidence": [SOURCE]})
    assert run(gate, tmp_path, path) == 0


def test_missing_framework_text_refuses(gate, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("DRYSTONE_FRAMEWORK_TEXT", raising=False)
    assert gate.main([str(reference(tmp_path, "Own words."))]) == 2
    assert "framework text missing" in capsys.readouterr().out


def test_without_files_it_checks_the_shipped_frameworks(gate):
    if not (gate.ROOT / "frameworks").is_dir():
        pytest.skip("release tree ships without adapted framework controls")
    files = gate.default_files()
    assert files and all(path.is_relative_to(gate.ROOT / "frameworks") for path in files)
