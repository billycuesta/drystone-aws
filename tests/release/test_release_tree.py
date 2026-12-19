import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "release_tree.py"
GATE = SCRIPT.parent / "check_adapted_controls.py"
SOURCE = "the entity keeps every inbound and outbound rule under documented change control always"
OWN = "Each rule is reviewed by the security team before every release."
REAL_RUN = subprocess.run


@pytest.fixture
def release():
    spec = importlib.util.spec_from_file_location("release_tree", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def commit_files(repo: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    REAL_RUN(["git", "-C", str(repo), "add", "-A"], check=True)
    REAL_RUN(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "change",
        ],
        check=True,
    )


@pytest.fixture
def repo(tmp_path, release, monkeypatch):
    path = tmp_path / "repo"
    path.mkdir()
    REAL_RUN(["git", "-C", str(path), "init", "-q"], check=True)
    commit_files(
        path,
        {
            "scripts/check_adapted_controls.py": GATE.read_text(encoding="utf-8"),
            "frameworks/pci/README.md": OWN,
            "pyproject.toml": "[project]\nname = 'demo'\n",
            "uv.lock": "version = 1\n",
            "src/app.py": "print('hello')\n",
            "docs/diagrams/chart.html": "<svg></svg>\n",
            "docs/diagrams/chart.finalize.json": "{}\n",
            "PLAN.md": "private plan\n",
            "docs/plans/spike.md": "private spike\n",
            "audit/iam.md": "private audit\n",
        },
    )
    monkeypatch.setattr(release, "ROOT", path)
    return path


@pytest.fixture
def tools(release, monkeypatch):
    """Stub gitleaks and uv; everything else runs for real."""
    state = {"gitleaks": (0, ""), "uv": (0, "")}

    def fake_run(cmd, *args, **kwargs):
        if cmd[0] in state:
            code, text = state[cmd[0]]
            return subprocess.CompletedProcess(cmd, code, stdout=text, stderr="")
        return REAL_RUN(cmd, *args, **kwargs)

    monkeypatch.setattr(release.subprocess, "run", fake_run)
    monkeypatch.setattr(release.shutil, "which", lambda name: f"/stub/{name}")
    return state


@pytest.fixture
def framework(tmp_path):
    path = tmp_path / "framework.txt"
    path.write_text(SOURCE + "\n", encoding="utf-8")
    return path


def gate(release, repo_commit, out, framework, *extra):
    return release.main([repo_commit, str(out), "--framework-text", str(framework), *extra])


def test_clean_tree_passes_and_exclusions_are_applied(
    release, repo, tools, framework, tmp_path, capsys
):
    out = tmp_path / "release"
    assert gate(release, "HEAD", out, framework) == 0
    assert (out / "src" / "app.py").is_file()
    assert (out / "docs" / "diagrams" / "chart.html").is_file()
    for name in ("PLAN.md", "docs/plans", "audit", "docs/diagrams/chart.finalize.json"):
        assert not (out / name).exists(), name
    assert not (out / "frameworks").exists()
    assert "PASS gitleaks" in capsys.readouterr().out


def test_framework_step_runs_only_selected_files_after_exclusion(
    release, repo, tools, framework, tmp_path, capsys
):
    commit_files(
        repo,
        {
            "tests/test_dependent.py": (
                "from pathlib import Path\n\n"
                "def test_public_tree():\n"
                "    assert Path.cwd() == Path(__file__).resolve().parents[1]\n"
                "    assert not Path('frameworks').exists()\n"
            ),
            "tests/test_unrelated.py": "def test_not_selected():\n    assert False\n",
        },
    )
    assert gate(release, "HEAD", tmp_path / "out", framework) == 0
    assert "PASS framework tests" in capsys.readouterr().out


@pytest.mark.parametrize("reference", ["frameworks/", "FRAMEWORKS_DIR", "bundled_reference"])
def test_framework_step_reports_failing_test_id(
    release, repo, tools, framework, tmp_path, capsys, reference
):
    commit_files(
        repo,
        {"tests/test_dependent.py": f"# {reference}\ndef test_regression():\n    assert False\n"},
    )
    assert gate(release, "HEAD", tmp_path / "out", framework) == 1
    output = capsys.readouterr().out
    assert "FAIL framework tests" in output
    assert "FAILED tests/test_dependent.py::test_regression" in output


def test_non_empty_out_dir_is_refused(release, repo, tools, framework, tmp_path):
    out = tmp_path / "release"
    out.mkdir()
    (out / "keep.txt").write_text("mine\n", encoding="utf-8")
    assert gate(release, "HEAD", out, framework) == 2
    assert (out / "keep.txt").read_text(encoding="utf-8") == "mine\n"


def test_gitleaks_finding_gives_one(release, repo, tools, framework, tmp_path, capsys):
    tools["gitleaks"] = (1, "Finding: redacted\n")
    assert gate(release, "HEAD", tmp_path / "out", framework) == 1
    assert "FAIL gitleaks" in capsys.readouterr().out


def test_uv_lock_drift_gives_one(release, repo, tools, framework, tmp_path, capsys):
    tools["uv"] = (1, "")
    assert gate(release, "HEAD", tmp_path / "out", framework) == 1
    assert "FAIL uv lock --check" in capsys.readouterr().out


def test_copied_framework_passage_gives_one(release, repo, tools, framework, tmp_path, capsys):
    commit_files(repo, {"frameworks/pci/README.md": f"> {SOURCE}\n"})
    assert gate(release, "HEAD", tmp_path / "out", framework) == 1
    assert "FAIL adapted controls" in capsys.readouterr().out


def test_mention_of_excluded_path_gives_one(release, repo, tools, framework, tmp_path, capsys):
    excluded = release.MENTIONS[0]
    commit_files(repo, {"docs/guide.md": f"See {excluded} for the internal details.\n"})
    assert gate(release, "HEAD", tmp_path / "out", framework) == 1
    out = capsys.readouterr().out
    assert "FAIL excluded mentions" in out
    assert "docs/guide.md:1" in out


def test_gate_sources_may_name_excluded_paths(release, repo, tools, framework, tmp_path):
    commit_files(repo, {"scripts/release_tree.py": f"EXCLUDED = ('{release.MENTIONS[0]}',)\n"})
    assert gate(release, "HEAD", tmp_path / "out", framework) == 0


@pytest.mark.parametrize("tool", ["gitleaks", "uv"])
def test_missing_tool_gives_two(release, repo, tools, framework, tmp_path, monkeypatch, tool):
    monkeypatch.setattr(release.shutil, "which", lambda name: None if name == tool else "/stub")
    assert gate(release, "HEAD", tmp_path / "out", framework) == 2


def test_missing_framework_text_gives_two(release, repo, tools, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("DRYSTONE_FRAMEWORK_TEXT", raising=False)
    assert release.main(["HEAD", str(tmp_path / "out")]) == 2
    assert "framework text missing" in capsys.readouterr().out


def test_framework_text_comes_from_environment(
    release, repo, tools, framework, tmp_path, monkeypatch
):
    monkeypatch.setenv("DRYSTONE_FRAMEWORK_TEXT", str(framework))
    assert release.main(["HEAD", str(tmp_path / "out")]) == 0


def test_bad_commit_gives_two(release, repo, tools, framework, tmp_path):
    assert gate(release, "no-such-commit", tmp_path / "out", framework) == 2


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_real_gitleaks_passes_a_clean_tree(release, tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "app.py").write_text("print('hello')\n", encoding="utf-8")
    assert release.run_gitleaks(tree) == []
