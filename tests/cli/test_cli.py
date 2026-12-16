"""Tests for CLI rendering and subcommands without AWS or a real terminal."""

import argparse
import io
import json
from importlib.util import find_spec
from pathlib import Path

import pytest

import drystone.cli.main as cli_main
from drystone.ai.config import config_path, load_config
from drystone.cli import actions
from drystone.cli.main import main
from drystone.cli.style import TOKYO_NIGHT, color_enabled, gradient
from drystone.core.errors import UserError
from drystone.project.store import create_project, load_project
from tests.cli.support import FakeSession
from tests.project.test_project_store import make_project

# --- style ---------------------------------------------------------------------


def _contrast(foreground: str, background: str) -> float:
    def luminance(color: str) -> float:
        rgb = (int(color[index : index + 2], 16) / 255 for index in (1, 3, 5))
        linear = (
            value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4 for value in rgb
        )
        return sum(
            weight * value for weight, value in zip((0.2126, 0.7152, 0.0722), linear, strict=True)
        )

    light, dark = sorted((luminance(foreground), luminance(background)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


def test_shared_palette_has_user_roles_and_readable_comment() -> None:
    palette = TOKYO_NIGHT
    assert (palette.black, palette.bright_black, palette.white) == ("#15161e", "#414868", "#a9b1d6")
    assert (palette.selection, palette.fg, palette.bg) == ("#33467c", "#c0caf5", "#1a1b26")
    assert palette.comment == palette.white
    assert all(
        _contrast(palette.comment, background) >= 4.5 for background in (palette.bg, palette.black)
    )
    assert _contrast("#565f89", palette.bg) < 4.5


def test_gradient_hits_stops_and_clamps() -> None:
    stops = (TOKYO_NIGHT.magenta, TOKYO_NIGHT.blue, TOKYO_NIGHT.cyan)
    assert gradient(stops, 0) == TOKYO_NIGHT.magenta
    assert gradient(stops, 0.5) == TOKYO_NIGHT.blue
    assert gradient(stops, 1) == TOKYO_NIGHT.cyan
    assert gradient(stops, 7) == TOKYO_NIGHT.cyan


def test_color_respects_no_color_and_force_color() -> None:
    tty = io.StringIO()
    tty.isatty = lambda: True  # type: ignore[method-assign]
    assert color_enabled(tty, {})
    assert not color_enabled(tty, {"NO_COLOR": "1"})
    assert not color_enabled(io.StringIO(), {})
    assert color_enabled(io.StringIO(), {"FORCE_COLOR": "1"})


# --- actions -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [("eu-west-1", ("eu-west-1",)), ("eu-west-1, us-east-1 eu-west-1", ("eu-west-1", "us-east-1"))],
)
def test_parse_regions(text: str, expected: tuple[str, ...]) -> None:
    assert actions.parse_regions(text) == expected


@pytest.mark.parametrize("text", ["", " , ", "europe", "eu-west-1,global"])
def test_parse_regions_rejects_invalid_input(text: str) -> None:
    with pytest.raises(ValueError):
        actions.parse_regions(text)


def test_validate_regions_available_rejects_realistic_typos() -> None:
    with pytest.raises(ValueError, match="unknown AWS region: eu-east-1"):
        actions.validate_regions_available(("eu-east-1",), FakeSession(), "aws")


def test_unknown_region_message_hints_at_an_outdated_boto3() -> None:
    with pytest.raises(ValueError, match="update boto3"):
        actions.validate_regions_available(("eu-east-1",), FakeSession(), "aws")


def test_resolve_identity_reads_partition_from_the_arn() -> None:
    identity = actions.resolve_identity(FakeSession())
    assert identity == actions.Identity(
        "123456789012", "arn:aws:iam::123456789012:user/auditor", "aws"
    )


# --- subcommands -----------------------------------------------------------------


def test_cli_exposes_only_supported_subcommands() -> None:
    parser = cli_main.build_parser()
    subparsers = next(
        action for action in parser._actions if isinstance(action, argparse._SubParsersAction)
    )
    assert set(subparsers.choices) == {
        "verify",
        "logs",
        "ai",
        "mcp",
        "audit",
        "project",
        "hook",
        "capture",
        "snapshot",
        "framework",
    }


def test_retired_interfaces_are_not_importable() -> None:
    retired = (
        "drystone.ai.agent",
        "drystone.ai.agent_prompt",
        "drystone.ai.agent_protocol",
        "drystone.ai.thread",
        "drystone.cli.banner",
        "drystone.cli.keys",
        "drystone.cli.menu",
        "drystone.cli.project_create",
        "drystone.cli.project_forms",
        "drystone.cli.project_open",
        "drystone.cli.project_prompts",
        "drystone.tui",
    )
    assert [name for name in retired if find_spec(name) is not None] == []


MISSING_HASHES_WARNING = "no integrity guarantee: snapshot has no hashes.json\n"


def run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, out=out, err=err, session_factory=FakeSession)
    return code, out.getvalue(), err.getvalue()


def test_missing_snapshot_verification_reports_failure(tmp_path: Path) -> None:
    code, out, err = run_cli(["verify", str(tmp_path / "missing")])
    assert code == 1
    assert err == ""
    assert "FAIL" in out


def _runlog_events(tmp_path: Path) -> list[dict[str, object]]:
    log_file = next((tmp_path / "drystone" / "logs").glob("*.jsonl"))
    return [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]


def test_cli_writes_run_start_run_end_and_exception_events(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))

    def fail_backend(*_args):
        raise UserError("synthetic backend failure")

    monkeypatch.setattr(cli_main, "get_backend", fail_backend)
    code, _, err = run_cli(["ai", "status"])

    assert code == 1
    assert err.startswith("drystone: error: synthetic backend failure")
    events = _runlog_events(tmp_path)
    assert [event["event"] for event in events] == ["run_start", "exception", "run_end"]
    assert events[0]["command"] == "ai"
    assert events[-1]["exit_code"] == 1


def test_non_utf8_argv_is_logged_without_crashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))

    code, _, err = run_cli(["verify", "snap\udcff"])

    assert code == 1
    assert err == ""
    log_file = next((tmp_path / "drystone" / "logs").glob("*.jsonl"))
    text = log_file.read_text(encoding="utf-8")
    assert "run_start" in text
    assert "run_end" in text
    assert "\\udcff" in text


def test_logs_path_subcommand_prints_log_directory_and_latest_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    run_cli(["ai", "status"])

    code, out, err = run_cli(["logs", "path"])

    assert code == 0
    assert err == ""
    assert str(tmp_path / "drystone" / "logs") in out
    latest_line = next(line for line in out.splitlines() if line.startswith("Latest: "))
    assert latest_line.endswith(".jsonl")


def test_runlog_open_failure_does_not_break_main(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken_open(*_args, **_kwargs):
        raise OSError("read-only state dir")

    monkeypatch.setattr("drystone.core.runlog.os.open", broken_open)

    code, out, err = run_cli(["ai", "status"])

    assert code == 0
    assert err == ""
    assert "Backend: " in out


def test_ai_status_subcommand_reports_default_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setattr(
        "drystone.ai.backends.ClaudeCodeBackend.available", lambda self: (False, "missing")
    )

    code, out, err = run_cli(["ai", "status"])

    assert code == 0
    assert err == ""
    assert "Backend: claude-code" in out
    assert "Available: no" in out
    assert "Style: teaching" in out
    assert "missing" in out


def test_ai_configure_subcommand_saves_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))

    code, out, err = run_cli(
        ["ai", "configure", "--backend", "anthropic-api", "--model", "claude-test"]
    )

    assert code == 0
    assert err == ""
    assert "Saved AI configuration" in out
    assert config_path().is_file()
    assert load_config().backend == "anthropic-api"
    assert load_config().model == "claude-test"
    assert load_config().style == "teaching"


def test_ai_configure_language_override_and_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    code, _out, err = run_cli(
        ["ai", "configure", "--backend", "claude-code", "--language", "es", "--style", "auditor"]
    )
    assert code == 0 and err == ""
    assert load_config().language == "es"
    assert load_config().style == "auditor"

    code, _out, err = run_cli(["ai", "configure", "--backend", "anthropic-api"])
    assert code == 0 and err == ""
    assert load_config().language == "es"
    assert load_config().style == "auditor"


@pytest.mark.parametrize(("previous", "language"), [("en", "es"), ("es", "en")])
def test_project_language_sets_only_the_language_without_opening_an_audit(
    monkeypatch, previous, language
):
    project = make_project(language=previous, active_phase="phase-1", active_item="1.2")
    directory = create_project(project)

    def refuse_launch(*args, **kwargs):
        pytest.fail("changing project language must not launch an audit")

    monkeypatch.setattr("drystone.mcp.launcher.launch_audit", refuse_launch)
    code, out, err = run_cli(["project", "language", project.slug, language])

    assert code == 0 and err == ""
    assert f"Project '{project.slug}' language set to {language}" in out
    assert load_project(project.slug).model_dump() == project.model_dump() | {"language": language}
    assert {path.name for path in directory.iterdir()} == {"project.json", "context.json"}


def test_project_language_rejects_an_invalid_code_without_changing_metadata(capsys):
    project = make_project(language="es")
    path = create_project(project) / "project.json"
    before = path.read_bytes()

    with pytest.raises(SystemExit) as exc:
        run_cli(["project", "language", project.slug, "fr"])

    assert exc.value.code == 2
    message = capsys.readouterr().err
    assert "argument language: invalid choice: 'fr'" in message
    assert "{en,es}" in message
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    ("argv", "expected_exit_code"),
    [(["--help"], 0), (["--version"], 0), (["--bogus"], 2)],
)
def test_argparse_system_exit_writes_run_end(
    argv: list[str], expected_exit_code: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))

    with pytest.raises(SystemExit) as exit_info:
        main(argv, out=io.StringIO(), err=io.StringIO(), session_factory=FakeSession)

    assert exit_info.value.code == expected_exit_code
    events = _runlog_events(tmp_path)
    assert [event["event"] for event in events] == ["run_start", "run_end"]
    assert events[-1]["exit_code"] == expected_exit_code


def test_version_flag_prints_the_installed_version(capsys: pytest.CaptureFixture[str]) -> None:
    """`drystone --version` is the single source of truth: installed metadata."""
    import importlib.metadata
    import tomllib

    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])

    assert exit_info.value.code == 0
    assert capsys.readouterr().out == f"drystone {importlib.metadata.version('drystone')}\n"
    # The version comes from pyproject, not from a constant inside the package.
    pyproject = tomllib.loads(
        (Path(__file__).resolve().parents[2] / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert importlib.metadata.version("drystone") == pyproject["project"]["version"]


def test_no_arguments_print_audit_help(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr("sys.stdin", io.StringIO(""))

    code, out, err = run_cli([])

    assert code == 0
    assert err == ""
    assert out.startswith("usage: drystone ")
    assert "drystone audit <project>" in out
    assert "drystone audit --new <name>" in out
    assert "New project" not in out


def _terminal_line(chunks: list[str]) -> str:
    """Final visible text of one terminal line after carriage-return overwrites."""
    visible = ""
    for chunk in chunks:
        for part in chunk.split("\r")[1:]:
            text = part.rstrip("\n")
            visible = text + visible[len(text) :]
    return visible


def test_progress_line_leaves_no_stale_characters_from_longer_lines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from drystone.cli.actions import make_progress_printer
    from drystone.collect import CollectionProgress

    monkeypatch.setenv("COLUMNS", "100")
    out = io.StringIO()
    render = make_progress_printer(out)
    chunks: list[str] = []
    for item in (
        CollectionProgress(1, 3, "cloudtrail", "ap-southeast-2"),
        CollectionProgress(2, 3, "iam", "global"),
        CollectionProgress(3, 3, "iam", "global"),
    ):
        before = len(out.getvalue())
        render(item)
        chunks.append(out.getvalue()[before:])
    final = _terminal_line(chunks)
    assert "ap-southeast-2" not in final
    assert final.rstrip().endswith("Snapshot · global")
    assert "100%" in final


def test_progress_printer_renders_the_zero_state_without_a_label_or_eta(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from drystone.cli.actions import make_progress_printer
    from drystone.collect import CollectionProgress

    monkeypatch.setenv("COLUMNS", "100")
    out = io.StringIO()
    make_progress_printer(out)(CollectionProgress(0, 6, "", ""))
    line = _terminal_line([out.getvalue()])
    assert "0/6" in line and "  0%" in line
    assert "ETA" not in line
    assert not line.rstrip().endswith("/")


def test_progress_printer_uses_readable_inventory_and_snapshot_labels() -> None:
    from drystone.cli.actions import make_progress_printer
    from drystone.collect import CollectionProgress

    out = io.StringIO()
    render = make_progress_printer(out)
    render(CollectionProgress(1, 2, "ec2", "global"))
    render(CollectionProgress(2, 2, "demo", "eu-central-1"))
    output = out.getvalue()
    assert "Listing enabled regions" in output
    assert "Snapshot · eu-central-1" in output


def test_progress_printer_survives_a_closed_output_stream() -> None:
    from drystone.cli.actions import make_progress_printer
    from drystone.collect import CollectionProgress

    class ClosedStream(io.StringIO):
        def write(self, text: str) -> int:
            raise BrokenPipeError

    render = make_progress_printer(ClosedStream())
    render(CollectionProgress(1, 3, "iam", "global"))
