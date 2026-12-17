"""Help text lists the basic project and evidence transfer commands."""

import argparse

import pytest

import drystone.cli.main as cli_main


def _subparser(*path: str) -> argparse.ArgumentParser:
    parser = cli_main.build_parser()
    for name in path:
        action = next(
            action for action in parser._actions if isinstance(action, argparse._SubParsersAction)
        )
        parser = action.choices[name]
    return parser


def test_top_level_help_lists_the_basic_commands() -> None:
    text = cli_main.build_parser().format_help()

    for example in (
        "drystone audit --new <name>",
        "drystone audit <project>",
        "drystone project list",
        "drystone project delete <name>",
        "drystone snapshot export <project>",
        "drystone snapshot import <file.tar.gpg> --new <name>",
        "drystone snapshot import <file.tar.gpg> <project>",
    ):
        assert example in text
    assert "gpg" in text
    assert "Only the\nevidence travels" in text


def test_help_lists_the_restart_command() -> None:
    parser = cli_main.build_parser()

    assert "drystone project restart <project>" in parser.format_help()
    assert "restart" in _subparser("project").format_help()


def test_help_lists_the_framework_setting_command() -> None:
    parser = cli_main.build_parser()

    assert "drystone project framework <project> <framework>" in parser.format_help()
    assert "framework" in _subparser("project").format_help()


@pytest.mark.parametrize(
    ("path", "arguments"),
    [
        (("snapshot", "export"), ("project", "--snapshot", "--output")),
        (("snapshot", "import"), ("file", "project", "--new")),
    ],
)
def test_snapshot_subcommand_help_describes_each_argument(
    path: tuple[str, ...], arguments: tuple[str, ...], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        cli_main.build_parser().parse_args([*path, "-h"])

    assert exit_info.value.code == 0
    text = capsys.readouterr().out
    for argument in arguments:
        assert argument in text
    undocumented = [
        action.dest
        for action in _subparser(*path)._actions
        if action.dest != "help" and not action.help
    ]
    assert undocumented == []
