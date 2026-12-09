"""GitHub issue creation for crash reports."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import TextIO

REPO = "billycuesta/drystone-aws"


def open_issue(*, title: str, report_path: Path, out: TextIO) -> bool:
    gh = shutil.which("gh")
    if not gh:
        _local(report_path, out)
        return False
    try:
        repo_view = subprocess.run(
            [gh, "repo", "view", REPO],
            capture_output=True,
            text=True,
            shell=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        _local(report_path, out)
        return False
    if repo_view.returncode != 0:
        _local(report_path, out)
        return False
    argv = [
        gh,
        "issue",
        "create",
        "--repo",
        REPO,
        "--title",
        title,
        "--body-file",
        str(report_path),
        "--label",
        "crash-report",
    ]
    try:
        created = subprocess.run(argv, capture_output=True, text=True, shell=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        _local(report_path, out)
        return False
    if created.returncode == 0:
        print("GitHub crash issue opened.", file=out)
        return True
    if "label" in (created.stderr or "").lower():
        try:
            retry = subprocess.run(
                argv[:-2], capture_output=True, text=True, shell=False, timeout=60
            )
        except (OSError, subprocess.TimeoutExpired):
            _local(report_path, out)
            return False
        if retry.returncode == 0:
            print("GitHub crash issue opened without missing label.", file=out)
            return True
    _local(report_path, out)
    return False


def _local(report_path: Path, out: TextIO) -> None:
    print(f"Crash report saved in {report_path}; send this file to the maintainer.", file=out)
