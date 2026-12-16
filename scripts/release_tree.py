"""Build the public release tree of a commit and run the release gate.

ADR 0001: a release is the tree of a reviewed commit, published as one fresh commit.
This script exports that tree with `git archive`, removes private working documents,
and runs the gate on the exported tree only:

- gitleaks over the whole tree (redacted output, never secret values);
- scripts/check_adapted_controls.py (ADR 0003) with the auditor's local framework text;
- `uv lock --check`, so the published lock matches pyproject.toml;
- a mention check: no text file may name an excluded path.

Usage: python scripts/release_tree.py <commit> <out_dir> [--framework-text PATH]
Exit codes: 0 clean, 1 findings, 2 missing tool or input.
"""

import argparse
import io
import os
import shutil
import subprocess
import sys
import tarfile
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Private working documents never leave the private repository.
EXCLUDED_PATHS = ("PLAN.md", "docs/plans", "audit")
EXCLUDED_GLOBS = (
    "docs/diagrams/*.browser-check.json",
    "docs/diagrams/*.delivery.json",
    "docs/diagrams/*.finalize.json",
    "docs/diagrams/*.finalize-summary.json",
)
# Published files must not point to unpublished ones.
MENTIONS = ("PLAN.md", "docs/plans/", "audit/iam")
# The gate's own sources name the excluded paths by design.
GATE_SOURCES = frozenset({"scripts/release_tree.py", "tests/release/test_release_tree.py"})

OK, FINDINGS, MISSING = 0, 1, 2
FRAMEWORK_ENV = "DRYSTONE_FRAMEWORK_TEXT"


class ToolError(Exception):
    """A tool or input problem, reported with exit code 2."""


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True)


def export(repo: Path, commit: str, out: Path) -> None:
    archive = git(repo, "archive", "--format=tar", commit)
    if archive.returncode != 0:
        raise ToolError(f"git archive failed for {commit!r}")
    with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
        tar.extractall(out, filter="data")


def remove_excluded(out: Path) -> None:
    targets = [out / name for name in EXCLUDED_PATHS]
    targets += [path for pattern in EXCLUDED_GLOBS for path in out.glob(pattern)]
    for target in targets:
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        elif target.exists() or target.is_symlink():
            target.unlink()


def leftover_excluded(out: Path) -> list[str]:
    present = [
        name for name in EXCLUDED_PATHS if (out / name).exists() or (out / name).is_symlink()
    ]
    present += [
        path.relative_to(out).as_posix() for pattern in EXCLUDED_GLOBS for path in out.glob(pattern)
    ]
    return [f"excluded path still present: {name}" for name in present]


def lines(*chunks: str) -> list[str]:
    return [line for chunk in chunks for line in chunk.splitlines() if line.strip()]


def run_gitleaks(out: Path) -> list[str]:
    result = subprocess.run(
        ["gitleaks", "dir", str(out), "--redact", "--no-banner"], capture_output=True, text=True
    )
    if result.returncode == 0:
        return []
    if result.returncode != 1:
        raise ToolError(f"gitleaks failed with exit code {result.returncode}")
    return lines(result.stdout, result.stderr)


def run_adapted_controls(out: Path, framework: Path) -> list[str]:
    script = out / "scripts" / "check_adapted_controls.py"
    if not script.is_file():
        raise ToolError("scripts/check_adapted_controls.py is missing from the exported tree")
    result = subprocess.run(
        [sys.executable, str(script), "--source", str(framework)],
        cwd=out,
        capture_output=True,
        text=True,
    )
    if result.returncode == 0:
        return []
    if result.returncode != 1:
        raise ToolError(
            f"check_adapted_controls exited {result.returncode}: {result.stdout.strip()}"
        )
    return lines(result.stdout)


def run_uv_lock(out: Path) -> list[str]:
    result = subprocess.run(["uv", "lock", "--check"], cwd=out, capture_output=True, text=True)
    if result.returncode == 0:
        return []
    return ["uv.lock does not match pyproject.toml", *lines(result.stdout, result.stderr)]


def mention_findings(out: Path) -> list[str]:
    findings = []
    for path in sorted(out.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(out).as_posix()
        data = path.read_bytes()
        if rel in GATE_SOURCES or b"\0" in data:
            continue
        text = data.decode("utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), 1):
            findings += [
                f"{rel}:{number} mentions excluded path {m}" for m in MENTIONS if m in line
            ]
    return findings


def release(repo: Path, commit: str, out: Path, framework: Path | None) -> int:
    if framework is None or not framework.is_file():
        print(f"framework text missing: pass --framework-text or set {FRAMEWORK_ENV}")
        return MISSING
    for tool in ("gitleaks", "uv"):
        if shutil.which(tool) is None:
            print(f"missing tool: {tool} is not installed")
            return MISSING
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        print(f"refusing {out}: out_dir must be new or empty")
        return MISSING
    if git(repo, "rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}").returncode != 0:
        print(f"bad commit: {commit!r}")
        return MISSING

    out.mkdir(parents=True, exist_ok=True)
    export(repo, commit, out)
    remove_excluded(out)
    checks: list[tuple[str, Callable[[], list[str]]]] = [
        ("exclusions", lambda: leftover_excluded(out)),
        ("gitleaks", lambda: run_gitleaks(out)),
        ("adapted controls", lambda: run_adapted_controls(out, framework)),
        ("uv lock --check", lambda: run_uv_lock(out)),
        ("excluded mentions", lambda: mention_findings(out)),
    ]
    failed = False
    for name, check in checks:
        findings = check()
        print(f"{'FAIL' if findings else 'PASS'} {name}")
        for finding in findings:
            print(f"  {finding}")
        failed = failed or bool(findings)
    return FINDINGS if failed else OK


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("commit")
    parser.add_argument("out_dir", type=Path)
    parser.add_argument("--framework-text", type=Path, default=None)
    args = parser.parse_args(argv)
    framework = args.framework_text or (
        Path(os.environ[FRAMEWORK_ENV]) if os.environ.get(FRAMEWORK_ENV) else None
    )
    try:
        return release(ROOT, args.commit, args.out_dir, framework)
    except ToolError as error:
        print(f"error: {error}")
        return MISSING


if __name__ == "__main__":
    sys.exit(main())
