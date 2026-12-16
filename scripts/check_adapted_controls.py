"""Release gate: adapted controls share no run of eight or more words with the framework text.

ADR 0003. The framework text is the auditor's own local copy (for PCI DSS, a plain-text
export of the official PDF); it never enters the repository. Pass it with --source or the
DRYSTONE_FRAMEWORK_TEXT environment variable.

Usage: python scripts/check_adapted_controls.py --source pci.txt [files...]
Without files, it checks every JSON and README under frameworks/.
Exit codes: 0 clean, 1 copied passages found, 2 framework text missing.
"""

import argparse
import json
import os
import re
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path

RUN = 8
SKIPPED_KEYS = frozenset({"review_focus", "id", "framework", "version"})
ROOT = Path(__file__).resolve().parent.parent


def words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def runs(text: str) -> set[str]:
    ws = words(text)
    return {" ".join(ws[i : i + RUN]) for i in range(len(ws) - RUN + 1)}


def strings(node, path: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(node, str):
        yield path, node
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from strings(value, f"{path}[{index}]")
    elif isinstance(node, dict):
        for key, value in node.items():
            if key not in SKIPPED_KEYS:
                yield from strings(value, f"{path}.{key}")


def copied(path: Path, source: set[str]) -> list[tuple[str, str]]:
    """Each location in the file that shares a run with the source, with one shared run."""
    text = path.read_text(encoding="utf-8")
    items = strings(json.loads(text)) if path.suffix == ".json" else [("", text)]
    hits = []
    for where, value in items:
        shared = runs(value) & source
        if shared:
            hits.append((where, min(shared)))
    return hits


def default_files() -> list[Path]:
    base = ROOT / "frameworks"
    return sorted([*base.glob("*/*.json"), *base.glob("*/README.md")])


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", default=os.environ.get("DRYSTONE_FRAMEWORK_TEXT"))
    parser.add_argument("files", nargs="*", type=Path)
    args = parser.parse_args(None if argv is None else list(argv))
    if not args.source or not Path(args.source).is_file():
        print("framework text missing: pass --source or set DRYSTONE_FRAMEWORK_TEXT")
        return 2
    source = runs(Path(args.source).read_text(encoding="utf-8", errors="replace"))
    files = args.files or default_files()
    if not files:
        print("no adapted controls found under frameworks/")
        return 2
    failed = False
    for path in files:
        hits = copied(path, source)
        print(f"{path}: {'OK' if not hits else f'{len(hits)} copied passages, e.g. {hits[:3]}'}")
        failed = failed or bool(hits)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
