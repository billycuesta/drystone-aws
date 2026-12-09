"""Measure Claude Code usage for sequential questions on a saved audit project."""

from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable
from pathlib import Path

from drystone.core.files import atomic_write_text
from drystone.mcp.launcher import build_launch
from drystone.mcp.scribe.archive import TURNS
from drystone.mcp.scribe.refusals import STATE
from drystone.mcp.scribe.storage import open_store, read_rows
from drystone.project.store import ProjectError

_TOKEN_FIELDS = (
    "input_tokens",
    "cache_creation_input_tokens",
    "cache_read_input_tokens",
    "output_tokens",
)
_MODEL_TOKEN_FIELDS = {
    "input_tokens": "inputTokens",
    "cache_creation_input_tokens": "cacheCreationInputTokens",
    "cache_read_input_tokens": "cacheReadInputTokens",
    "output_tokens": "outputTokens",
}
_DENIED_TOOLS = ",".join(
    [
        "WebSearch",
        "WebFetch",
        "mcp__drystone__aws_run",
        "mcp__drystone__snapshot_inventory",
        "mcp__drystone__snapshot_full",
        "mcp__drystone__snapshot_retry",
    ]
)


class BenchmarkError(RuntimeError):
    """The run could not be measured reliably."""


def _sum_usage(rows: Iterable[dict]) -> dict[str, int | None]:
    """Propagate unknowns field by field; only an empty set of calls sums to zero."""
    totals: dict[str, int | None] = dict.fromkeys(_TOKEN_FIELDS, 0)
    for row in rows:
        for field in _TOKEN_FIELDS:
            count, total = row.get(field), totals[field]
            totals[field] = (
                total + count if total is not None and type(count) is int and count >= 0 else None
            )
    return totals


def _source_rows(index: int, source: str, calls: Iterable[dict]) -> list[dict]:
    by_model: dict[str | None, list[dict]] = {}
    for call in calls:
        name = call.get("model")
        model = name if isinstance(name, str) and name else None
        by_model.setdefault(model, []).append(call)
    if not by_model:
        by_model[None] = [] if source == "scribe" else [{}]
    return [
        {"question_index": index, "source": source, "model": model, **_sum_usage(usage)}
        for model, usage in by_model.items()
    ]


def _events(text: str) -> Iterable[dict]:
    for line in text.splitlines():
        if line.strip():
            value = json.loads(line)
            if not isinstance(value, dict):
                raise ValueError("expected a JSON object")
            yield value


def _main_calls(result: dict, models: dict[str, None]) -> Iterable[dict]:
    model_usage = result.get("modelUsage")
    if not isinstance(model_usage, dict):
        model_usage = {}
    models = models | dict.fromkeys(name for name in model_usage if name and name != "<synthetic>")
    if len(models) <= 1:
        usage = result.get("usage")
        counts = usage if isinstance(usage, dict) else {}
        yield {**counts, "model": next(iter(models), None)}
        return

    # Turn-wide counters cannot fill gaps in a per-model split.
    for model in models:
        usage = model_usage.get(model)
        counts = (
            {field: usage.get(key) for field, key in _MODEL_TOKEN_FIELDS.items()}
            if isinstance(usage, dict)
            else {}
        )
        yield {"model": model, **counts}


def _read_main_turn(text: str, index: int, resume: str | None) -> tuple[str, list[dict]]:
    models: dict[str, None] = {}
    result = {}
    try:
        for event in _events(text):
            if event.get("type") == "result":
                result = event
            elif event.get("type") == "assistant":
                message = event.get("message")
                model = message.get("model") if isinstance(message, dict) else None
                if isinstance(model, str) and model and model != "<synthetic>":
                    # Content-block events identify models, but their counters are partial.
                    models[model] = None
    except ValueError as exc:
        raise BenchmarkError(
            f"Turn {index}: invalid Claude stream. / Turno {index}: flujo de Claude no válido."
        ) from exc
    session = result.get("session_id")
    if result.get("subtype") != "success" or result.get("is_error") or not session:
        raise BenchmarkError(
            f"Turn {index}: no successful Claude result. / "
            f"Turno {index}: Claude no completó la respuesta."
        )
    if not isinstance(session, str) or (resume is not None and session != resume):
        raise BenchmarkError(
            f"Turn {index}: unexpected session ID. / Turno {index}: ID de sesión inesperado."
        )
    return session, _source_rows(index, "main", _main_calls(result, models))


def _scribe_state(project: Path) -> tuple[dict[str, str], dict[str, str]]:
    with open_store(project, TURNS) as stream:
        archives = {row["turn_id"]: row["session_id"] for row in read_rows(stream)}
    with open_store(project, STATE) as stream:
        statuses = {row["turn_id"]: row["status"] for row in read_rows(stream)}
    return archives, statuses


def _wait_for_scribe(
    project: Path, seen: set[str], session: str, index: int, timeout: float
) -> None:
    # Stop queues a detached worker. Closing the window on CLI exit would charge its
    # usage to the next question (or lose it). The worker logs usage before annotating.
    deadline = time.monotonic() + timeout
    while True:
        archives, statuses = _scribe_state(project)
        fresh = archives.keys() - seen
        if any(archives[key] != session for key in fresh):
            raise BenchmarkError(
                "Concurrent audit detected. / Se detectó una auditoría simultánea."
            )
        if fresh and all(statuses.get(key) == "annotated" for key in fresh):
            seen.update(fresh)
            return
        if any(statuses.get(key) == "pending" for key in fresh) or time.monotonic() >= deadline:
            raise BenchmarkError(
                f"Turn {index}: scribe did not finish. / Turno {index}: el escriba no terminó."
            )
        time.sleep(0.1)


def _run(slug: str, base: Path | None, questions: list[str], timeout: float) -> dict:
    launch = build_launch(slug, base=base)
    archives, statuses = _scribe_state(launch.cwd)
    if any(statuses.get(key) != "annotated" for key in archives):
        # The next Stop worker would drain prior turns too, corrupting attribution.
        raise BenchmarkError(
            "Project has pending scribe work. / El proyecto tiene trabajo pendiente del escriba."
        )
    seen = set(archives)
    atomic_write_text(launch.config_path, json.dumps(launch.config, indent=2) + "\n", mode=0o600)
    env = os.environ.copy()
    env.pop("ANTHROPIC_API_KEY", None)
    env.pop("ANTHROPIC_AUTH_TOKEN", None)
    env.update(
        DRYSTONE_PYTHON=sys.executable,
        DRYSTONE_PROJECT=slug,
        DRYSTONE_PROJECTS_DIR=str(launch.cwd.parent),
        PYTHONPATH=launch.config["mcpServers"]["drystone"]["env"]["PYTHONPATH"],
    )
    argv = [
        *launch.argv,
        "-p",
        "--output-format",
        "stream-json",
        "--verbose",
        "--disallowedTools",
        _DENIED_TOOLS,
    ]
    session = None
    windows = []
    with tempfile.TemporaryDirectory(prefix="drystone-quota-") as temp:
        log = Path(temp).absolute() / "usage.jsonl"
        env["DRYSTONE_USAGE_LOG"] = str(log)
        for index, question in enumerate(questions, start=1):
            start = time.time()
            try:
                completed = subprocess.run(
                    [*argv, "--resume", session] if session else argv,
                    cwd=launch.cwd,
                    env=env,
                    input=question,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired as exc:
                raise BenchmarkError(
                    f"Turn {index}: Claude timed out. / Turno {index}: Claude agotó el tiempo."
                ) from exc
            if completed.returncode:
                raise BenchmarkError(
                    f"Turn {index}: Claude exited with code {completed.returncode}. / "
                    f"Turno {index}: Claude terminó con código {completed.returncode}."
                )
            session, main_rows = _read_main_turn(completed.stdout, index, session)
            _wait_for_scribe(launch.cwd, seen, session, index, timeout)
            end = time.time()
            if end <= start or (windows and start < windows[-1][1]):
                raise BenchmarkError("Clock moved backwards. / El reloj retrocedió.")
            windows.append((start, end, main_rows))
        try:
            calls = list(_events(log.read_text(encoding="utf-8"))) if log.exists() else []
        except ValueError as exc:
            raise BenchmarkError(
                "Invalid scribe usage log. / Registro del escriba no válido."
            ) from exc

    if any(type(call.get("timestamp")) not in (int, float) for call in calls):
        raise BenchmarkError("Missing scribe timestamp. / Falta la marca temporal del escriba.")
    turns = []
    question_totals = []
    for index, (start, end, main_rows) in enumerate(windows, start=1):
        scribe_rows = _source_rows(
            index, "scribe", (call for call in calls if start <= call["timestamp"] < end)
        )
        rows = main_rows + scribe_rows
        turns.extend(rows)
        question_totals.append({"question_index": index, **_sum_usage(rows)})
    return {
        "version": 1,
        "session_id": session,
        "turns": turns,
        "question_totals": question_totals,
        "totals_by_source": {
            source: _sum_usage(row for row in turns if row["source"] == source)
            for source in ("main", "scribe")
        },
    }


_FORMAT = """\
Output: JSON object with version (1), session_id (for finding the native Claude
transcript), turns (one row per question_index, source and model), question_totals
(one row per question_index across both sources), and totals_by_source (main and
scribe). Question indices start at 1. Each row or total has input_tokens,
cache_creation_input_tokens, cache_read_input_tokens and output_tokens. null means
unknown (also in aggregates); a completed scribe turn with no calls costs zero.
No question or answer text is copied into the result.

Salida: objeto JSON con version (1), session_id (para localizar la transcripción
nativa de Claude), turns (una fila por question_index, fuente y modelo),
question_totals (una fila por índice, ambas fuentes) y totals_by_source (main y
scribe). Los índices empiezan en 1. Las filas y los totales incluyen input_tokens,
cache_creation_input_tokens, cache_read_input_tokens y output_tokens. null indica
un valor desconocido; un turno del escriba terminado sin llamadas cuesta cero.
El resultado no incluye las preguntas ni las respuestas.

Use a dedicated saved project copy; audit tools and Stop hooks can update its
local state. Live AWS reads, captures and web tools are disabled for the benchmark.
Usa una copia del proyecto guardado en exclusiva: las herramientas y los hooks
Stop pueden actualizar el estado local. Las consultas y capturas de AWS y las
herramientas web están desactivadas durante la medición.
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure audit token usage. / Mide el uso de tokens de auditoría.",
        epilog=_FORMAT,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "project", help="Saved project slug. / Identificador del proyecto guardado."
    )
    parser.add_argument("--projects-dir", type=Path, help="Projects root. / Raíz de proyectos.")
    parser.add_argument(
        "--questions",
        type=Path,
        required=True,
        help="JSON array of strings. / Lista JSON de textos.",
    )
    parser.add_argument(
        "--output", type=Path, required=True, help="Result JSON path. / Ruta del resultado JSON."
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=600,
        help="Seconds per Claude or scribe wait (default 600). / Segundos por espera (600).",
    )
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error(
            "--timeout must be positive and finite. / --timeout debe ser positivo y finito."
        )
    try:
        if args.questions.resolve() == args.output.resolve():
            raise BenchmarkError("Paths must differ. / Las rutas deben ser distintas.")
        questions = json.loads(args.questions.read_text(encoding="utf-8"))
        if (
            not isinstance(questions, list)
            or not questions
            or not all(isinstance(question, str) and question.strip() for question in questions)
        ):
            raise BenchmarkError(
                "Expected a nonempty JSON list of nonblank questions. / "
                "Se esperaba una lista JSON no vacía de preguntas no vacías."
            )
        result = _run(args.project, args.projects_dir, questions, args.timeout)
        atomic_write_text(args.output, json.dumps(result, indent=2) + "\n", mode=0o600)
    except (BenchmarkError, OSError, ProjectError, ValueError) as exc:
        print(f"Benchmark failed / Medición fallida: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
