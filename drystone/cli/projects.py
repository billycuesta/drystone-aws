"""List saved audit projects and confirm permanent deletion."""

import re
import shutil
import stat
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

from drystone.core.errors import UserError
from drystone.crash.redact import neutralize_untrusted
from drystone.logbook.models import LogbookError
from drystone.logbook.store import read_logbook
from drystone.mcp.launcher import pending_config_path
from drystone.project.models import FRAMEWORKS, NO_FRAMEWORK, resolve_project_language
from drystone.project.restart import RestartError, RestartRollbackError
from drystone.project.restart import archive_name as restart_archive_name
from drystone.project.restart import perform as perform_restart
from drystone.project.restart import plan as plan_restart
from drystone.project.session import ProjectInUseError, session_lock
from drystone.project.store import (
    ProjectError,
    ProjectPathError,
    list_projects,
    load_project,
    project_dir,
    projects_dir,
    save_framework,
)
from drystone.report import store as report_store

_EN = {
    "heading": "Name (slug)\tLast opened (UTC)\tLanguage\tSnapshots",
    "empty": "No saved projects.",
    "unreadable_heading": "Unreadable projects:",
    "invalid": "Invalid project name: use a slug inside the projects directory.",
    "root_symlink": "The projects directory must not be a symlink.",
    "symlink": "The project directory must not be a symlink.",
    "missing": "Project not found.",
    "unavailable": "Could not access the project directory.",
    "list_failed": "Could not list saved projects.",
    "in_use": "Project is in use. Close its audit sessions and try again.",
    "delete_failed": "Could not safely delete the project.",
    "metadata": "Could not read the saved project metadata; nothing was deleted.",
    "counts": "Permanent deletion — snapshots lost: {snapshots}; logbook entries lost: {entries}.",
    "export": "Export any snapshots you want to keep first with `drystone snapshot export`.",
    "confirm": "Type the project slug exactly ({slug}) to confirm: ",
    "aborted": "Deletion aborted; nothing was deleted.",
    "deleted": "Project deleted.",
    "no_reports": "This project has no reports yet.",
    "reports_symlink": "The reports folder must not be a symlink.",
    "opened": "Opened {path}",
    "open_failed": "Could not open {path}; open it with your file manager.",
    "framework_set": "Framework set to {framework}.",
    "framework_refs": (
        "Framework references are loaded in this project; the framework cannot change until "
        "the audit restart (drystone project restart {slug}). Nothing was changed."
    ),
    "framework_metadata": "Could not read the saved project metadata; nothing was changed.",
    "framework_failed": "Could not safely change the framework; nothing was changed.",
    "restart_metadata": "Could not read the saved project metadata; nothing was changed.",
    "restart_counts": (
        "Audit restart — snapshots kept: {snapshots}; scope decisions kept: {scope_decisions}; "
        "logbook entries archived: {entries}; reports archived: {reports}."
    ),
    "restart_keep": (
        "Kept: evidence snapshots, capture records, scope decisions, account aliases, project "
        "context and project metadata (active phase and item cleared). Archived inside the "
        "project: the full previous logbook, conversation and session state, framework "
        "references and reports."
    ),
    "restart_confirm": "Type the project slug exactly ({slug}) to confirm the audit restart: ",
    "restart_aborted": "Audit restart aborted; nothing was changed.",
    "restart_done": "Audit restart complete. Previous work archived in {path}.",
    "restart_framework_hint": (
        "The framework is none: to use framework references, run "
        'drystone project framework {slug} "{framework}".'
    ),
    "restart_failed": "Could not safely restart the audit; nothing was changed.",
    "restart_rollback": (
        "The audit restart failed and could not be fully undone; previous work is in {path}."
    ),
}
_ES = {
    "heading": "Nombre (identificador)\tÚltima apertura (UTC)\tIdioma\tCapturas",
    "empty": "No hay proyectos guardados.",
    "unreadable_heading": "Proyectos ilegibles:",
    "invalid": "Nombre de proyecto no válido: usa un identificador dentro del directorio "
    "de proyectos.",
    "root_symlink": "El directorio de proyectos no puede ser un enlace simbólico.",
    "symlink": "El directorio del proyecto no puede ser un enlace simbólico.",
    "missing": "No se encontró el proyecto.",
    "unavailable": "No se pudo acceder al directorio del proyecto.",
    "list_failed": "No se pudieron listar los proyectos guardados.",
    "in_use": "El proyecto está en uso. Cierra sus sesiones de auditoría e inténtalo de nuevo.",
    "delete_failed": "No se pudo eliminar el proyecto de forma segura.",
    "metadata": "No se pudieron leer los metadatos del proyecto guardado; no se eliminó nada.",
    "counts": "Eliminación permanente: capturas perdidas: {snapshots}; entradas del diario de "
    "auditoría perdidas: {entries}.",
    "export": "Exporta primero las capturas que quieras conservar con `drystone snapshot export`.",
    "confirm": "Escribe el identificador exacto del proyecto ({slug}) para confirmar: ",
    "aborted": "Eliminación cancelada; no se eliminó nada.",
    "deleted": "Proyecto eliminado.",
    "no_reports": "Este proyecto todavía no tiene informes.",
    "reports_symlink": "La carpeta de informes no puede ser un enlace simbólico.",
    "opened": "Abierto: {path}",
    "open_failed": "No se pudo abrir {path}; ábrelo con tu gestor de archivos.",
    "framework_set": "Marco normativo establecido en {framework}.",
    "framework_refs": (
        "Este proyecto tiene referencias normativas cargadas; el marco no puede cambiar hasta "
        "el reinicio de la auditoría (drystone project restart {slug}). No se cambió nada."
    ),
    "framework_metadata": (
        "No se pudieron leer los metadatos del proyecto guardado; no se cambió nada."
    ),
    "framework_failed": (
        "No se pudo cambiar el marco normativo de forma segura; no se cambió nada."
    ),
    "restart_metadata": (
        "No se pudieron leer los metadatos del proyecto guardado; no se cambió nada."
    ),
    "restart_counts": (
        "Reinicio de la auditoría — capturas conservadas: {snapshots}; decisiones de alcance "
        "conservadas: {scope_decisions}; entradas del diario de auditoría archivadas: {entries}; "
        "informes archivados: {reports}."
    ),
    "restart_keep": (
        "Se conservan: capturas de evidencia, registros de captura, decisiones de alcance, "
        "alias de cuentas, contexto del proyecto y metadatos del proyecto (fase y punto activos "
        "se borran). Se archivan dentro del proyecto: el diario de auditoría anterior completo, "
        "el estado de conversación y sesión, las referencias normativas y los informes."
    ),
    "restart_confirm": (
        "Escribe el identificador exacto del proyecto ({slug}) para confirmar el reinicio de "
        "la auditoría: "
    ),
    "restart_aborted": "Reinicio de la auditoría cancelado; no se cambió nada.",
    "restart_done": (
        "Reinicio de la auditoría completado. El trabajo anterior está archivado en {path}."
    ),
    "restart_framework_hint": (
        "El marco normativo es none: para usar referencias normativas, ejecuta "
        'drystone project framework {slug} "{framework}".'
    ),
    "restart_failed": "No se pudo reiniciar la auditoría de forma segura; no se cambió nada.",
    "restart_rollback": (
        "El reinicio de la auditoría falló y no se pudo deshacer por completo; el trabajo "
        "anterior está en {path}."
    ),
}
_TRANSLATIONS = {"es": _ES}
_ACCOUNT_ID = re.compile(r"\d{12}|\d{4}-\d{4}-\d{4}")


def project_text(key: str, language: str, /, **values: object) -> str:
    return _TRANSLATIONS.get(language, {}).get(key, _EN[key]).format(**values)


def _label(text: str) -> str:
    # Names and slugs are local user data, not trusted terminal text. Keep rows single-line
    # and avoid printing account IDs even when they have been included in a project name.
    return " ".join(_ACCOUNT_ID.sub("[redacted]", neutralize_untrusted(text)).split())


def _snapshot_count(directory: Path) -> int:
    # Count saved directories, including damaged snapshots, without opening evidence.
    root = directory / "snapshots"
    try:
        mode = root.lstat().st_mode
    except FileNotFoundError:
        return 0
    if not stat.S_ISDIR(mode):
        raise OSError("snapshots path must be a real directory")
    return sum(stat.S_ISDIR(path.lstat().st_mode) for path in root.iterdir())


def print_projects(out: TextIO) -> None:
    language = resolve_project_language()
    root = projects_dir()
    try:
        saved = list_projects(base=root)
    except ProjectPathError as exc:
        raise UserError(project_text(exc.reason, language)) from exc
    except OSError as exc:
        raise UserError(project_text("list_failed", language)) from exc

    unreadable = list(saved.invalid)
    rows = []
    for project in saved.projects:
        try:
            count = _snapshot_count(project_dir(project.slug, base=root))
        except (ProjectError, OSError):
            unreadable.append(project.slug)
            continue
        label = _label(project.name)
        if project.name != project.slug:
            label += f" ({_label(project.slug)})"
        rows.append(
            f"{label}\t{project.last_opened_at.date().isoformat()}\t"
            f"{project.language or language}\t{count}"
        )
    if rows:
        print(project_text("heading", language), *rows, sep="\n", file=out)
    if unreadable:
        print(project_text("unreadable_heading", language), file=out)
        for slug in sorted(unreadable):
            print(f"- {_label(slug)}", file=out)
    if not rows and not unreadable:
        print(project_text("empty", language), file=out)


def delete_project(slug: str, stdin: TextIO, out: TextIO) -> None:
    root = projects_dir()
    language = resolve_project_language()
    try:
        directory = project_dir(slug, base=root)
        with session_lock(directory, exclusive=True) as check_current:
            try:
                saved = load_project(slug, base=root)
            except ProjectPathError:
                raise
            except ProjectError as exc:
                raise UserError(project_text("metadata", language)) from exc
            language = resolve_project_language(saved.language)
            snapshots = _snapshot_count(directory)
            entries = len(read_logbook(directory).entries)
            print(project_text("counts", language, snapshots=snapshots, entries=entries), file=out)
            print(project_text("export", language), file=out)
            prompt = project_text("confirm", language, slug=_label(slug))
            print(prompt, end="", file=out, flush=True)
            reply = stdin.readline()
            if not stdin.isatty():
                print(file=out)
            if reply != slug + "\n":
                raise UserError(project_text("aborted", language))
            project_dir(slug, base=root)
            check_current()
            # The config of a pending launch lives beside the project, not inside it.
            pending_config_path(root, slug).unlink(missing_ok=True)
            shutil.rmtree(directory)
    except ProjectPathError as exc:
        raise UserError(project_text(exc.reason, language)) from exc
    except ProjectInUseError as exc:
        with suppress(ProjectError, OSError):
            language = resolve_project_language(load_project(slug, base=root).language)
        raise UserError(project_text("in_use", language)) from exc
    except (OSError, LogbookError) as exc:
        raise UserError(project_text("delete_failed", language)) from exc
    print(project_text("deleted", language), file=out)


def _framework_references_loaded(directory: Path) -> bool:
    """A framework reference is loaded as a file in the references folder or as a logbook entry."""
    folder = directory / "framework_references"
    if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        return True
    if folder.is_dir() and any(folder.iterdir()):
        return True
    return bool(read_logbook(directory).by_type("framework_reference_loaded"))


def set_framework(slug: str, framework: str, out: TextIO) -> None:
    """Set a saved project's framework; refused while references are loaded or a session runs."""
    root = projects_dir()
    language = resolve_project_language()
    try:
        directory = project_dir(slug, base=root)
        with session_lock(directory, exclusive=True):
            try:
                saved = load_project(slug, base=root)
            except ProjectPathError:
                raise
            except ProjectError as exc:
                raise UserError(project_text("framework_metadata", language)) from exc
            language = resolve_project_language(saved.language)
            if _framework_references_loaded(directory):
                raise UserError(project_text("framework_refs", language, slug=slug))
            save_framework(slug, framework, base=root)
    except ProjectPathError as exc:
        raise UserError(project_text(exc.reason, language)) from exc
    except ProjectInUseError as exc:
        with suppress(ProjectError, OSError):
            language = resolve_project_language(load_project(slug, base=root).language)
        raise UserError(project_text("in_use", language)) from exc
    except (OSError, LogbookError, ProjectError) as exc:
        raise UserError(project_text("framework_failed", language)) from exc
    print(project_text("framework_set", language, framework=framework), file=out)


def restart_project(slug: str, stdin: TextIO, out: TextIO) -> None:
    """Archive a project's audit work and keep its evidence; refused while a session runs."""
    root = projects_dir()
    language = resolve_project_language()
    try:
        directory = project_dir(slug, base=root)
        with session_lock(directory, exclusive=True) as check_current:
            try:
                saved = load_project(slug, base=root)
            except ProjectPathError:
                raise
            except ProjectError as exc:
                raise UserError(project_text("restart_metadata", language)) from exc
            language = resolve_project_language(saved.language)
            restart_plan = plan_restart(directory)
            print(
                project_text(
                    "restart_counts",
                    language,
                    snapshots=_snapshot_count(directory),
                    scope_decisions=restart_plan.kept_scope_decisions,
                    entries=restart_plan.archived_entries,
                    reports=restart_plan.reports,
                ),
                file=out,
            )
            print(project_text("restart_keep", language), file=out)
            prompt = project_text("restart_confirm", language, slug=_label(slug))
            print(prompt, end="", file=out, flush=True)
            reply = stdin.readline()
            if not stdin.isatty():
                print(file=out)
            if reply != slug + "\n":
                raise UserError(project_text("restart_aborted", language))
            project_dir(slug, base=root)
            check_current()
            # The switch is the last write inside perform(); nothing after it may report failure.
            archive = perform_restart(
                directory, slug=slug, base=root, name=restart_archive_name(datetime.now(UTC))
            )
    except ProjectPathError as exc:
        raise UserError(project_text(exc.reason, language)) from exc
    except ProjectInUseError as exc:
        with suppress(ProjectError, OSError):
            language = resolve_project_language(load_project(slug, base=root).language)
        raise UserError(project_text("in_use", language)) from exc
    except RestartRollbackError as exc:
        raise UserError(project_text("restart_rollback", language, path=exc.archive)) from exc
    except (OSError, LogbookError, ProjectError, RestartError) as exc:
        raise UserError(project_text("restart_failed", language)) from exc
    print(project_text("restart_done", language, path=archive), file=out)
    if saved.framework == NO_FRAMEWORK:
        print(
            project_text(
                "restart_framework_hint", language, slug=_label(slug), framework=FRAMEWORKS[0]
            ),
            file=out,
        )


def open_reports(slug: str, latest: bool, out: TextIO, projects_root: Path | None = None) -> None:
    """Open the project's reports folder, or its newest report with latest, in the default app."""
    root = projects_root if projects_root is not None else projects_dir()
    language = resolve_project_language()
    try:
        saved = load_project(slug, base=root)
    except ProjectPathError as exc:
        raise UserError(project_text(exc.reason, language)) from exc
    except ProjectError as exc:
        raise UserError(project_text("metadata", language)) from exc
    language = resolve_project_language(saved.language)
    reports = project_dir(slug, base=root) / report_store.REPORTS_FOLDER
    if reports.is_symlink():
        raise UserError(project_text("reports_symlink", language))
    if not reports.is_dir():
        raise UserError(project_text("no_reports", language))
    target = reports
    if latest:
        files = [p for p in reports.glob("*.html") if p.is_file() and not p.is_symlink()]
        if not files:
            raise UserError(project_text("no_reports", language))
        target = max(files, key=lambda p: (p.stat().st_mtime, p.name))
    location = target.absolute()
    if not report_store.launch(location):
        raise UserError(project_text("open_failed", language, path=location))
    print(project_text("opened", language, path=location), file=out)
