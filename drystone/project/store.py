"""Private, atomic storage for audit projects."""

import json
import os
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from drystone.core.files import atomic_write_text

from .models import FRAMEWORKS, NO_FRAMEWORK, ContextModel, ProjectLanguage, ProjectModel


class ProjectError(ValueError):
    """A project could not be read, validated, or written safely."""


class ProjectPathError(ProjectError):
    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def projects_dir(base: Path | None = None) -> Path:
    if base is not None:
        return Path(base)
    data_home = os.environ.get("XDG_DATA_HOME")
    xdg_path = Path(data_home).expanduser() if data_home else None
    root = (
        xdg_path
        if xdg_path is not None and xdg_path.is_absolute()
        else Path.home() / ".local" / "share"
    )
    return root / "drystone" / "projects"


def project_dir(slug: str, *, base: Path | None = None) -> Path:
    """Return an existing, non-symlink project directory safely."""
    if not slug or "\0" in slug or Path(slug).name != slug or slug in {".", ".."}:
        raise ProjectPathError("invalid", "invalid project slug")
    root = projects_dir(base)
    if root.is_symlink():
        raise ProjectPathError("root_symlink", "projects directory must not be a symlink")
    path = root / slug
    if path.is_symlink():
        raise ProjectPathError("symlink", f"project directory {slug!r} must not be a symlink")
    try:
        resolved_root = root.resolve(strict=True)
        resolved = path.resolve(strict=True)
        if not stat.S_ISDIR(resolved.stat().st_mode):
            raise NotADirectoryError(path)
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise ProjectPathError("missing", f"Project {slug!r} is unavailable: {exc}") from exc
    except OSError as exc:
        raise ProjectPathError("unavailable", f"Project {slug!r} is unavailable: {exc}") from exc
    if resolved.parent != resolved_root:
        raise ProjectPathError("invalid", f"project directory {slug!r} escapes projects directory")
    return path


def _directory(slug: str, base: Path | None = None) -> Path:
    return project_dir(slug, base=base)


def _write(path: Path, payload: dict) -> None:
    if path.is_symlink():
        raise ProjectError(f"refusing symlink project file: {path.name}")
    atomic_write_text(path, json.dumps(payload, indent=2, sort_keys=True) + "\n", mode=0o600)


def _load(path: Path, model):
    if path.is_symlink():
        raise ProjectError(f"refusing symlink project file: {path.name}")
    try:
        return model.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, ValidationError) as exc:
        raise ProjectError(f"Invalid project file {path}: {exc}") from exc


def create_project(project: ProjectModel, *, base: Path | None = None) -> Path:
    if not project.slug or Path(project.slug).name != project.slug or project.slug in {".", ".."}:
        raise ProjectError("invalid project slug")
    root = projects_dir(base)
    if root.is_symlink():
        raise ProjectError("projects directory must not be a symlink")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    target = root / project.slug
    if target.is_symlink():
        raise ProjectError("project directory must not be a symlink")
    try:
        target.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise ProjectError(f"Project {project.slug!r} already exists") from exc
    attempted_files = []
    try:
        os.chmod(target, 0o700)
        for filename, payload in (
            ("project.json", project.model_dump(mode="json")),
            ("context.json", ContextModel().model_dump(mode="json")),
        ):
            path = target / filename
            attempted_files.append(path)
            _write(path, payload)
    except Exception as exc:
        try:
            for path in reversed(attempted_files):
                path.unlink(missing_ok=True)
            target.rmdir()
        except OSError as cleanup_exc:
            raise ProjectError(
                f"Could not create project {project.slug!r}: {exc}; rollback failed: {cleanup_exc}"
            ) from exc
        raise ProjectError(f"Could not create project {project.slug!r}: {exc}") from exc
    return target


def load_project(slug: str, *, base: Path | None = None) -> ProjectModel:
    project = _load(_directory(slug, base) / "project.json", ProjectModel)
    if project.slug != slug:
        raise ProjectError("project slug does not match directory")
    return project


def load_context(slug: str, *, base: Path | None = None) -> ContextModel:
    return _load(_directory(slug, base) / "context.json", ContextModel)


def save_project(slug: str, project: ProjectModel, *, base: Path | None = None) -> None:
    if project.slug != slug:
        raise ProjectError("project slug does not match target directory")
    _write(_directory(slug, base) / "project.json", project.model_dump(mode="json"))


def save_language(slug: str, language: ProjectLanguage, *, base: Path | None = None) -> None:
    """Change the project language without marking the audit as opened."""
    project = load_project(slug, base=base)
    updated = ProjectModel.model_validate(project.model_dump() | {"language": language})
    save_project(slug, updated, base=base)


def save_framework(slug: str, framework: str, *, base: Path | None = None) -> None:
    """Change the project framework; callers refuse while framework references are loaded."""
    if framework != NO_FRAMEWORK and framework not in FRAMEWORKS:
        raise ProjectError("unsupported framework")
    project = load_project(slug, base=base)
    updated = ProjectModel.model_validate(project.model_dump() | {"framework": framework})
    save_project(slug, updated, base=base)


def save_context(slug: str, context: ContextModel, *, base: Path | None = None) -> None:
    _write(_directory(slug, base) / "context.json", context.model_dump(mode="json"))


def save_regions(
    slug: str, regions: tuple[str, ...] | list[str], *, base: Path | None = None
) -> ProjectModel:
    """Persist the last auditor-confirmed region scope for the next snapshot."""
    project = load_project(slug, base=base)
    updated = project.model_copy(update={"regions": tuple(regions)})
    save_project(slug, updated, base=base)
    return updated


@dataclass(frozen=True)
class ProjectList:
    projects: tuple[ProjectModel, ...]
    invalid: tuple[str, ...]


def list_projects(*, base: Path | None = None) -> ProjectList:
    root = projects_dir(base)
    if root.is_symlink():
        raise ProjectPathError("root_symlink", "projects directory must not be a symlink")
    if not root.exists():
        return ProjectList((), ())
    projects, invalid = [], []
    for item in root.iterdir():
        try:
            if not stat.S_ISDIR(item.lstat().st_mode):
                continue
            (item / "project.json").lstat()
            projects.append(load_project(item.name, base=root))
        except FileNotFoundError:
            continue  # Not a saved project (or it disappeared during enumeration).
        except (ProjectError, OSError):
            invalid.append(item.name)
    projects.sort(key=lambda item: item.last_opened_at, reverse=True)
    return ProjectList(tuple(projects), tuple(sorted(invalid)))


def mark_opened(slug: str, *, base: Path | None = None, at: datetime | None = None) -> ProjectModel:
    project = load_project(slug, base=base)
    timestamp = at or datetime.now(UTC)
    if (
        timestamp.tzinfo is None
        or timestamp.utcoffset() is None
        or timestamp.utcoffset().total_seconds() != 0
    ):
        raise ProjectError("last_opened_at must be timezone-aware UTC")
    updated = project.model_copy(update={"last_opened_at": timestamp})
    save_project(slug, updated, base=base)
    return updated
