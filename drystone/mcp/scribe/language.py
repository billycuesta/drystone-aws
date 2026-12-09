"""Language selection for automatic audit prose."""

from pathlib import Path

from drystone.project.models import ProjectLanguage, resolve_project_language
from drystone.project.store import ProjectError, load_project


def audit_language(project: Path) -> ProjectLanguage:
    try:
        saved = load_project(project.name, base=project.parent)
    except (ProjectError, OSError):
        # Keep existing recovery paths: fresh plans still validate project context,
        # and prepared plans do not acquire a new prerequisite for replay.
        return resolve_project_language()
    return resolve_project_language(saved.language)
