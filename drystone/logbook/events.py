"""Pure builders for project lifecycle and client-context logbook events."""

from typing import Literal

from drystone.project.models import SECTION_ORDER, ContextModel, ProjectModel


def project_created(project: ProjectModel) -> dict[str, object]:
    """Build the initial project-created record without performing I/O."""
    return {
        "type": "project_created",
        "name": project.name,
        "account_id": project.account_id,
        "regions": list(project.regions),
        "framework": project.framework,
        "profile": project.profile,
    }


def context_updates(
    before: ContextModel,
    after: ContextModel,
    *,
    origin: Literal["auditor", "agent_confirmed", "document"],
) -> list[dict[str, object]]:
    """Build one event for each field whose JSON value changed."""
    old = before.model_dump(mode="json")
    new = after.model_dump(mode="json")
    changes: list[dict[str, object]] = []
    for section in SECTION_ORDER:
        if section == "contacts":
            continue
        old_fields = old[section]
        new_fields = new[section]
        for field, new_value in new_fields.items():
            old_value = old_fields[field]
            if old_value != new_value:
                changes.append(
                    {
                        "type": "context_updated",
                        "section": section,
                        "field": field,
                        "old_value": old_value,
                        "new_value": new_value,
                        "origin": origin,
                    }
                )
    old_contacts = old["contacts"] or []
    new_contacts = new["contacts"] or []
    if old_contacts != new_contacts:
        changes.append(
            {
                "type": "context_updated",
                "section": "contacts",
                "field": "contacts",
                "old_value": old_contacts,
                "new_value": new_contacts,
                "origin": origin,
            }
        )
    return changes


def project_updated(field: Literal["framework", "style"], old_value, new_value):
    """Build a project metadata event, or return ``None`` for no change."""
    if old_value == new_value:
        return None
    return {
        "type": "project_updated",
        "field": field,
        "old_value": old_value,
        "new_value": new_value,
    }
