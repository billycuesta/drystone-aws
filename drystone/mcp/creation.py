"""Create the project bound to a pending MCP session after the auditor confirms."""

import asyncio
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.resolve import Elicit, ElicitationResult, Resolve
from pydantic import BaseModel, Field, create_model

from drystone.ai.safety import credential_gate, untrusted_block
from drystone.cli import actions
from drystone.mcp.confirm import (
    accepted_reply,
    ask_confirmation,
    confirmation_reference,
    confirmation_value,
    explicitly_authorized,
    non_acceptance_message,
    protect_confirmation,
    unauthorized_message,
)
from drystone.mcp.i18n import engine_text
from drystone.project.models import FRAMEWORKS, ProjectModel, resolve_project_language
from drystone.project.store import ProjectError, create_project

CREATION_TOOLS = frozenset({"aws_profiles", "project_create"})
_PROFILE_LIST_LIMIT = 16_000
_PROFILE_LIST_ERROR = "Could not list AWS profiles."
_STS_ERROR = "Could not verify the AWS account through STS."
_EXISTS = "Project already exists."


class _AcceptProject(BaseModel):
    """Only an explicit accept of the displayed reference authorizes creation."""

    decision: Literal["accept", "decline"] = Field(default="decline", title="Decision")
    reference: str = Field(title="Reference")


class _SpanishAcceptProject(_AcceptProject):
    decision: Literal["accept", "decline"] = Field(default="decline", title="Decisión")
    reference: str = Field(title="Referencia")


def _creation_reference(slug: str, name: str, project: ProjectModel) -> str:
    # The timestamps are not part of the decision and change on a stateless retry.
    return confirmation_reference(
        "project_create",
        slug,
        name,
        project.account_id,
        project.partition,
        project.profile,
        project.framework,
    )


def _prefilled_form(base: type[_AcceptProject], reference: str) -> type[_AcceptProject]:
    """Pre-fill the displayed reference so the auditor only has to choose accept."""
    title = base.model_fields["reference"].title
    return create_model(
        base.__name__,
        __base__=base,
        reference=(str, Field(default=reference, title=title)),
    )


def _profiles() -> list[str] | None:
    try:
        return actions.available_profiles()
    except Exception:  # Provider/configuration errors may contain credentials.
        return None


def _verify_profile(profile: str) -> actions.Identity:
    return actions.resolve_identity(actions.boto3_session(profile))


def register_creation_tools(
    server: MCPServer, slug: str, root: Path, name: str, *, safe_field: Callable[[str], str]
) -> None:
    target = root / slug
    protect_confirmation(server, "project_create")

    @server.tool(structured_output=False)
    def aws_profiles() -> str:
        """List configured AWS profile names, without inspecting credentials."""
        profiles = _profiles()
        if not profiles:
            result = _PROFILE_LIST_ERROR if profiles is None else "No AWS profiles found."
        else:
            lines = []
            remaining = _PROFILE_LIST_LIMIT
            for profile in profiles:
                label = safe_field(profile)
                remaining -= len(label) + 1
                if remaining < 0:
                    lines.append("[truncated]")
                    break
                lines.append(label)
            result = untrusted_block("AWS profile names", "\n".join(lines))
        credential_gate(result)
        return result

    async def prepare(profile: str, framework: str) -> ProjectModel | str:
        try:
            exists = target.exists() or target.is_symlink()
        except OSError:
            return "Could not create project."
        if exists:
            return _EXISTS
        if framework not in FRAMEWORKS:
            return "Unsupported audit framework."
        profiles = _profiles()
        if profiles is None:
            return _PROFILE_LIST_ERROR
        if profile not in profiles:
            return "Unknown AWS profile."
        try:
            identity = await asyncio.to_thread(_verify_profile, profile)
            if not re.fullmatch(r"aws(?:-[a-z0-9]+)*", identity.partition):
                return _STS_ERROR
            now = datetime.now(UTC)
            return ProjectModel(
                slug=slug,
                name=name,
                account_id=identity.account_id,
                partition=identity.partition,
                profile=profile,
                framework=framework,
                created_at=now,
                last_opened_at=now,
                language=resolve_project_language(),
            )
        except Exception:  # Never include provider, session or validation error details.
            return _STS_ERROR

    async def confirmation(
        project: Annotated[ProjectModel | str, Resolve(prepare)],
    ) -> Elicit[_AcceptProject] | None:
        if isinstance(project, str):
            return None
        safe_name = safe_field(name)
        # Don't echo a transformed copy of redacted material from the supplied name.
        safe_slug = safe_field(slug) if safe_name == name else "[redacted]"
        reference = _creation_reference(slug, name, project)
        profile_label = confirmation_value(safe_field(project.profile))[1:-1]
        language = resolve_project_language(project.language)
        message = "\n".join(
            (
                # Account and profile lead, so they show before any long name in the dialog.
                engine_text(
                    "creation.question", language, account=project.account_id, profile=profile_label
                ),
                f"{engine_text('creation.partition', language)}: {safe_field(project.partition)}",
                f"{engine_text('creation.framework', language)}: {project.framework}",
                f"{engine_text('reference', language)}: {reference}",
                f"{engine_text('creation.name', language)}: {confirmation_value(safe_name)}",
                f"{engine_text('creation.slug', language)}: {safe_slug}",
            )
        )
        base = _SpanishAcceptProject if language == "es" else _AcceptProject
        return ask_confirmation(message, _prefilled_form(base, reference))

    def create(project: ProjectModel) -> str:
        if target.exists() or target.is_symlink():
            return _EXISTS
        try:
            create_project(project, base=root)
        except ProjectError as exc:
            if isinstance(exc.__cause__, FileExistsError):
                return _EXISTS
            raise
        return "Project created."

    @server.tool(structured_output=False)
    def project_create(
        profile: str,
        project: Annotated[ProjectModel | str, Resolve(prepare)],
        reply: Annotated[ElicitationResult[_AcceptProject], Resolve(confirmation)],
        framework: str = FRAMEWORKS[0],
    ) -> str:
        """Verify the selected AWS profile through STS and ask the auditor to create the project."""
        approval = accepted_reply(reply)
        if isinstance(project, str):
            result = project
        elif not explicitly_authorized(approval, _creation_reference(slug, name, project)):
            result = non_acceptance_message(reply) if approval is None else unauthorized_message()
        else:
            try:
                result = create(project)
            except (OSError, ProjectError):
                result = "Could not create project."
        credential_gate(result)
        return result
