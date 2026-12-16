"""Project and client-context data models."""

import re
import unicodedata
from datetime import datetime
from typing import Literal, cast, get_args

from pydantic import BaseModel, ConfigDict, Field, field_validator

from drystone.ai.config import RESPONSE_STYLES, ConfigError, load_config

ProjectLanguage = Literal["en", "es"]
PROJECT_LANGUAGES = get_args(ProjectLanguage)

NO_FRAMEWORK = "none"
FRAMEWORKS = ("PCI DSS v4.0.1",)
SECTION_ORDER = (
    "client",
    "project",
    "scope",
    "sensitive_data",
    "architecture",
    "previous_audits",
    "contacts",
    "access",
)
SECTION_LABELS = {
    "client": "Client",
    "project": "Project",
    "scope": "Scope",
    "sensitive_data": "Sensitive Data",
    "architecture": "Architecture",
    "previous_audits": "Previous Audits",
    "contacts": "Contacts",
    "access": "Access",
}
FIELD_LABELS = {
    "client": {"name": "Name", "sector": "Sector", "business_description": "Business Description"},
    "project": {
        "audit_type": "Audit Type",
        "objective": "Objective",
        "start_date": "Start Date",
        "end_date": "End Date",
        "audit_team": "Audit Team",
    },
    "scope": {
        "accounts": "Accounts",
        "regions": "Regions",
        "environments": "Environments",
        "in_scope": "In Scope",
        "out_of_scope": "Out of Scope",
        "scope_decisions": "Scope Decisions",
    },
    "sensitive_data": {
        "data_types": "Data Types",
        "storage_locations": "Storage Locations",
        "processing_components": "Processing Components",
    },
    "architecture": {
        "description": "Description",
        "key_technologies": "Key Technologies",
        "public_entry_points": "Public Entry Points",
    },
    "previous_audits": {"result": "Result", "findings_to_follow": "Findings to Follow"},
    "contacts": {"contacts": "Contacts"},
    "access": {"how_obtained": "How Obtained", "permissions_granted": "Permissions Granted"},
}


def slugify(name: str) -> str:
    ascii_name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_name).strip("-")
    if not slug:
        raise ValueError("project name must produce a non-empty ASCII slug")
    if len(slug) > 64:
        raise ValueError("project slug must be 64 characters or fewer")
    return slug


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProjectModel(StrictModel):
    schema_version: int = 1
    slug: str
    name: str
    account_id: str = Field(pattern=r"^\d{12}$")
    partition: str
    profile: str | None
    imported: bool = False
    regions: tuple[str, ...] = ()
    framework: str
    style: str | None = None
    language: ProjectLanguage | None = None
    active_phase: str | None = Field(default=None, pattern=r"^phase-[1-9]$")
    active_item: str | None = Field(default=None, pattern=r"^[1-9]\.\d+$")
    access: dict | None = Field(default=None, exclude=True)
    created_at: datetime
    last_opened_at: datetime

    @field_validator("access", mode="before")
    @classmethod
    def discard_legacy_access(cls, _value: object) -> None:
        return None

    @field_validator("style")
    @classmethod
    def require_supported_style(cls, value: str | None) -> str | None:
        if value is not None and value not in RESPONSE_STYLES:
            raise ValueError("style must be a supported response style")
        return value

    @field_validator("framework")
    @classmethod
    def require_framework_choice(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("framework must be an explicit non-blank choice")
        return value

    @field_validator("created_at", "last_opened_at")
    @classmethod
    def require_utc_datetime(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamps must be timezone-aware")
        if value.utcoffset().total_seconds() != 0:
            raise ValueError("timestamps must be UTC")
        return value


def resolve_project_language(language: ProjectLanguage | None = None) -> ProjectLanguage:
    """Use the project language, then a supported saved global value, then English."""
    if language is not None:
        return language
    try:
        config = load_config()
    except ConfigError:
        return "en"
    if config is not None and config.language in PROJECT_LANGUAGES:
        return cast(ProjectLanguage, config.language)
    return "en"


class ClientContext(StrictModel):
    name: str | None = None
    sector: str | None = None
    business_description: str | None = None


class ProjectContext(StrictModel):
    audit_type: str | None = None
    objective: str | None = None
    start_date: str | None = None
    end_date: str | None = None
    audit_team: str | None = None


class ScopeContext(StrictModel):
    accounts: list[str] | None = None
    regions: list[str] | None = None
    environments: list[str] | None = None
    in_scope: str | None = None
    out_of_scope: str | None = None
    scope_decisions: str | None = None


class SensitiveDataContext(StrictModel):
    data_types: list[str] | None = None
    storage_locations: list[str] | None = None
    processing_components: list[str] | None = None


class ArchitectureContext(StrictModel):
    description: str | None = None
    key_technologies: list[str] | None = None
    public_entry_points: list[str] | None = None


class PreviousAuditsContext(StrictModel):
    result: str | None = None
    findings_to_follow: str | None = None


class Contact(StrictModel):
    name: str | None = None
    role: str | None = None
    email: str | None = None


class AccessContext(StrictModel):
    how_obtained: str | None = None
    permissions_granted: str | None = None


class ContextModel(StrictModel):
    client: ClientContext = Field(default_factory=ClientContext)
    project: ProjectContext = Field(default_factory=ProjectContext)
    scope: ScopeContext = Field(default_factory=ScopeContext)
    sensitive_data: SensitiveDataContext = Field(default_factory=SensitiveDataContext)
    architecture: ArchitectureContext = Field(default_factory=ArchitectureContext)
    previous_audits: PreviousAuditsContext = Field(default_factory=PreviousAuditsContext)
    contacts: list[Contact] | None = None
    access: AccessContext = Field(default_factory=AccessContext)


def completeness(context: ContextModel) -> dict[str, tuple[int, int]]:
    result = {}
    for section in SECTION_ORDER:
        value = getattr(context, section)
        values = [value] if section == "contacts" else value.model_dump().values()
        filled = sum(v is not None and v != "" and v != [] for v in values)
        result[section] = (filled, len(FIELD_LABELS[section]))
    return result
