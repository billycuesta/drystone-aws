"""Readable tables, built by Drystone from the facts an item page was read from.

A table is never taken from page text and never written by the assistant. An item with a chosen
view in VIEWS uses that view; any other item uses the generic table: each list of records becomes
rows, each nested key becomes a column, and a fact without records becomes a field and value table.
A fact that cannot be tabulated gives no table, and the report then points to the full item data.
"""

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from drystone.brand import sanitize_text
from drystone.mcp.i18n import engine_text
from drystone.privacy.gate import mask_for_model
from drystone.privacy.redact import neutralize_untrusted
from drystone.project.models import ProjectLanguage
from drystone.report.blocks import ToneCell
from drystone.report.views_credentials import credential_age_view, inactive_identities_view

EMPTY = "—"
PATH_SEPARATOR = " · "
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

# Known keys with a fixed label, per report language. A key not listed keeps the English
# fallback: its words, with the first letter capitalised.
KEY_LABELS: dict[ProjectLanguage, dict[str, str]] = {
    "en": {"arn": "ARN", "mfa_active": "MFA active"},
    "es": {
        "access_key_slots": "Claves de acceso",
        "administrative_attachments": "Asociaciones administrativas",
        "administrative_policy_attached": "Política administrativa asociada",
        "allows": "Permite",
        "arn": "ARN",
        "assignees": "Asignados",
        "authentication": "Autenticación",
        "broad_permissions": "Permisos amplios",
        "class_reasons": "Motivos de clase",
        "count": "Cantidad",
        "credentials": "Credenciales",
        "denies": "Deniega",
        "direct_policies_present": "Políticas directas presentes",
        "document_status": "Estado del documento",
        "enabled": "Habilitada",
        "evidence_key": "Clave de evidencia",
        "excluded_service_linked_roles": "Roles vinculados a servicio excluidos",
        "federation": "Federación",
        "identities": "Identidades",
        "is_audit_identity": "Identidad de auditoría",
        "kind": "Tipo",
        "last_use": "Último uso",
        "mfa_active": "MFA activo",
        "name": "Nombre",
        "ok": "Correcto",
        "owner": "Propietario",
        "password": "Contraseña",
        "password_policy": "Política de contraseñas",
        "policies": "Políticas",
        "proposed_class": "Clase propuesta",
        "roles": "Roles",
        "saml": "SAML",
        "scope_observation": "Observación de alcance",
        "status": "Estado",
        "active": "Activa",
        "users": "Usuarios",
    },
}


# A plain text cell, or a text cell shown as a pill.
TableCell = str | ToneCell


@dataclass(frozen=True)
class ReadableTable:
    caption: str
    headers: tuple[str, ...]
    rows: tuple[tuple[TableCell, ...], ...]  # at most the row cap
    total: int  # rows the facts hold, shown or not


ViewBuilder = Callable[[Mapping[str, Any], ProjectLanguage, int], tuple[ReadableTable, ...]]

# Chosen views by item id. Later tickets add views here; the generic table covers the rest.
VIEWS: dict[str, ViewBuilder] = {}
VIEWS["4.6"] = credential_age_view
VIEWS["4.7"] = inactive_identities_view


def readable_tables(
    item_id: str, facts: Mapping[str, Any], language: ProjectLanguage, row_cap: int
) -> tuple[ReadableTable, ...]:
    view = VIEWS.get(item_id)
    if view is not None:
        return view(facts, language, row_cap)
    return generic_tables(facts, language, row_cap)


def generic_tables(
    facts: Mapping[str, Any], language: ProjectLanguage, row_cap: int
) -> tuple[ReadableTable, ...]:
    tables: list[ReadableTable] = []
    for name, value in facts.items():
        base = _label(name.rpartition(":")[2], language)
        if _is_records(value):
            tables.extend(_present(_record_table(base, value, language, row_cap)))
            continue
        if not isinstance(value, Mapping):
            continue
        for key, part in value.items():
            if _is_records(part):
                caption = f"{base}{PATH_SEPARATOR}{_label(key, language)}"
                tables.extend(_present(_record_table(caption, part, language, row_cap)))
        scalars = {key: part for key, part in value.items() if not _is_records(part)}
        tables.extend(_present(_field_table(base, scalars, language, row_cap)))
    return tuple(tables)


def _present(table: ReadableTable | None) -> tuple[ReadableTable, ...]:
    return () if table is None else (table,)


def _is_records(value: object) -> bool:
    return (
        isinstance(value, (list, tuple))
        and len(value) > 0
        and all(isinstance(record, Mapping) for record in value)
    )


def _flatten(
    record: Mapping[str, Any], language: ProjectLanguage, prefix: str = ""
) -> list[tuple[str, Any]]:
    pairs: list[tuple[str, Any]] = []
    for key, value in record.items():
        label = _label(key, language)
        path = f"{prefix}{PATH_SEPARATOR}{label}" if prefix else label
        if isinstance(value, Mapping):
            pairs.extend(_flatten(value, language, path))
        else:
            pairs.append((path, value))
    return pairs


def _record_table(
    caption: str,
    records: Sequence[Mapping[str, Any]],
    language: ProjectLanguage,
    row_cap: int,
) -> ReadableTable | None:
    flat = [dict(_flatten(record, language)) for record in records]
    columns: dict[str, None] = {}
    for pairs in flat:
        columns.update(dict.fromkeys(pairs))
    if not columns:
        return None
    rows = tuple(
        tuple(_cell(pairs[column], language) if column in pairs else EMPTY for column in columns)
        for pairs in flat[:row_cap]
    )
    return ReadableTable(caption, tuple(columns), rows, len(records))


def _field_table(
    caption: str, scalars: Mapping[str, Any], language: ProjectLanguage, row_cap: int
) -> ReadableTable | None:
    pairs = _flatten(scalars, language)
    if not pairs:
        return None
    rows = tuple((path, _cell(value, language)) for path, value in pairs[:row_cap])
    headers = (
        engine_text("report.table.field", language),
        engine_text("report.table.value", language),
    )
    return ReadableTable(caption, headers, rows, len(pairs))


def _cell(value: Any, language: ProjectLanguage) -> str:
    if isinstance(value, bool):
        return engine_text("report.table.yes" if value else "report.table.no", language)
    if value is None:
        return EMPTY
    if isinstance(value, (int, float)):
        return _text(str(value))
    if isinstance(value, str):
        return _text(value) or EMPTY
    if isinstance(value, (list, tuple)):
        if not value:
            return EMPTY
        if any(isinstance(part, (Mapping, list, tuple)) for part in value):
            return engine_text("report.table.entries", language, count=len(value))
        return ", ".join(_cell(part, language) for part in value)
    if isinstance(value, Mapping):
        return engine_text("report.table.entries", language, count=len(value))
    return _text(str(value)) or EMPTY


def _label(key: object, language: ProjectLanguage) -> str:
    known = KEY_LABELS.get(language, {}).get(str(key))
    if known is not None:
        return _text(known)
    text = " ".join(_CAMEL_BOUNDARY.sub(" ", str(key)).replace("_", " ").split())
    return _text(text[:1].upper() + text[1:]) or EMPTY


def _text(value: str) -> str:
    # The same masking as the item page text: untrusted controls removed, then credentials and
    # machine paths masked and checked by the model gate. A leak raises PrivacyLeakError, and
    # the report then gives the note instead of the table.
    return mask_for_model(neutralize_untrusted(sanitize_text(value))).replace("\n", " ").strip()


# Imported last: views_identity reads ReadableTable and the helpers above.
from drystone.report.views_identity import IDENTITY_VIEWS  # noqa: E402

VIEWS.update(IDENTITY_VIEWS)
