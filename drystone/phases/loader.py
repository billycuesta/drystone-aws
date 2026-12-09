"""Phase catalog registry and package-resource loader."""

import logging
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path

from pydantic import BaseModel, ConfigDict, TypeAdapter

from drystone.phases.models import CatalogError, Item, Phase, PhaseTranslation

_LOG = logging.getLogger(__name__)
_TRANSLATION_FILE = TypeAdapter(dict[str, PhaseTranslation])

_PHASES = (
    (1, "Inventory"),
    (2, "Internet exposure"),
    (3, "Network and segmentation"),
    (4, "IAM and user management"),
    (5, "Permissions"),
    (6, "Compute resources"),
    (7, "Data and secrets"),
    (8, "Attack paths"),
    (9, "Logging and detection"),
)


def catalog_directory() -> Traversable:
    return files("drystone.phases") / "catalog"


def _load_file(path: Traversable) -> Phase:
    try:
        phase = Phase.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CatalogError(f"{path.name}: {exc}") from exc
    if path.name != f"{phase.id}.json":
        raise CatalogError(f"{path.name}: filename does not match phase id {phase.id}")
    return phase


def _load_translation(path: Traversable, phases: dict[str, Phase]) -> dict[str, PhaseTranslation]:
    try:
        translated = _TRANSLATION_FILE.validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CatalogError(f"{path.name}: {exc}") from exc

    for phase_id, titles in translated.items():
        if phase_id not in phases:
            raise CatalogError(f"{path.name}: unknown phase: {phase_id}")
        item_ids = {item.id for item in phases[phase_id].items}
        for item_id in titles.items:
            if item_id not in item_ids:
                raise CatalogError(f"{path.name}: unknown item: {item_id} in {phase_id}")

    missing_phases = []
    missing_items = []
    for phase in phases.values():
        titles = translated.get(phase.id)
        if titles is None or titles.title is None:
            missing_phases.append(phase.id)
        missing_items.extend(
            item.id for item in phase.items if titles is None or item.id not in titles.items
        )
    if missing_phases or missing_items:
        _LOG.warning(
            "%s: missing phase titles: %s; missing item titles: %s",
            path.name,
            ", ".join(missing_phases) or "none",
            ", ".join(missing_items) or "none",
        )
    return translated


@dataclass(frozen=True)
class _Catalog:
    phases: dict[str, Phase]
    translations: dict[str, dict[str, PhaseTranslation]]


def _load_catalog(directory: Traversable) -> _Catalog:
    phases = {}
    for path in sorted(directory.iterdir(), key=lambda resource: resource.name):
        if path.name.startswith("phase-") and path.name.endswith(".json") and path.is_file():
            phase = _load_file(path)
            if phase.id in phases:
                raise CatalogError(f"{path.name}: duplicate phase id {phase.id}")
            phases[phase.id] = phase

    translations = {}
    translation_dir = directory.joinpath("translations")
    if translation_dir.is_dir():
        for path in sorted(translation_dir.iterdir(), key=lambda resource: resource.name):
            if path.name.endswith(".json") and path.is_file():
                translations[path.name.removesuffix(".json")] = _load_translation(path, phases)
    return _Catalog(phases, translations)


def validate_catalog_directory(directory: str | Traversable) -> tuple[Phase, ...]:
    """Validate phases and translation files, logging any gaps in translated titles."""
    resource = Path(directory) if isinstance(directory, str) else directory
    if not resource.is_dir():
        return ()
    return tuple(_load_catalog(resource).phases.values())


@lru_cache(maxsize=1)
def _catalog() -> _Catalog:
    return _load_catalog(catalog_directory())


class PhaseInfo(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    number: int
    id: str
    title: str
    available: bool


def list_phases() -> tuple[PhaseInfo, ...]:
    available = _catalog().phases
    return tuple(
        PhaseInfo(number=n, id=f"phase-{n}", title=title, available=f"phase-{n}" in available)
        for n, title in _PHASES
    )


def get_phase(phase_id: str) -> Phase:
    if phase_id not in {f"phase-{n}" for n, _ in _PHASES}:
        raise CatalogError(f"unknown phase: {phase_id}")
    try:
        return _catalog().phases[phase_id]
    except KeyError as exc:
        raise CatalogError(f"phase is not available: {phase_id}") from exc


def get_item(item_id: str) -> Item:
    number = item_id.split(".", 1)[0]
    phase = get_phase(f"phase-{number}")
    for item in phase.items:
        if item.id == item_id:
            return item
    raise CatalogError(f"unknown item: {item_id}")


def _phase_translation(phase_id: str, language: str) -> PhaseTranslation | None:
    if language == "en":
        return None
    return _catalog().translations.get(language, {}).get(phase_id)


def get_phase_title(phase_id: str, language: str) -> str:
    """Return a display title, falling back to the English catalog."""
    phase = get_phase(phase_id)
    translated = _phase_translation(phase.id, language)
    if translated is not None and translated.title is not None:
        return translated.title
    return phase.title


def _normalize_alias(value: str) -> str:
    decomposed = unicodedata.normalize("NFD", value.casefold())
    folded = "".join(char for char in decomposed if not unicodedata.combining(char))
    return " ".join(folded.split())


def matching_phase_ids(selector: str | int, language: str) -> tuple[str, ...]:
    """Find available phases by ID, number or title; callers must reject multiple matches."""
    phases = tuple(info for info in list_phases() if info.available)
    if any(selector == info.id for info in phases):
        # An exact canonical ID must still work when a title collides with it.
        return (str(selector),)
    query = _normalize_alias(str(selector))
    matches = []
    for info in phases:
        aliases = (
            info.id,
            str(info.number),
            f"fase {info.number}",
            f"phase {info.number}",
            f"phase_{info.number}",
            get_phase_title(info.id, "en"),
            get_phase_title(info.id, language),
        )
        if any(query == _normalize_alias(alias) for alias in aliases):
            matches.append(info.id)
    return tuple(matches)


def get_item_title(item_id: str, language: str) -> str:
    """Return a display title, falling back to the English catalog."""
    item = get_item(item_id)
    phase_id = f"phase-{item.id.split('.', 1)[0]}"
    translated = _phase_translation(phase_id, language)
    return translated.items.get(item.id, item.title) if translated is not None else item.title
