"""Persistent AI backend, model and response-language configuration.

API keys and other credentials are never persisted by Drystone.
"""

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator


class ConfigError(ValueError):
    """Raised when the AI configuration file cannot be parsed or validated."""


_KEY_LOOKING_VALUE = re.compile(
    r"(?i)(sk-ant-[a-z0-9_-]+|api[_-]?key|access[_-]?token|secret|credential)"
)
_LOCALE = re.compile(r"^([a-z]{2,3})(?:[_-][a-z]{2})?(?:\.[a-z0-9_-]+)?(?:@[a-z0-9_-]+)?$", re.I)
RESPONSE_STYLES = ("executive", "auditor", "teaching")
DEFAULT_STYLE = "teaching"

LANGUAGE_NAMES = {
    "en": "English",
    "es": (
        "Spanish from Spain (castellano peninsular): use tú and vosotros; "
        "never use voseo or Latin American forms"
    ),
    "fr": "French",
    "de": "German",
    "it": "Italian",
    "pt": "Portuguese",
    "ca": "Catalan",
    "nl": "Dutch",
    "ja": "Japanese",
    "zh": "Chinese",
}


class SigningConfig(BaseModel):
    """Optional evidence hash signing configuration."""

    model_config = ConfigDict(extra="forbid")

    method: Literal["gpg"] | None = None
    key_id: str | None = None

    @field_validator("key_id")
    @classmethod
    def reject_option_injection(cls, value: str | None) -> str | None:
        if value is not None and value.startswith("-"):
            raise ValueError("signing.key_id must not start with '-'")
        return value


class AIConfig(BaseModel):
    """AI backend selection stored on disk."""

    model_config = ConfigDict(extra="forbid")

    backend: Literal["claude-code", "anthropic-api"] = "claude-code"
    model: str | None = None
    language: str | None = None
    style: str = DEFAULT_STYLE

    @field_validator("style")
    @classmethod
    def require_supported_style(cls, value: str) -> str:
        if value not in RESPONSE_STYLES:
            raise ValueError("style must be a supported response style")
        return value

    @field_validator("language")
    @classmethod
    def require_supported_language(cls, value: str | None) -> str | None:
        if value is not None and value not in LANGUAGE_NAMES:
            raise ValueError("language must be a supported short alphabetic code")
        return value


def configured_setting(
    previous: AIConfig | None, setting: Literal["language", "style"], default: str
) -> str:
    """Use a saved language or style when present, otherwise the supplied default."""
    value = getattr(previous, setting) if previous is not None else None
    return value or default


def default_language() -> str:
    """Use a recognized system locale, never raw environment text in a prompt."""
    locale = os.environ.get("LC_ALL") or os.environ.get("LANG", "")
    match = _LOCALE.fullmatch(locale)
    code = match.group(1).lower() if match else "en"
    return code if code in LANGUAGE_NAMES else "en"


def language_name(code: str | None) -> str:
    """Return a fixed, safe language name for automatic explanations."""
    chosen = code if code is not None else default_language()
    try:
        return LANGUAGE_NAMES[chosen]
    except KeyError as exc:
        raise ValueError("unsupported AI response language") from exc


def _assert_no_key_looking_values(config: AIConfig) -> None:
    for field, value in config.model_dump(exclude_none=True).items():
        if isinstance(value, str) and _KEY_LOOKING_VALUE.search(value):
            raise ConfigError(f"Refusing to persist key-looking value in AI config field {field!r}")


def config_path() -> Path:
    """Return the Drystone AI config file path."""

    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base).expanduser() if base else Path.home() / ".config"
    return root / "drystone" / "config.json"


def _read_payload(target: Path) -> dict[str, Any]:
    return json.loads(target.read_text(encoding="utf-8"))


def load_config(path: Path | None = None) -> AIConfig | None:
    """Load AI configuration, returning None when the file is absent."""

    target = path or config_path()
    if not target.exists():
        return None
    try:
        payload = _read_payload(target)
        if not isinstance(payload, dict):
            raise ValueError("configuration must be a JSON object")
        payload.pop("signing", None)
        return AIConfig.model_validate(payload)
    except (OSError, json.JSONDecodeError, ValidationError, ValueError) as exc:
        raise ConfigError(f"Invalid AI configuration at {target}: {exc}") from exc


def load_signing_config(path: Path | None = None) -> SigningConfig:
    target = path or config_path()
    if not target.exists():
        return SigningConfig()
    try:
        payload = _read_payload(target)
        if not isinstance(payload, dict):
            raise ValueError("configuration must be a JSON object")
        return SigningConfig.model_validate(payload.get("signing") or {})
    except (OSError, json.JSONDecodeError, ValidationError, ValueError) as exc:
        raise ConfigError(f"Invalid signing configuration at {target}: {exc}") from exc


def save_config(config: AIConfig, path: Path | None = None) -> Path:
    """Atomically save AI configuration with private file permissions."""

    _assert_no_key_looking_values(config)
    target = path or config_path()
    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    target.parent.chmod(0o700)
    existing: dict[str, Any] = {}
    if target.exists():
        try:
            existing = _read_payload(target)
        except (OSError, json.JSONDecodeError):
            existing = {}
    payload_data = config.model_dump(exclude_none=True)
    if "signing" in existing:
        payload_data["signing"] = existing["signing"]
    payload = json.dumps(payload_data, indent=2, sort_keys=True) + "\n"
    fd, temp_name = tempfile.mkstemp(prefix=".config.", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
        target.chmod(0o600)
    except Exception:
        try:
            Path(temp_name).unlink(missing_ok=True)
        finally:
            raise
    return target
