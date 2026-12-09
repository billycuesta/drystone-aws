"""Pure validation for Secrets Manager check options."""

from collections.abc import Mapping, Sequence


class OptionError(ValueError):
    """An option has an unusable shape or value."""


def positive_int(options: Mapping, name: str, default: int) -> int:
    value = options.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= 36500:
        raise OptionError(
            f"{name} must be a positive integer no greater than 36500 (got {value!r})."
        )
    return value


def string_list(options: Mapping, name: str, default: Sequence[str]) -> tuple[str, ...]:
    value = options.get(name, default)
    if (
        not isinstance(value, (list, tuple))
        or not value
        or not all(isinstance(item, str) and item.strip() for item in value)
    ):
        raise OptionError(f"{name} must be a non-empty list of non-empty strings (got {value!r}).")
    normalized = tuple(item.strip() for item in value)
    if len(set(normalized)) != len(normalized):
        raise OptionError(f"{name} must not contain duplicate strings (got {value!r}).")
    return normalized
