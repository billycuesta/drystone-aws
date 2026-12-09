"""Classify KMS key ownership without inferring it from a key ID or ARN."""

from collections.abc import Mapping
from enum import Enum


class KeyOwnership(Enum):
    CUSTOMER = "customer"
    AWS = "aws"
    UNKNOWN = "unknown"


def classify_kms_key(reference: object, keys: object | None) -> tuple[KeyOwnership, bool]:
    """Return ownership and whether collected KMS metadata was consulted."""
    if not isinstance(reference, str) or not reference.strip():
        return KeyOwnership.UNKNOWN, False
    value = reference.strip()
    lowered = value.casefold()
    if lowered.startswith("aws/"):
        return KeyOwnership.AWS, False
    alias = None
    if lowered.startswith("alias/"):
        alias = lowered
    elif lowered.startswith("arn:"):
        parts = lowered.split(":", 5)
        if (
            len(parts) == 6
            and parts[2] == "kms"
            and len(parts[4]) == 12
            and parts[4].isdigit()
            and parts[5].startswith("alias/")
        ):
            alias = parts[5]
    if alias is not None:
        return (
            KeyOwnership.AWS if alias.startswith("alias/aws/") else KeyOwnership.CUSTOMER,
            False,
        )
    if not isinstance(keys, (list, tuple)):
        return KeyOwnership.UNKNOWN, False
    matching = [
        item
        for item in keys
        if isinstance(item, Mapping) and (item.get("Arn") == value or item.get("KeyId") == value)
    ]
    managers = {
        item.get("KeyManager")
        for item in matching
        if item.get("Status") == "collected" and isinstance(item.get("KeyManager"), str)
    }
    if len(matching) != 1 or managers not in ({"AWS"}, {"CUSTOMER"}):
        return KeyOwnership.UNKNOWN, True
    return KeyOwnership(next(iter(managers)).casefold()), True
