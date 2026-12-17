"""Project-local aliases for foreign AWS accounts in tool responses."""

from __future__ import annotations

import fcntl
import json
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from drystone.project.snapshots import current_snapshot

_ACCOUNT = re.compile(r"(?<![A-Za-z0-9-])\d{12}(?![A-Za-z0-9-])")
_ARN = re.compile(r"(arn:[^\s:]+:[^\s:]*:[^\s:]*:)(\d{12})(?=[:/])")
_CITATION_ACCOUNT = re.compile(r"(?<![A-Za-z0-9-])\d{12}(?=-[A-Za-z])")
# The report alias of the project's own account. Citations in chat use it too.
OWN_ALIAS = "<ACCOUNT_1>"
_ALIAS = re.compile(r"external-account-([a-z]+)|management-account|" + re.escape(OWN_ALIAS))
_REFERENCE = re.compile(r"\[\[(?:evidence|file):[^\]\n]+\]\]")
_INVENTORY_CACHE: dict[Path, tuple[tuple[str, ...], frozenset[str]]] = {}
_EMAIL = re.compile(r"(?<![\w.%+-])[\w.%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_ORGANIZATION = re.compile(r"(?<![A-Za-z0-9-])o-[a-z0-9]{10,32}(?![A-Za-z0-9-])")
# Account ids inside citation tokens, including a snapshot name's leading id. The
# lookbehind keeps the timestamp of a snapshot name (`...T<digits>Z`) out.
_REFERENCE_ACCOUNT = re.compile(r"(?<![\dT])\d{12}(?!\d)")


def _letters(index: int) -> str:
    result = ""
    while True:
        index, remainder = divmod(index, 26)
        result = chr(65 + remainder) + result
        if index == 0:
            return result
        index -= 1


def _mask_organization(text: str, language: str) -> str:
    """Mask organization ids like the management account; ARN resources keep their prefix."""

    def label(match: re.Match[str]) -> str:
        if match.start() > 0 and match.string[match.start() - 1] == "/":
            return "organization-id"
        return "id de organización" if language == "es" else "organization id"

    return _ORGANIZATION.sub(label, text)


def _management(directory: Path) -> str | None:
    try:
        view = current_snapshot(directory)
        entry, _ = view["organizations/organization", "global"]
        value = entry.data.get("management_account_id")
        return value if isinstance(value, str) and _ACCOUNT.fullmatch(value) else None
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def mask_tool_accounts(
    text: str,
    directory: Path,
    own: str,
    language: str,
    allowed_emails: frozenset[str] = frozenset(),
) -> str:
    """Mask response text; append new IDs under an exclusive project-local lock.

    Email addresses become <email> unless they are in allowed_emails, the SNS destinations
    that a detail request may show. Every other address stays masked.
    """
    text = _EMAIL.sub(lambda match: match[0] if match[0] in allowed_emails else "<email>", text)
    text = _mask_organization(text, language)
    references = _REFERENCE.findall(text)
    foreign = (
        set(_ACCOUNT.findall(text))
        | set(_CITATION_ACCOUNT.findall(text))
        | {account for _, account in _ARN.findall(text)}
        | {account for reference in references for account in _REFERENCE_ACCOUNT.findall(reference)}
    ) - {own}
    own_references = any(own in reference for reference in references)
    if not foreign and not own_references:
        return text
    directory.mkdir(parents=True, exist_ok=True)
    _check_directory(directory)
    path = directory / "account-aliases.json"
    lock = directory / ".account-aliases.lock"
    with lock.open("a+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            if path.exists() or path.is_symlink():
                _check_map(path)
            aliases = json.loads(path.read_text()) if path.exists() else []
            if not isinstance(aliases, list) or any(
                not isinstance(value, str) or not _ACCOUNT.fullmatch(value) for value in aliases
            ):
                raise ValueError("Invalid local account aliases")
            manager_file = directory / ".account-alias-manager"
            if manager_file.exists() or manager_file.is_symlink():
                _check_map(manager_file)
                manager = manager_file.read_text()
                if not _ACCOUNT.fullmatch(manager):
                    raise ValueError("Invalid local management account alias")
            else:
                manager = _management(directory)
                if manager and manager != own:
                    fd = os.open(manager_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "w") as output:
                        output.write(manager)
            added_manager = bool(manager and manager != own and manager not in aliases)
            if added_manager:
                if aliases:
                    aliases.append(manager)
                else:
                    aliases.insert(0, manager)
            # Inventory-known snapshot IDs get letters in sorted order before later
            # unseen accounts receive the next letter in discovery order.
            inventoried = _inventoried_accounts(directory)
            new = sorted(inventoried - {own, manager} - set(aliases))
            new.extend(sorted(foreign - set(aliases) - set(new)))
            if new or added_manager:
                aliases.extend(new)
                temporary = directory / ".account-aliases.tmp"
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as output:
                    json.dump(aliases, output)
                os.replace(temporary, path)
            labels = {
                account: (
                    ("cuenta de gestión" if language == "es" else "management account")
                    if account == manager
                    else ("cuenta externa " if language == "es" else "external account ")
                    + _letters(index - (manager in aliases[:index]))
                )
                for index, account in enumerate(aliases)
            }

            def replace(segment: str) -> str:
                segment = _ARN.sub(
                    lambda match: (
                        match[1]
                        + (
                            "management-account"
                            if match[2] == manager
                            else "external-account-"
                            + _letters(
                                aliases.index(match[2])
                                - (manager in aliases[: aliases.index(match[2])])
                            ).lower()
                        )
                        if match[2] in labels
                        else match[0]
                    ),
                    segment,
                )
                segment = _CITATION_ACCOUNT.sub(
                    lambda match: (
                        (
                            "management-account"
                            if match[0] == manager
                            else "external-account-"
                            + _letters(
                                aliases.index(match[0])
                                - (manager in aliases[: aliases.index(match[0])])
                            ).lower()
                        )
                        if match[0] in labels
                        else match[0]
                    ),
                    segment,
                )
                return _ACCOUNT.sub(lambda match: labels.get(match[0], match[0]), segment)

            def opaque(match: re.Match[str]) -> str:
                account = match[0]
                if account == own:
                    return OWN_ALIAS
                if account == manager:
                    return "management-account"
                if account in aliases:
                    index = aliases.index(account) - (manager in aliases[: aliases.index(account)])
                    return "external-account-" + _letters(index).lower()
                return account

            parts = []
            end = 0
            for reference in _REFERENCE.finditer(text):
                parts.append(replace(text[end : reference.start()]))
                parts.append(_REFERENCE_ACCOUNT.sub(opaque, reference[0]))
                end = reference.end()
            parts.append(replace(text[end:]))
            return "".join(parts)
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _inventoried_accounts(directory: Path) -> set[str]:
    snapshots = directory / "snapshots"
    names = (
        tuple(
            sorted(
                child.name
                for child in snapshots.iterdir()
                if child.is_dir() and not child.is_symlink()
            )
        )
        if snapshots.is_dir() and not snapshots.is_symlink()
        else ()
    )
    cached = _INVENTORY_CACHE.get(directory)
    if cached and cached[0] == names:
        return set(cached[1])
    accounts: set[str] = set()
    for name in names:
        accounts.update(_ACCOUNT.findall(name))
        accounts.update(_CITATION_ACCOUNT.findall(name))
    try:
        view = current_snapshot(directory)
        if view:
            for entry, _ in view.values():
                accounts.update(_ACCOUNT.findall(json.dumps(entry.data, ensure_ascii=False)))
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    _INVENTORY_CACHE[directory] = (names, frozenset(accounts))
    return accounts


def _check_directory(directory: Path) -> None:
    if directory.is_symlink() or stat.S_IMODE(directory.stat().st_mode) & 0o077:
        raise ValueError("Unsafe local account alias directory")


def _check_map(path: Path) -> None:
    if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError("Unsafe local account alias map")


def resolve_account_aliases(text: str, directory: Path) -> str:
    """Resolve alias segments of citations inside the project boundary."""
    _check_directory(directory)
    path = directory / "account-aliases.json"
    if path.exists() or path.is_symlink():
        _check_map(path)
        aliases = json.loads(path.read_text())
    else:
        aliases = []
    manager_file = directory / ".account-alias-manager"
    if manager_file.exists() or manager_file.is_symlink():
        _check_map(manager_file)
        manager = manager_file.read_text()
        if not _ACCOUNT.fullmatch(manager):
            raise ValueError("Invalid local management account alias")
    else:
        manager = _management(directory)
    external = [account for account in aliases if account != manager]
    lookup = {
        f"external-account-{_letters(index).lower()}": account
        for index, account in enumerate(external)
    }
    if manager in aliases:
        lookup["management-account"] = manager
    if OWN_ALIAS in text and (own := _own_account(directory)):
        lookup[OWN_ALIAS] = own
    return _ALIAS.sub(lambda match: lookup.get(match[0], match[0]), text)


def _own_account(directory: Path) -> str | None:
    from drystone.project.store import ProjectError, load_project

    try:
        return load_project(directory.name, base=directory.parent).account_id
    except (ProjectError, OSError, ValueError):
        return None


def has_account_alias(text: str) -> bool:
    return OWN_ALIAS in text or "external-account-" in text or "management-account" in text


def resolve_citation_input(value: Any, directory: Path) -> Any:
    """Resolve alias snapshot or path fields of a citation input to the real evidence reference.

    Inputs without an alias are returned unchanged and the alias map is not read.
    """
    if isinstance(value, str):
        return resolve_account_aliases(value, directory) if has_account_alias(value) else value
    if isinstance(value, Mapping):
        resolved = {
            key: (
                resolve_account_aliases(item, directory)
                if key in {"snapshot", "path"} and isinstance(item, str) and has_account_alias(item)
                else item
            )
            for key, item in value.items()
        }
        return value if resolved == dict(value) else resolved
    return value
