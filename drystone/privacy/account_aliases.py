"""Project-local aliases for foreign AWS accounts in tool responses."""

from __future__ import annotations

import fcntl
import json
import os
import re
import stat
from pathlib import Path

from drystone.project.snapshots import current_snapshot

_ACCOUNT = re.compile(r"(?<![A-Za-z0-9-])\d{12}(?![A-Za-z0-9-])")
_ARN = re.compile(r"(arn:[^\s:]+:[^\s:]*:[^\s:]*:)(\d{12})(?=[:/])")
_CITATION_ACCOUNT = re.compile(r"(?<![A-Za-z0-9-])\d{12}(?=-[A-Za-z])")
_ALIAS = re.compile(r"external-account-([a-z]+)|management-account")
_REFERENCE = re.compile(r"\[\[(?:evidence|file):[^\]\n]+\]\]")
_INVENTORY_CACHE: dict[Path, tuple[tuple[str, ...], frozenset[str]]] = {}
_EMAIL = re.compile(r"(?<![\w.%+-])[\w.%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _letters(index: int) -> str:
    result = ""
    while True:
        index, remainder = divmod(index, 26)
        result = chr(65 + remainder) + result
        if index == 0:
            return result
        index -= 1


def _management(directory: Path) -> str | None:
    try:
        view = current_snapshot(directory)
        entry, _ = view["organizations/organization", "global"]
        value = entry.data.get("management_account_id")
        return value if isinstance(value, str) and _ACCOUNT.fullmatch(value) else None
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def mask_tool_accounts(text: str, directory: Path, own: str, language: str) -> str:
    """Mask response text; append new IDs under an exclusive project-local lock."""
    text = _EMAIL.sub("<email>", text)
    foreign = (
        set(_ACCOUNT.findall(text))
        | set(_CITATION_ACCOUNT.findall(text))
        | {account for _, account in _ARN.findall(text)}
    ) - {own}
    if not foreign:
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
                parts.append(_ACCOUNT.sub(opaque, _CITATION_ACCOUNT.sub(opaque, reference[0])))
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
    """Resolve opaque account segments of citations inside the project boundary."""
    _check_directory(directory)
    path = directory / "account-aliases.json"
    _check_map(path)
    aliases = json.loads(path.read_text())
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
    return _ALIAS.sub(lambda match: lookup.get(match[0], match[0]), text)
