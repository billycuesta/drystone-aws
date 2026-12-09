"""Deterministic proposals from stored phase evidence; the auditor decides their fate."""

import logging
import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.certificates import GLOBAL_KEYS as GLOBAL_CERTIFICATE_KEYS
from drystone.facts.edge_protection import GLOBAL_KEYS as GLOBAL_EDGE_KEYS
from drystone.facts.exposure import ADDRESSES, INSTANCES, exposure_fact
from drystone.facts.exposure import ITEM_FACTS as EXPOSURE_ITEMS
from drystone.facts.exposure import SOURCE_KEYS as EXPOSURE_SOURCES
from drystone.facts.iam.authentication import authentication
from drystone.facts.iam.credentials import _listed_keys, credentials
from drystone.facts.iam.iam_credentials import KEY_SLOTS, ROOT_USER, credential_report_rows
from drystone.facts.iam.iam_entities import iter_entities
from drystone.facts.iam.identities import AUTH, MANAGED, REPORT, identities
from drystone.facts.iam.inactivity import (
    DEFAULT_INACTIVITY_DAYS,
    age_in_days,
    parse_credential_date,
)
from drystone.facts.iam.password_policy import PASSWORD_POLICY_KEY
from drystone.facts.public_storage import BACKUP_TYPES
from drystone.facts.public_storage import GLOBAL_KEYS as GLOBAL_STORAGE_KEYS
from drystone.facts.segmentation import ITEM_FACTS, SOURCE_KEYS, segmentation_fact
from drystone.facts.segmentation_security_groups import (
    GROUP_INVENTORY,
    with_security_group_inventory,
)
from drystone.logbook.citations import Citation, SnapshotCitation, read_snapshot_entry
from drystone.logbook.models import FindingSeverity, ProposedFinding, SnapshotCollected
from drystone.logbook.store import LogbookView, append
from drystone.mcp.audit_identity import AuditIdentity, resolve_audit_identity
from drystone.mcp.i18n import engine_text
from drystone.mcp.scribe.privacy import safe_snapshot_citation, safe_text
from drystone.project.models import NO_FRAMEWORK, ProjectLanguage, resolve_project_language
from drystone.project.snapshots import SnapshotView, current_linked_inventory, current_snapshot
from drystone.project.store import ProjectError, load_project

WEAK_PASSWORD_POLICY = "weak_password_policy"
PASSWORD_POLICY_EVIDENCE = (PASSWORD_POLICY_KEY, "global")
_PHASE = "phase-4"
_ITEM = "4.5"
_LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class _PasswordBaseline:
    description_key: str
    min_length: int
    reuse_count: int
    # Each control is satisfied if any of its settings is explicitly required.
    complexity: tuple[tuple[str, tuple[str, ...]], ...]
    max_age: int | None = None


_UPPER = "RequireUppercaseCharacters"
_LOWER = "RequireLowercaseCharacters"
_NUMBERS = ("numbers", ("RequireNumbers",))
_DEFAULT_BASELINE = _PasswordBaseline(
    "default_baseline",
    14,
    24,
    (
        ("uppercase", (_UPPER,)),
        ("lowercase", (_LOWER,)),
        _NUMBERS,
        ("symbols", ("RequireSymbols",)),
    ),
)
_PASSWORD_BASELINES = {
    NO_FRAMEWORK: _DEFAULT_BASELINE,
    "PCI DSS v4.0.1": _PasswordBaseline(
        "pci_baseline", 12, 4, (("letters", (_UPPER, _LOWER)), _NUMBERS), max_age=90
    ),
}
_MISSING_BASELINE = {
    "en": "No password policy baseline is defined for %s; the predefined rule was skipped.",
    "es": "No hay una línea base de contraseñas definida para %s; se omitió la regla predefinida.",
}


MFA_NOT_ENFORCED = "mfa_not_enforced"
INACTIVE_USERS = "users_that_do_not_sign_in"
STALE_KEYS = "access_keys_not_rotated"
DIRECT_POLICIES = "policies_attached_directly_to_users"
_DEVICES = "iam/mfa_devices"
_KEYS = "iam/access_key_last_used"
_CATEGORIES: dict[str, tuple[str, FindingSeverity, tuple[str, ...]]] = {
    MFA_NOT_ENFORCED: ("4.4", "high", (REPORT, _DEVICES, AUTH, MANAGED)),
    INACTIVE_USERS: ("4.7", "medium", (AUTH, REPORT, _KEYS)),
    STALE_KEYS: ("4.6", "medium", (REPORT, _KEYS, AUTH)),
    DIRECT_POLICIES: ("4.2", "low", (AUTH,)),
}
_EXPOSURE_CATEGORIES = {
    "admin_port_effective_exposure": "admin_ports",
    "data_port_effective_exposure": "data_ports",
}
_SEGMENTATION_CATEGORIES: dict[str, tuple[str, FindingSeverity]] = {
    "default_vpc_with_resources": ("3.1", "low"),
    "nacl_deny_shadowed": ("3.2", "medium"),
    "security_group_ingress_all_vpc": ("3.3", "medium"),
    "unrestricted_security_group_egress": ("3.4", "low"),
    "default_security_group_in_use_or_with_rules": ("3.6", "low"),
    "deleted_route_target": ("3.7", "low"),
    "main_route_table_internet_egress": ("3.7", "medium"),
    "endpoint_full_access_policy": ("3.9", "low"),
}
_USER_NAME = re.compile(r"[a-zA-Z0-9_+=,.@-]{1,64}")
_USER_ARN = re.compile(r"arn:[\w-]+:iam::[0-9]{12}:user/(?:[^/\s]+/)*([^/\s]+)")


@dataclass(frozen=True)
class AffectedCredential:
    user: str
    kind: str = "user"
    slot: str = ""
    days: int | None = None
    date: str = ""
    key_fingerprint: str = ""


@dataclass
class CategoryEvidence:
    # An absent observation is unknown, unless complete coverage proves removal.
    affected: dict[tuple[str, str], AffectedCredential] = field(default_factory=dict)
    clear: set[tuple[str, str]] = field(default_factory=set)
    inventory: set[str] | None = None
    complete_keys: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    policy_status: str = ""
    policy_incomplete: bool = False

    def changed_from(self, before: "CategoryEvidence") -> bool:
        if self.affected.keys() - before.affected.keys():
            return True
        for subject, prior in before.affected.items():
            if subject in self.clear:
                return True
            current = self.affected.get(subject)
            if current is None:
                owner = subject[0]
                if owner in self.complete_keys or (
                    self.inventory is not None and owner not in self.inventory
                ):
                    return True
            elif (
                prior.key_fingerprint
                and current.key_fingerprint
                and prior.key_fingerprint != current.key_fingerprint
            ):
                return True
            elif (
                prior.kind == "inactive_key"
                and prior.date
                and current.date
                and prior.date != current.date
            ):
                return True  # Both snapshots identify a replacement, not a gap.
        return False


def _weaknesses(
    entry: EvidenceEntry | None, baseline: _PasswordBaseline = _DEFAULT_BASELINE
) -> dict[str, bool]:
    """Map readable controls to weakness flags. An unknown control has no flag."""
    if entry is None:
        return {}
    fact = credentials({PASSWORD_POLICY_KEY: entry})["password_policy"]
    if fact["status"] == "absent":
        return {"not_configured": True}
    fields = fact["fields"]
    failures = {}
    for control, settings in baseline.complexity:
        flags = tuple(fields.get(setting) for setting in settings)
        if any(flag is True for flag in flags):
            failures[control] = False
        elif all(flag is False for flag in flags):
            failures[control] = True
    if "MinimumPasswordLength" in fields:
        failures["length"] = fields["MinimumPasswordLength"] < baseline.min_length
    policy = entry.data.get("policy") if isinstance(entry.data, Mapping) else None
    if "PasswordReusePrevention" in fields:
        failures["reuse"] = fields["PasswordReusePrevention"] < baseline.reuse_count
    elif (
        len(failures) == len(baseline.complexity) + 1
        and isinstance(policy, Mapping)
        and "PasswordReusePrevention" not in policy
    ):
        # IAM omits the optional history setting when reuse prevention is disabled.
        # Only infer this from a readable policy, never from a malformed history value.
        failures["reuse"] = True
    if baseline.max_age is not None and isinstance(policy, Mapping):
        expires, age = fields.get("ExpirePasswords"), fields.get("MaxPasswordAge")
        if expires is True and age is not None and age > 0:
            failures["expiry"] = age > baseline.max_age
        elif expires is False and (age == 0 or "MaxPasswordAge" not in policy):
            failures["expiry"] = True
    if failures:
        failures["not_configured"] = False
    return failures


def policy_weaknesses_changed(before: EvidenceEntry | None, after: EvidenceEntry | None) -> bool:
    """Compare affected controls; a coverage loss is not evidence of a fix."""
    old, new = _weaknesses(before), _weaknesses(after)
    return bool(old) and any(
        (weak and old.get(control) is not True) or (not weak and old.get(control) is True)
        for control, weak in new.items()
    )


def password_policy_citation(snapshot: str) -> SnapshotCitation | None:
    key, region = PASSWORD_POLICY_EVIDENCE
    try:
        return SnapshotCitation(snapshot=snapshot, key=key, region=region)
    except ValueError:
        return None  # An entry without safe snapshot provenance cannot support a proposal.


def predefined_sources(category: str | None) -> tuple[str, ...]:
    return _CATEGORIES[category][2] if category in _CATEGORIES else ()


def _saved_evidence(directory: Path, view: SnapshotView, keys: tuple[str, ...]):
    entries, citations = {}, {}
    for key in keys:
        if (observed := view.get((key, "global"))) is None:
            continue
        _, source = observed
        if not safe_snapshot_citation(source, key, "global"):
            continue
        citation = SnapshotCitation(snapshot=source, key=key, region="global")
        entry = read_snapshot_entry(directory, citation)
        if entry is not None and entry.status is CollectionStatus.collected:
            entries[key], citations[key] = entry, citation
    return entries, citations


def _user_arn(name: str, arn: object) -> bool:
    match = _USER_ARN.fullmatch(arn) if isinstance(arn, str) else None
    return match is not None and match[1] == name and _USER_NAME.fullmatch(name) is not None


def _auth_users(entries: Mapping[str, EvidenceEntry]) -> tuple[dict, set[str] | None]:
    if AUTH not in entries:
        return {}, None
    try:
        rows = iter_entities(entries[AUTH].data, [("UserDetailList", "UserName", "user")])
    except TypeError:
        return {}, None
    counts = Counter(row.name for row in rows)
    users = {
        row.name: row.entity
        for row in rows
        if row.readable and counts[row.name] == 1 and _user_arn(row.name, row.entity.get("Arn"))
    }
    return users, set(users) if len(users) == len(rows) else None


def _report_inventory(report) -> set[str] | None:
    if (
        report is not None
        and not report.unusable
        and not report.duplicated
        and all(
            name == ROOT_USER or _user_arn(name, row.get("arn"))
            for name, row in report.rows.items()
        )
    ):
        return set(report.rows) - {ROOT_USER}
    return None


def _agrees_with_user(name, row, auth_users, accounts) -> bool:
    if accounts is not None and name not in accounts:
        return False
    if not _user_arn(name, row.get("arn")):
        return False
    user = auth_users.get(name)
    if user is None:
        return True
    if row.get("arn") != user.get("Arn"):
        return False
    # CreateDate in authorization details independently identifies a recreated user.
    if "CreateDate" in user and "user_creation_time" in row:
        creation = _date(user["CreateDate"])
        return creation is not None and creation == _date(row["user_creation_time"])
    return True


def _mfa_evidence(entries, report, auth_users, accounts) -> CategoryEvidence:
    fact = authentication(entries)
    policy = fact["mfa_policy"]
    result = CategoryEvidence(
        inventory=accounts if accounts is not None else _report_inventory(report),
        sources=set(fact["evidence_keys"]) & set(predefined_sources(MFA_NOT_ENFORCED)),
        policy_status=policy["status"],
        policy_incomplete=policy["coverage"] == "incomplete",
    )
    if report is None:
        return result
    for name, row in report.rows.items():
        if not _agrees_with_user(name, row, auth_users, accounts):
            continue
        subject = (name, "console")
        user = fact["users"][name]
        if user["console_password_enabled"] is False or user["mfa_active"] is True:
            result.clear.add(subject)
        elif user["console_password_enabled"] is True and user["mfa_active"] is False:
            result.affected[subject] = AffectedCredential(name)
    return result


def _date(value: object) -> datetime | None:
    try:
        return parse_credential_date(value)
    except (ValueError, OverflowError):
        return None


def _age(cutoff: datetime, date: datetime | None) -> int | None:
    try:
        return age_in_days(cutoff, date) if date is not None else None
    except (ValueError, OverflowError):
        return None


def _inactive_credential(result, name, slot, eligible, use, earliest, rotation=None):
    subject = (name, slot)
    if eligible is False:
        result.clear.add(subject)
    elif eligible is True:
        if use["status"] == "recorded":
            date = _date(use["date"])
            if date is None or date < earliest:
                return
            days = use["days_ago"]
            if days <= DEFAULT_INACTIVITY_DAYS:
                result.clear.add(subject)
                return
        elif use["status"] == "no recorded use":
            days = None
        else:
            return
        kind = "inactive_console" if slot == "console" else "inactive_key"
        result.affected[subject] = AffectedCredential(
            name, kind, slot, days, rotation.isoformat() if rotation else ""
        )


@dataclass(frozen=True)
class _KeyListing:
    rows: dict[str, list[dict]] | None
    incomplete: set[str]
    unidentified: bool

    def complete_for(self, name: str) -> bool:
        return self.rows is not None and not self.unidentified and name not in self.incomplete

    def active(self, name: str) -> list[dict]:
        return self.rows.get(name, []) if self.rows is not None else []

    def disagrees(self, name: str, flags: list[bool | None]) -> bool:
        count = len(self.active(name))
        return (None not in flags and count > sum(flag is True for flag in flags)) or (
            self.complete_for(name) and count < sum(flag is True for flag in flags)
        )

    def use_disagrees(self, name: str, rotation: datetime | None, use: dict) -> bool:
        if rotation is None:
            return False  # The credential report does not identify keys; do not guess a match.
        keys = self.active(name)
        dates = [key["last_rotation"].get("date") for key in keys]
        matches = [
            key for key, date in zip(keys, dates, strict=True) if date == rotation.isoformat()
        ]
        if not matches:
            return self.complete_for(name) and all(date is not None for date in dates)
        observed = matches[0]["last_use"]
        return (
            len(matches) == 1
            and observed["status"] != "unknown"
            and (
                observed["status"] != use["status"]
                or observed.get("over_age_threshold") != use.get("over_age_threshold")
            )
        )


def _inactivity_evidence(
    entries, report, users, auth_users, accounts, identity
) -> CategoryEvidence:
    result = CategoryEvidence(inventory=accounts, sources={AUTH, REPORT})
    if identity is None or report is None:
        return result
    cutoff = entries[REPORT].collected_at
    listing = _KeyListing(*_listed_keys(entries.get(_KEYS), []))
    for user in users:
        name = user["name"]
        if not _user_arn(name, user["arn"]):
            continue
        if user["is_audit_identity"] is True:
            result.clear.update((name, slot) for slot in ("console", *KEY_SLOTS))
            continue
        row = report.rows.get(name)
        if row is None or not _agrees_with_user(name, row, auth_users, accounts):
            continue
        created = _date(row.get("user_creation_time"))
        age = _age(cutoff, created)
        if age is None:
            continue
        if age < DEFAULT_INACTIVITY_DAYS:
            result.clear.update((name, slot) for slot in ("console", *KEY_SLOTS))
            continue
        password = user["password"]
        _inactive_credential(
            result, name, "console", password["enabled"], password["last_use"], created
        )
        keys = user["access_key_slots"]
        if listing.rows is not None:
            result.sources.add(_KEYS)
        if listing.disagrees(name, [key["active"] for key in keys.values()]):
            continue
        for slot, key in keys.items():
            rotated = _date(row.get(f"access_key_{slot}_last_rotated"))
            if key["active"] is True and (
                (rotated is not None and not created <= rotated <= cutoff)
                or listing.use_disagrees(name, rotated, key["last_use"])
            ):
                continue
            _inactive_credential(
                result, name, slot, key["active"], key["last_use"], rotated or created, rotated
            )
    return result


def _rotation_evidence(entries, report, auth_users, accounts) -> CategoryEvidence:
    fact = credentials({REPORT: entries[REPORT]} if report is not None else {})
    listing = _KeyListing(*_listed_keys(entries.get(_KEYS), []))
    names = set(fact["users"]) | set(listing.rows or ())
    inventory = accounts
    if inventory is None:
        report_inventory = _report_inventory(report)
        if report_inventory is not None or (listing.rows is not None and not listing.unidentified):
            inventory = names
    result = CategoryEvidence(inventory=inventory, sources=set(entries))
    for name in sorted(names | (accounts or set())):
        if not _USER_NAME.fullmatch(name) or (accounts is not None and name not in accounts):
            continue
        row = report.rows.get(name) if report is not None else None
        if row is not None and not _agrees_with_user(name, row, auth_users, accounts):
            continue
        slots = fact["users"].get(name, {}).get("report_key_slots") or {}
        flags = [{"active": True, "inactive": False}.get(key["status"]) for key in slots.values()]
        if slots and listing.disagrees(name, flags):
            continue
        report_complete = bool(slots) and None not in flags
        reported = [
            (slot, key["last_rotation"]) for slot, key in slots.items() if key["status"] == "active"
        ]
        listed_keys = listing.active(name)
        listed = [(str(i), key["last_rotation"]) for i, key in enumerate(listed_keys, 1)]
        list_complete = listing.complete_for(name)
        if (
            report_complete
            and list_complete
            and all(age["status"] == "recorded" for _, age in reported + listed)
            and Counter(age["date"] for _, age in reported)
            != Counter(age["date"] for _, age in listed)
        ):
            continue  # Do not join report slots to listed keys by list position.
        use_listing = list_complete or bool(listed)
        ages = listed if use_listing else reported
        complete = list_complete if listing.rows is not None else report_complete
        created = _date(row.get("user_creation_time")) if row is not None else None
        readable = [
            (slot, age)
            for slot, age in ages
            if age["status"] == "recorded" and (created is None or _date(age["date"]) >= created)
        ]
        if complete and len(readable) == len(ages):
            result.complete_keys.add(name)
        at_date: Counter[str] = Counter()
        for slot, age in readable:
            date = age["date"]
            at_date[date] += 1
            # A numbered report slot alone is not stable if another key is deleted.
            subject = (name, f"{date}#{at_date[date]}")
            if age["over_age_threshold"]:
                kind = "listed_key" if use_listing else "report_key"
                # Only the comparison needs a key identity; prose uses a local ordinal.
                fingerprint = ""
                if use_listing:
                    identifier = listed_keys[int(slot) - 1]["access_key_id"]
                    fingerprint = sha256(identifier.encode(errors="surrogatepass")).hexdigest()
                result.affected[subject] = AffectedCredential(
                    name, kind, slot, age["days_ago"], date, fingerprint
                )
            else:
                result.clear.add(subject)
    return result


def assess_category(
    directory: Path, view: SnapshotView, category: str, identity: AuditIdentity | None = None
) -> tuple[CategoryEvidence, tuple[SnapshotCitation, ...]]:
    entries, citations = _saved_evidence(directory, view, predefined_sources(category))
    auth_users, accounts = _auth_users(entries)
    report = None
    if REPORT in entries:
        try:
            report = credential_report_rows(entries[REPORT].data)
        except TypeError:
            pass
    if category == MFA_NOT_ENFORCED:
        result = _mfa_evidence(entries, report, auth_users, accounts)
    elif category == STALE_KEYS:
        result = _rotation_evidence(entries, report, auth_users, accounts)
    else:
        context = identity.fact_context() if identity else None
        users = identities(entries, audit_identity=context)["users"]
        if category == INACTIVE_USERS:
            result = _inactivity_evidence(entries, report, users, auth_users, accounts, identity)
        else:
            result = CategoryEvidence(inventory=accounts, sources={AUTH})
            for user in users:
                name = user["name"]
                if not _user_arn(name, user["arn"]):
                    continue
                if user["direct_policies_present"] is True:
                    result.affected[(name, "user")] = AffectedCredential(name)
                elif user["direct_policies_present"] is False:
                    result.clear.add((name, "user"))
    return result, tuple(citations[key] for key in sorted(result.sources & citations.keys()))


class _SkipProposal(ValueError):
    """There is already a category proposal, or the snapshot family moved."""


def _password_only_sources(directory: Path, view: SnapshotView) -> tuple[SnapshotCitation, ...]:
    entries, citations = _saved_evidence(directory, view, (REPORT, _DEVICES))
    if REPORT not in entries:
        return ()
    users = authentication(entries)["users"]
    # The report identifies IAM console passwords; device evidence can corroborate or
    # contradict the report. An unknown MFA state is not evidence of password-only access.
    if any(
        user["console_password_enabled"] is True and user["mfa_active"] is False
        for user in users.values()
    ):
        return tuple(citations.values())
    return ()


def _propose_password_policy(
    directory: Path, language: ProjectLanguage, snapshot_view: SnapshotView, framework: str
) -> None:
    baseline = _PASSWORD_BASELINES.get(framework)
    if baseline is None:
        _LOG.warning(_MISSING_BASELINE[language], safe_text(" ".join(framework.split()))[:256])
        return
    if (stored := snapshot_view.get(PASSWORD_POLICY_EVIDENCE)) is None:
        return
    _, source = stored
    citation = password_policy_citation(source)
    if citation is None:
        return
    weaknesses = _weaknesses(read_snapshot_entry(directory, citation), baseline)
    expiry_sources = ()
    if weaknesses.get("expiry"):
        expiry_sources = _password_only_sources(directory, snapshot_view)
        if not expiry_sources:
            del weaknesses["expiry"]
    affected = [control for control, weak in weaknesses.items() if weak]
    if not affected:
        return
    prefix = f"predefined.{WEAK_PASSWORD_POLICY}"
    values = {
        "framework": framework,
        "length": baseline.min_length,
        "count": baseline.reuse_count,
        "days": baseline.max_age,
    }
    description = " ".join(
        engine_text(f"{prefix}.{key}", language, **values)
        for key in ("affected", baseline.description_key, *affected)
    )

    _append_proposal(
        directory,
        WEAK_PASSWORD_POLICY,
        _ITEM,
        "medium",
        engine_text(f"{prefix}.title", language),
        description,
        (citation, *expiry_sources),
    )


def _append_proposal(
    directory: Path,
    category: str,
    item: str,
    severity: FindingSeverity,
    title: str,
    description: str,
    evidence: tuple[SnapshotCitation, ...],
    *,
    caller_citation: Citation | None = None,
    phase_id: str = _PHASE,
) -> None:
    def guard(view: LogbookView) -> None:
        snapshots = tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))
        full = next((entry for entry in reversed(snapshots) if entry.kind == "full"), None)
        if full is None:
            raise _SkipProposal()
        active = {
            full.snapshot,
            *(
                entry.snapshot
                for entry in snapshots
                if entry.kind == "complement" and entry.parent == full.snapshot
            ),
        }
        if any(
            citation.snapshot not in active
            and not (
                citation.snapshot == full.inventory_snapshot
                and (
                    (phase_id == "phase-3" and citation.key == GROUP_INVENTORY)
                    or (phase_id == "phase-2" and citation.key in {ADDRESSES, INSTANCES})
                )
            )
            for citation in evidence
        ):
            raise _SkipProposal()
        if any(
            isinstance(entry, ProposedFinding)
            and entry.origin == "engine_proposed"
            and entry.phase_id == phase_id
            and entry.category == category
            for entry in view.entries
        ):
            raise _SkipProposal()

    citations = tuple(dict.fromkeys((*evidence, caller_citation))) if caller_citation else evidence
    try:
        append(
            directory,
            {
                "type": "proposed_finding",
                "origin": "engine_proposed",
                "category": category,
                "phase_id": phase_id,
                "item_id": item,
                "severity": severity,
                "title": title,
                "description": description,
                "citations": citations,
            },
            guard=guard,
        )
    except _SkipProposal:
        return


def _description(category: str, result: CategoryEvidence, language: ProjectLanguage) -> str:
    def text(key: str, **values) -> str:
        return engine_text(f"predefined.iam.{key}", language, **values)

    rows = []
    for _, credential in sorted(result.affected.items()):
        age = text("no_use") if credential.days is None else text("days", days=credential.days)
        rows.append(
            text(
                credential.kind,
                user=safe_text(credential.user),
                slot=credential.slot,
                age=age,
                date=credential.date[:10],
            )
        )
    lines = [text("affected"), *(f"- {row}" for row in rows)]
    if category == MFA_NOT_ENFORCED:
        lines.extend((text(result.policy_status), text("mfa_caveat")))
        if result.policy_incomplete and result.policy_status == "matches_found":
            lines.append(text("unknown"))
    elif category == INACTIVE_USERS:
        lines.append(text("inactivity_caveat"))
    if category in {MFA_NOT_ENFORCED, INACTIVE_USERS}:
        lines.append(text("report_caveat"))
    return safe_text("\n".join(lines))


def segmentation_finding_line(row: dict, language: ProjectLanguage) -> str:
    values = dict(row["values"])
    if "direction" in values:
        values["direction"] = engine_text(f"segmentation.value.{values['direction']}", language)
    if "instance" in values:
        values["attachment"] = f" ({values['instance']})" if values["instance"] else ""
    return engine_text(f"segmentation.row.{row['kind']}", language, vpc=row["vpc"], **values)


def _propose_segmentation(directory, view, language, project):
    verified = SnapshotView({})
    citations = {}
    keys = {key for sources in SOURCE_KEYS.values() for key in sources}
    inventory = current_linked_inventory(
        directory, GROUP_INVENTORY, account_id=project.account_id, partition=project.partition
    )
    regions = project.regions
    for (key, region), (entry, snapshot) in with_security_group_inventory(view, inventory).items():
        if (
            key not in keys
            or region not in regions
            or entry.status is not CollectionStatus.collected
            or not safe_snapshot_citation(snapshot, key, region)
        ):
            continue
        citation = SnapshotCitation(snapshot=snapshot, key=key, region=region)
        if entry == read_snapshot_entry(directory, citation):
            citations[key, region] = citation
            verified[key, region] = entry, snapshot
    facts = {
        item: segmentation_fact(name, verified, regions=regions)["rows"]
        for item, name in ITEM_FACTS.items()
    }
    for category, (item, severity) in _SEGMENTATION_CATEGORIES.items():
        affected = [
            row
            for row in facts[item]
            if (
                row["kind"] == category
                and (category != "nacl_deny_shadowed" or row["values"]["allow_all"])
            )
            or (
                category == "security_group_ingress_all_vpc"
                and row["kind"] == "broad_ingress"
                and row["values"]["whole_vpc_all_traffic"]
            )
        ]
        refs = {ref for row in affected for ref in row["evidence_keys"]}
        if not affected or not refs <= citations.keys():
            continue
        description = safe_text(
            "\n".join(
                f"- {row['region']}: "
                + segmentation_finding_line({**row, "kind": category}, language)
                for row in affected
            )
        )
        _append_proposal(
            directory,
            category,
            item,
            severity,
            engine_text(f"predefined.{category}.title", language),
            description,
            tuple(citations[ref] for ref in sorted(refs)),
            phase_id="phase-3",
        )


def _propose_storage(directory, verified, citations, language, project):
    name = EXPOSURE_ITEMS["2.6"]
    public = [
        row
        for row in exposure_fact(name, verified, regions=project.regions)["rows"]
        if row["values"]["status"] == "public"
    ]
    for category, kinds in (
        ("public_s3_bucket", {"s3_bucket"}),
        ("public_snapshot_or_image", {kind for kind, _ in BACKUP_TYPES.values()}),
    ):
        entities, refs = [], set()
        for row in public:
            if row["kind"] not in kinds or not row["evidence_keys"]:
                continue
            refs.update(row["evidence_keys"])
            entities.append(
                engine_text(
                    "exposure.storage.entity",
                    language,
                    resource=row["values"]["resource"],
                    region=row["region"],
                    kind=engine_text(f"exposure.storage.{row['kind']}", language),
                    status=engine_text("exposure.storage.public", language),
                )
            )
        if entities and refs <= citations.keys():
            _append_proposal(
                directory,
                category,
                "2.6",
                "high",
                engine_text(f"predefined.{category}.title", language),
                safe_text("\n".join(entities)),
                tuple(citations[ref] for ref in sorted(refs)),
                phase_id="phase-2",
            )


def _propose_unauthenticated_apis(directory, verified, citations, language, project):
    fact = exposure_fact(EXPOSURE_ITEMS["2.7"], verified, regions=project.regions)
    entities, refs = [], set()
    for row in fact["rows"]:
        values = row["values"]
        if values["status"] != "unauthenticated" or not row["evidence_keys"]:
            continue
        refs.update(row["evidence_keys"])
        entities.append(
            engine_text(
                "exposure.api.finding_entity",
                language,
                resource=values["resource"],
                region=row["region"],
                target=values["target"]
                or values.get("integration_type")
                or engine_text("segmentation.value.unknown", language),
            )
        )
    if entities and refs <= citations.keys():
        category = "unauthenticated_api_or_function_url"
        _append_proposal(
            directory,
            category,
            "2.7",
            "medium",
            engine_text(f"predefined.{category}.title", language),
            safe_text("\n".join([engine_text("exposure.api.scope", language), *entities])),
            tuple(citations[ref] for ref in sorted(refs)),
            phase_id="phase-2",
        )


def managed_attribution_lines(language, resource, vpc, match):
    """Use the same attribution and matching basis in facts and finding proposals."""
    prefix = "exposure.managed.attribution"
    kind = match["attribution"]
    interface = match["interface"]
    yield engine_text(
        f"{prefix}.{kind}",
        language,
        resource=resource,
        interface=interface,
        vpc=vpc,
        subnet=match.get("subnet"),
    )
    for key in ("groups", "other_candidates"):
        names = match.get(key, ())
        for start in range(0, len(names), 8):
            yield engine_text(
                f"{prefix}.{key}",
                language,
                resource=resource,
                interface=interface,
                names=", ".join(names[start : start + 8]),
            )


def _propose_managed_exposure(directory, verified, citations, language, project):
    fact = exposure_fact(EXPOSURE_ITEMS["2.8"], verified, regions=project.regions)
    categories: tuple[tuple[str, FindingSeverity, str, str], ...] = (
        ("managed_database_effective_exposure", "high", "effective", "network_path.basis"),
        ("eks_endpoint_open_to_internet", "medium", "world_open", "exposure.managed.eks_scope"),
    )
    for category, severity, status, basis in categories:
        refs, entities = set(), []
        for row in fact["rows"]:
            values = row["values"]
            if values["status"] != status:
                continue
            database = status == "effective"
            source = values["reachable_evidence_keys"] if database else row["evidence_keys"]
            if not source or not set(source) <= citations.keys():
                continue
            refs.update(source)
            entities.append(
                engine_text(
                    f"predefined.{category}.entity",
                    language,
                    resource=values["resource"],
                    region=row["region"],
                    port=values.get("port"),
                )
            )
            if database:
                reachable = set(values["interfaces"])
                for match in values["interface_attributions"]:
                    if match["interface"] in reachable:
                        entities.extend(
                            managed_attribution_lines(
                                language, values["resource"], row["vpc"], match
                            )
                        )
        if entities:
            _append_proposal(
                directory,
                category,
                "2.8",
                severity,
                engine_text(f"predefined.{category}.title", language),
                safe_text("\n".join([engine_text(basis, language), *entities])),
                tuple(citations[ref] for ref in sorted(refs)),
                phase_id="phase-2",
            )


def _propose_edge(directory, view, citations, language, project):
    groups = {
        "bypassable_cloudfront_origin": ("medium", []),
        "internet_entry_without_waf": ("low", []),
    }
    for row in exposure_fact(EXPOSURE_ITEMS["2.10"], view, regions=project.regions)["rows"]:
        kind, values = row["kind"], row["values"]
        if kind == "cloudfront_edge" and values["enabled"] is True:
            for origin in values["origins"]:
                if origin["bypass"] == "bypassable":
                    groups["bypassable_cloudfront_origin"][1].append(
                        (
                            engine_text(
                                "exposure.edge.finding_origin",
                                language,
                                distribution=values["resource"],
                                id=origin["id"],
                                domain=origin["domain"],
                                resource=origin["resource"] or origin["domain"],
                            ),
                            origin["refs"],
                        )
                    )
        if values["waf"] == "absent" and (kind == "alb_edge" or values.get("enabled") is True):
            groups["internet_entry_without_waf"][1].append(
                (
                    engine_text(
                        "exposure.edge.finding_no_waf",
                        language,
                        resource=values["resource"],
                        region=row["region"],
                        dns=values["dns"],
                    ),
                    row["evidence_keys"],
                )
            )
    for category, (severity, candidates) in groups.items():
        entities, refs = [], set()
        for entity, basis in candidates:
            if basis and all(ref in citations for ref in basis):
                entities.append(entity)
                refs.update(basis)
        if entities:
            _append_proposal(
                directory,
                category,
                "2.10",
                severity,
                engine_text(f"predefined.{category}.title", language),
                safe_text("\n".join(entities)),
                tuple(citations[ref] for ref in sorted(refs)),
                phase_id="phase-2",
            )


def _propose_certificates(directory, view, citations, language, project):
    groups = {
        "expired_certificate": ("medium", [], set()),
        "imported_certificate_expiring": ("low", [], set()),
    }
    for row in exposure_fact(EXPOSURE_ITEMS["2.12"], view, regions=project.regions)["rows"]:
        values = row["values"]
        basis = values["acm_ref"]
        if basis not in citations:
            continue
        if values["expiry"] == "expired":
            category = "expired_certificate"
        elif values["type"] == "IMPORTED" and values["expiry"] == "expiring":
            category = "imported_certificate_expiring"
        else:
            continue
        _, entities, refs = groups[category]
        entities.append(
            engine_text(
                "exposure.acm.finding",
                language,
                arn=values["resource"],
                region=row["region"],
                expiry=values["not_after"],
                capture=values["collected_at"],
            )
        )
        refs.add(basis)
    for category, (severity, entities, refs) in groups.items():
        if entities:
            _append_proposal(
                directory,
                category,
                "2.12",
                severity,
                engine_text(f"predefined.{category}.title", language),
                safe_text("\n".join(entities)),
                tuple(citations[ref] for ref in sorted(refs)),
                phase_id="phase-2",
            )


def _propose_exposure(directory, view, language, project):
    name = EXPOSURE_ITEMS["2.5"]
    storage_name = EXPOSURE_ITEMS["2.6"]
    tls_name = EXPOSURE_ITEMS["2.11"]
    keys = {
        key
        for fact in (
            name,
            storage_name,
            EXPOSURE_ITEMS["2.7"],
            EXPOSURE_ITEMS["2.8"],
            EXPOSURE_ITEMS["2.10"],
            tls_name,
            EXPOSURE_ITEMS["2.12"],
        )
        for key in EXPOSURE_SOURCES[fact]
    }
    verified = SnapshotView({})
    citations = {}
    for (key, region), (entry, snapshot) in view.items():
        if (
            key not in keys
            or (
                region not in project.regions
                and not (
                    region == "global"
                    and key in (*GLOBAL_STORAGE_KEYS, *GLOBAL_EDGE_KEYS, *GLOBAL_CERTIFICATE_KEYS)
                )
            )
            or entry.status is not CollectionStatus.collected
            or not safe_snapshot_citation(snapshot, key, region)
        ):
            continue
        citation = SnapshotCitation(snapshot=snapshot, key=key, region=region)
        if entry == read_snapshot_entry(directory, citation):
            citations[key, region] = citation
            verified[key, region] = entry, snapshot
    _propose_storage(directory, verified, citations, language, project)
    _propose_unauthenticated_apis(directory, verified, citations, language, project)
    _propose_managed_exposure(directory, verified, citations, language, project)
    _propose_edge(directory, verified, citations, language, project)
    _propose_certificates(directory, verified, citations, language, project)
    rows = exposure_fact(name, verified, regions=project.regions)["rows"]
    for category, port_field in _EXPOSURE_CATEGORIES.items():
        entities, refs = [], set()
        for row in rows:
            values = row["values"]
            if not values[port_field]:
                continue
            for interface in values["interfaces"]:
                if interface[port_field]:
                    refs.update(interface["refs"])
            entities.append(
                engine_text(
                    "exposure.finding_entity",
                    language,
                    resource=values["resource"],
                    region=row["region"],
                    ports=", ".join(map(str, values[port_field])),
                )
            )
        if entities and refs and refs <= citations.keys():
            _append_proposal(
                directory,
                category,
                "2.5",
                "high",
                engine_text(f"predefined.{category}.title", language),
                safe_text("\n".join([engine_text("network_path.basis", language), *entities])),
                tuple(citations[ref] for ref in sorted(refs)),
                phase_id="phase-2",
            )
    entities, refs = [], set()
    for row in exposure_fact(tls_name, verified, regions=project.regions)["rows"]:
        values = row["values"]
        if not values.get("obsolete"):
            continue
        refs.update(row["evidence_keys"])
        if row["kind"] == "listener_tls":
            entities.append(
                engine_text(
                    "exposure.tls_finding_entity",
                    language,
                    resource=values["resource"],
                    region=row["region"],
                    listener=values["listener"],
                    protocols=", ".join(values["obsolete"]),
                )
            )
        else:
            default = values.get("default_certificate", False)
            entities.append(
                engine_text(
                    "exposure.edge.finding_default_tls" if default else "exposure.edge.finding_tls",
                    language,
                    resource=values["resource"],
                    region=row["region"],
                    policy=values["policy"],
                    certificate=engine_text("exposure.edge.default_certificate", language),
                )
            )
    if entities and refs and refs <= citations.keys():
        category = "obsolete_tls_accepted"
        _append_proposal(
            directory,
            category,
            "2.11",
            "medium",
            engine_text(f"predefined.{category}.title", language),
            safe_text("\n".join(entities)),
            tuple(citations[ref] for ref in sorted(refs)),
            phase_id="phase-2",
        )


def propose_predefined_findings(
    directory: Path,
    language: ProjectLanguage | None,
    *,
    snapshot_view: SnapshotView | None = None,
    phase_id: str = _PHASE,
) -> None:
    """Write a citable proposal once per category, even across session restarts."""
    if snapshot_view is None:
        try:
            snapshot_view = current_snapshot(directory)
        except (OSError, ValueError):
            return  # An unreadable snapshot does not establish a weakness.
    if snapshot_view is None:
        return
    language = resolve_project_language(language)
    try:
        project = load_project(directory.name, base=directory.parent)
    except ProjectError:
        project = None  # Do not silently substitute a baseline for unreadable settings.
    if phase_id == "phase-2":
        if project is not None:
            _propose_exposure(directory, snapshot_view, language, project)
        return
    if phase_id == "phase-3":
        if project is not None:
            _propose_segmentation(directory, snapshot_view, language, project)
        return
    if phase_id != _PHASE:
        return
    identity = None
    if project is not None:
        _propose_password_policy(directory, language, snapshot_view, project.framework)
        if (REPORT, "global") in snapshot_view and (AUTH, "global") in snapshot_view:
            identity = resolve_audit_identity(directory, project)
    for category, (item, severity, _) in _CATEGORIES.items():
        caller = identity if category == INACTIVE_USERS else None
        result, citations = assess_category(directory, snapshot_view, category, caller)
        if result.affected and citations:
            _append_proposal(
                directory,
                category,
                item,
                severity,
                engine_text(f"predefined.{category}.title", language),
                _description(category, result, language),
                citations,
                caller_citation=caller.citation if caller else None,
            )
