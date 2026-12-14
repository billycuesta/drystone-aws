"""Static IAM identity inventory from saved evidence; no permission evaluation."""

import re
from collections import defaultdict
from collections.abc import Mapping
from datetime import datetime

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.iam.actions import action_matches
from drystone.facts.iam.iam_credentials import (
    KEY_SLOTS,
    ROOT_USER,
    credential_last_used_date,
    credential_report_rows,
    report_bool,
    unusable_credential_entries,
)
from drystone.facts.iam.iam_entities import entity_list, iter_entities
from drystone.facts.iam.inactivity import (
    DEFAULT_INACTIVITY_DAYS,
    age_in_days,
    parse_credential_date,
)
from drystone.facts.iam.policy import PolicyError, parse_policy
from drystone.facts.iam.policy_documents import AWS_MANAGED_MARKER
from drystone.facts.iam.trust import ASSUME_ACTIONS

FACT = "drystone.facts.iam.identities:identities"
AUTH = "iam/authorization_details"
REPORT = "iam/credential_report"
MANAGED = "iam/managed_policy_documents"
EVIDENCE_KEYS = (AUTH, REPORT, MANAGED)
_IAM_ID = re.compile(r"arn:([\w-]+):iam::([0-9]{12}):(user|role)/(\S+)")
_SESSION = re.compile(r"arn:([\w-]+):sts::([0-9]{12}):assumed-role/([^/\s]+)/[^/\s]+")
_AWS_PRINCIPAL = re.compile(r"(?:arn:[\w-]+:(?:iam|sts)::([0-9]{12}):\S+|([0-9]{12}))")
_ADMIN_POLICY = re.compile(r"arn:[\w-]+:iam::aws:policy/AdministratorAccess")
_POLICY_ARN = re.compile(r"arn:[\w-]+:iam::(?:[0-9]{12}|aws):policy/\S+")
_CLASSES = {"person", "service", "third party"}


def _class_hint(value: str) -> str | None:
    label = value.strip().casefold().replace("-", " ")
    return label if label in _CLASSES else None


def _entry(entries, key, gaps):
    entry = entries.get(key)
    if entry is None:
        gaps[key].append("Evidence not collected.")
    elif entry.status is not CollectionStatus.collected:
        gaps[key].append(f"Evidence unavailable: {entry.status.value}.")
    else:
        return entry
    return None


def _entities(data, section, field, kind, gaps):
    try:
        rows = iter_entities(data, [(section, field, kind)])
    except TypeError:
        gaps.append(f"Missing or malformed {section}: expected a list.")
        return {}
    indexed, duplicates = {}, set()
    for row in rows:
        if not row.readable:
            gaps.append(f"Malformed {section} entry at position {row.position + 1}.")
        elif row.name in indexed or row.name in duplicates:
            if row.name not in duplicates:
                gaps.append(f"Duplicate {kind}: {row.name}.")
                duplicates.add(row.name)
                indexed.pop(row.name)
        else:
            indexed[row.name] = row.entity
    return indexed


def _iam_id(arn):
    return _IAM_ID.fullmatch(arn) if isinstance(arn, str) else None


def _is_audit_identity(identity, audit_identity):
    if identity is None or audit_identity is None:
        return None
    arn = audit_identity["arn"]
    if identity[0] == arn:
        return True
    session = _SESSION.fullmatch(arn)
    # STS assumed-role ARNs omit IAM role paths; IAM role names are account-unique.
    return bool(
        session
        and identity[3] == "role"
        and session.group(1, 2, 3) == (*identity.group(1, 2), identity[4].rsplit("/", 1)[-1])
    )


def _recorded_use(date: datetime, collected_at: datetime) -> dict:
    days = age_in_days(collected_at, date)
    return {
        "status": "recorded",
        "date": date.isoformat(),
        "days_ago": days,
        "over_age_threshold": days > DEFAULT_INACTIVITY_DAYS,
    }


def _credential_flag(row, field, gaps):
    try:
        return report_bool(row, field)
    except ValueError:
        gaps.append(f"{row['user']}: missing or malformed {field}.")
        return None


def _credential_use(row, flag, field, cutoff, gaps):
    value = row.get(field)
    if flag is False and value == "N/A":
        last_use = {"status": "not applicable"}
    else:
        try:
            date = credential_last_used_date(value, field)
            last_use = (
                {"status": "no recorded use"} if date is None else _recorded_use(date, cutoff)
            )
        except (ValueError, OverflowError):
            gaps.append(f"{row['user']}: missing or malformed {field}.")
            last_use = {"status": "unknown"}
    return last_use


def _user_activity(row, cutoff, gaps):
    unknown = {"status": "unknown"}
    password = {"enabled": None, "last_use": unknown}
    keys = {slot: {"active": None, "last_use": unknown} for slot in KEY_SLOTS}
    mfa = None
    if row is not None:
        enabled = _credential_flag(row, "password_enabled", gaps)
        password = {
            "enabled": enabled,
            "last_use": _credential_use(row, enabled, "password_last_used", cutoff, gaps),
        }
        mfa = _credential_flag(row, "mfa_active", gaps)
        for slot in keys:
            active = _credential_flag(row, f"access_key_{slot}_active", gaps)
            keys[slot] = {
                "active": active,
                "last_use": _credential_use(
                    row, active, f"access_key_{slot}_last_used_date", cutoff, gaps
                ),
            }
    return {"password": password, "mfa_active": mfa, "access_key_slots": keys}


def _role_activity(entity, name, cutoff, gaps):
    last = entity.get("RoleLastUsed")
    if isinstance(last, Mapping):
        if not last:
            return {"status": "no recorded use in tracking window"}
        try:
            if (date := parse_credential_date(last.get("LastUsedDate"))) is not None:
                return _recorded_use(date, cutoff)
        except (ValueError, OverflowError):
            pass
    gaps.append(f"{name}: missing or malformed RoleLastUsed.")
    return {"status": "unknown"}


def _class_signals(entity, identity, kind, name, gaps, management_account_id=None):
    signals = []
    path = entity.get("Path")
    if identity is not None:
        actual_path = "/" + identity[4].removesuffix(name)
        if path is not None and path != actual_path:
            gaps.append(f"{name}: Path disagrees with the IAM ARN.")
        elif hint := _class_hint(actual_path.strip("/").split("/")[0]):
            signals.append((hint, f"IAM path has an explicit {hint} segment."))
    tags = entity_list(entity, "Tags")
    if tags is None:
        gaps.append(f"{name}: malformed Tags list.")
    for tag in tags or ():
        if not isinstance(tag, Mapping) or not all(
            isinstance(tag.get(field), str) for field in ("Key", "Value")
        ):
            gaps.append(f"{name}: malformed tag.")
        elif tag["Key"].casefold() == "identityclass":
            if hint := _class_hint(tag["Value"]):
                signals.append((hint, f"IdentityClass tag says {hint}."))
    if kind == "role":
        try:
            trust = parse_policy(entity.get("AssumeRolePolicyDocument"))
            for statement in trust["Statement"]:
                if statement["Effect"] != "Allow" or not any(
                    action_matches(pattern, action)
                    for pattern in statement.get("Action", ())
                    for action in ASSUME_ACTIONS
                ):
                    continue
                for principal_kind, values in statement.get("Principal", {}).items():
                    if principal_kind == "Service" and any(values):
                        signals.append(("service", "Role trust names an AWS service principal."))
                    elif (
                        principal_kind == "AWS"
                        and identity is not None
                        and any(
                            (account := _AWS_PRINCIPAL.fullmatch(value)) is not None
                            and (account[1] or account[2]) != identity[2]
                            and (account[1] or account[2]) != management_account_id
                            for value in values
                        )
                    ):
                        signals.append(("third party", "Role trust names an external AWS account."))
                    elif (
                        principal_kind == "AWS"
                        and management_account_id
                        and any(
                            (account := _AWS_PRINCIPAL.fullmatch(value)) is not None
                            and (account[1] or account[2]) == management_account_id
                            for value in values
                        )
                    ):
                        signals.append(
                            (
                                None,
                                (
                                    "Role trust is within organization: it names the verified "
                                    "management account (cross-account internal trust, not third "
                                    "party); confirm the role's identity class."
                                ),
                            )
                        )
        except PolicyError:
            gaps.append(f"{name}: missing or malformed AssumeRolePolicyDocument.")
    return signals


def _proposal(signals, is_audit):
    reasons = list(dict.fromkeys(reason for _, reason in signals))
    classes = {label for label, _ in signals if label is not None}
    if is_audit:
        return "third party", ["Matches the recorded identity for this audit.", *reasons]
    if len(classes) == 1:
        return classes.pop(), reasons
    if len(classes) > 1:
        return None, ["Signals suggest different classes; confirm ownership.", *reasons]
    return None, ["No decisive class signal; confirm ownership.", *reasons]


def _attachment_lists(entity, kind, subject, gaps):
    managed = entity_list(entity, "AttachedManagedPolicies")
    inline = entity_list(entity, f"{kind.title()}PolicyList")
    if managed is None or inline is None:
        gaps.append(f"{subject}: malformed managed or inline policy list.")
    return managed, inline


def _local_default_document(policy):
    versions = entity_list(policy, "PolicyVersionList")
    default_id = policy.get("DefaultVersionId")
    if versions is None or not all(isinstance(version, Mapping) for version in versions):
        raise PolicyError("malformed policy versions")
    if default_id is not None and (not isinstance(default_id, str) or not default_id):
        raise PolicyError("malformed default version identifier")
    candidates = [
        version
        for version in versions
        if version.get("IsDefaultVersion") is True
        or (default_id is not None and version.get("VersionId") == default_id)
    ]
    if len(candidates) != 1:
        raise PolicyError("default version is missing or ambiguous")
    version = candidates[0]
    if version.get("IsDefaultVersion") is False or (
        default_id is not None and version.get("VersionId") != default_id
    ):
        raise PolicyError("contradictory default version markers")
    return version.get("Document")


def _wildcard_allow(document):
    statements = parse_policy(document)["Statement"]
    if any(
        not (s.get("Action") or s.get("NotAction"))
        or not (s.get("Resource") or s.get("NotResource"))
        for s in statements
    ):
        raise PolicyError("missing action or resource scope")
    return any(
        s["Effect"] == "Allow"
        and "*" in s.get("Action", ())
        and "*" in s.get("Resource", ())
        and "NotResource" not in s
        and "Principal" not in s
        and "NotPrincipal" not in s
        and not s.get("Condition")
        for s in statements
    )


def _administrative_attachments(entity, kind, name, groups, policies, managed_policies, gaps):
    direct = _attachment_lists(entity, kind, name, gaps[AUTH])
    sources = [(None, direct)]
    complete = True
    if kind == "user":
        memberships = entity_list(entity, "GroupList")
        if memberships is None:
            gaps[AUTH].append(f"{name}: malformed GroupList.")
            complete = False
        for group in memberships or ():
            if not isinstance(group, str) or group not in groups:
                gaps[AUTH].append(f"{name}: group membership has no readable group details.")
                complete = False
                continue
            sources.append((group, _attachment_lists(groups[group], "group", group, gaps[AUTH])))

    matches = []
    direct_present = False if None not in direct else None
    for group, (managed, inline) in sources:
        complete = complete and managed is not None and inline is not None
        for policy in managed or ():
            arn = policy.get("PolicyArn") if isinstance(policy, Mapping) else None
            if not isinstance(arn, str) or not _POLICY_ARN.fullmatch(arn):
                gaps[AUTH].append(f"{name}: malformed managed policy attachment.")
                complete = False
                if group is None and direct_present is False:
                    direct_present = None
                continue
            if group is None:
                direct_present = True
            if _ADMIN_POLICY.fullmatch(arn):
                matches.append({"policy_arn": arn, "group": group, "evidence_key": AUTH})
                continue
            key = MANAGED if AWS_MANAGED_MARKER in arn else AUTH
            try:
                document = (
                    managed_policies().get(arn, {}).get("Document")
                    if key == MANAGED
                    else _local_default_document(policies.get(arn, {}))
                )
                if _wildcard_allow(document):
                    matches.append({"policy_arn": arn, "group": group, "evidence_key": key})
            except (PolicyError, TypeError):
                gaps[key].append(f"{name}: no readable default document for {arn}.")
                complete = False
        for policy in inline or ():
            label = policy.get("PolicyName") if isinstance(policy, Mapping) else None
            if not isinstance(label, str) or not label:
                gaps[AUTH].append(f"{name}: malformed inline policy attachment.")
                complete = False
                if group is None and direct_present is False:
                    direct_present = None
                continue
            if group is None:
                direct_present = True
            try:
                if _wildcard_allow(policy.get("PolicyDocument")):
                    matches.append({"inline_policy": label, "group": group, "evidence_key": AUTH})
            except PolicyError:
                gaps[AUTH].append(f"{name}: missing or malformed inline policy evidence.")
                complete = False
    return {
        "administrative_policy_attached": True if matches else False if complete else None,
        "administrative_attachments": matches,
        "direct_policies_present": direct_present,
    }


def identities(
    entries: Mapping[str, EvidenceEntry],
    *,
    audit_identity: dict | None = None,
    management_account_id: str | None = None,
    management_evidence_keys: tuple[str, ...] = (),
) -> dict:
    """List snapshot users and roles, proposing classes without claiming ownership."""
    gaps = defaultdict(list)
    auth, report = (_entry(entries, key, gaps) for key in (AUTH, REPORT))
    indexed_managed = None

    def managed_policies():
        nonlocal indexed_managed
        if indexed_managed is None:
            entry = _entry(entries, MANAGED, gaps)
            if entry is not None and not isinstance(entry.data, (list, tuple)):
                gaps[MANAGED].append("Malformed managed policy documents: expected a list.")
                entry = None
            indexed_managed = (
                _entities(
                    {"documents": entry.data}, "documents", "Arn", "managed policy", gaps[MANAGED]
                )
                if entry is not None
                else {}
            )
        return indexed_managed

    users, roles, groups, policies = (
        _entities(auth.data, section, field, kind, gaps[AUTH]) if auth else {}
        for section, field, kind in (
            ("UserDetailList", "UserName", "user"),
            ("RoleDetailList", "RoleName", "role"),
            ("GroupDetailList", "GroupName", "group"),
            ("Policies", "Arn", "policy"),
        )
    )
    credentials = {}
    if report is not None:
        try:
            indexed_report = credential_report_rows(report.data)
            credentials = {
                name: row for name, row in indexed_report.rows.items() if name != ROOT_USER
            }
            gaps[REPORT].extend(
                f"{name}: {reason}" for name, reason in unusable_credential_entries(indexed_report)
            )
        except TypeError:
            gaps[REPORT].append("Malformed credential report: expected a list of rows.")

    result = {"users": [], "roles": [], "excluded_service_linked_roles": []}
    matched = False
    for kind, items in (("user", users), ("role", roles)):
        for name, entity in sorted(items.items()):
            identity = _iam_id(entity.get("Arn"))
            if not identity or identity[3] != kind or identity[4].rsplit("/", 1)[-1] != name:
                gaps[AUTH].append(f"{name}: missing or malformed {kind} ARN.")
                identity = None
            if kind == "role" and identity and identity[4].startswith("aws-service-role/"):
                result["excluded_service_linked_roles"].append(identity[0])
                continue
            signals = _class_signals(
                entity, identity, kind, name, gaps[AUTH], management_account_id
            )
            if kind == "user":
                row = credentials.get(name)
                if row is None:
                    gaps[REPORT].append(f"{name}: no usable credential report row.")
                elif identity is None or row.get("arn") != identity[0]:
                    gaps[REPORT].append(
                        f"{name}: credential report ARN does not match the IAM user."
                    )
                    row = None
                activity = _user_activity(
                    row, report.collected_at if report else None, gaps[REPORT]
                )
                enabled, mfa = activity["password"]["enabled"], activity["mfa_active"]
                if enabled:
                    signals.append(("person", "Credential report shows console password enabled."))
                if mfa:
                    signals.append(("person", "Credential report shows active MFA."))
                if (
                    enabled is False
                    and mfa is False
                    and any(key["active"] for key in activity["access_key_slots"].values())
                ):
                    signals.append(
                        ("service", "Active key without a console password or active MFA.")
                    )
            else:
                activity = {"last_use": _role_activity(entity, name, auth.collected_at, gaps[AUTH])}
            is_audit = _is_audit_identity(identity, audit_identity)
            matched = matched or bool(is_audit)
            proposed, reasons = _proposal(signals, is_audit)
            result[f"{kind}s"].append(
                {
                    "name": name,
                    "arn": identity[0] if identity else None,
                    "is_audit_identity": is_audit,
                    "proposed_class": proposed,
                    "class_reasons": reasons,
                    **activity,
                    **_administrative_attachments(
                        entity, kind, name, groups, policies, managed_policies, gaps
                    ),
                }
            )
    for name in sorted(credentials.keys() - users.keys()):
        gaps[REPORT].append(f"{name}: credential report row has no matching IAM inventory user.")
    if audit_identity is None:
        gaps["audit_identity"].append(
            "No usable evidence-backed identity from point 1.1 or a recorded successful STS read."
        )
    elif not matched:
        gaps["audit_identity"].append(
            "Recorded caller could not be matched to an included IAM user or role."
        )

    return {
        **result,
        "audit_identity": (
            {**audit_identity, "proposed_class": "third party", "label": "third party (this audit)"}
            if audit_identity is not None
            else None
        ),
        "age_threshold_days": DEFAULT_INACTIVITY_DAYS,
        "credential_report_collected_at": report.collected_at.isoformat() if report else None,
        "authorization_details_collected_at": auth.collected_at.isoformat() if auth else None,
        "credential_report_caveat": "The credential report can predate the snapshot by four hours.",
        "role_last_use_caveat": (
            "AWS tracks role last use only within the past 400 days; no recorded use "
            "does not prove the role was never used."
        ),
        "administrative_attachment_caveat": (
            "This marks administrative policy attachments, not effective permissions."
        ),
        "evidence_keys": [key for key in EVIDENCE_KEYS if key in entries]
        + list(management_evidence_keys),
        "gaps": {key: reasons for key, reasons in gaps.items() if reasons},
    }
