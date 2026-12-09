"""Derive the root account fact from stored, account-scoped IAM evidence."""

import re
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.iam.iam_credentials import (
    KEY_SLOTS,
    ROOT_USER,
    credential_last_used_date,
    credential_report_rows,
    report_bool,
)
from drystone.facts.iam.inactivity import DEFAULT_INACTIVITY_DAYS, age_in_days

_REPORT = "iam/credential_report"
_SUMMARY = "iam/account_summary"
_DEVICES = "iam/mfa_devices"
_IAM_SCOPE = r"(arn:[^:]+:iam::[0-9]{12})"
_VIRTUAL_SERIAL = re.compile(rf"{_IAM_SCOPE}:mfa/\S+")
_IAM_OWNER = re.compile(rf"{_IAM_SCOPE}:(root|user/\S+)")
_Gaps = dict[str, list[str]]


def _root_row(data: Any, gaps: list[str]) -> Mapping | None:
    try:
        report = credential_report_rows(data)
    except TypeError:
        gaps.append("Malformed credential report: expected a list of rows.")
        return None
    if report.unusable:
        gaps.append("Malformed credential report: contains rows without a usable user name.")
    if ROOT_USER in report.duplicated:
        gaps.append("Malformed credential report: duplicate root rows.")
    elif ROOT_USER not in report.rows:
        gaps.append("Root row is unavailable in the credential report.")
    return report.rows.get(ROOT_USER)


def _summary_mfa(data: Any, gaps: list[str]) -> bool | None:
    flag = data.get("AccountMFAEnabled") if isinstance(data, Mapping) else None
    if type(flag) is int and flag in (0, 1):
        return bool(flag)
    gaps.append("Missing or malformed AccountMFAEnabled: expected an integer 0 or 1.")
    return None


def _virtual_assignment(data: Any, gaps: list[str]) -> tuple[bool, bool]:
    """Return a positive root match and whether the list supports a negative inference."""
    virtual = data.get("virtual") if isinstance(data, Mapping) else None
    if not isinstance(virtual, (tuple, list)):
        gaps.append("Malformed MFA devices evidence: expected a virtual device list.")
        return False, False
    if not isinstance(data.get("by_user"), Mapping):
        gaps.append("Malformed MFA devices evidence: expected a per-user device map.")

    # by_user covers IAM users, not root. Only an explicit assignment in the
    # virtual list can link a device to root; the serial's name is not proof.
    root_match = malformed = unassigned = False
    for device in virtual:
        serial = device.get("SerialNumber") if isinstance(device, Mapping) else None
        serial_match = _VIRTUAL_SERIAL.fullmatch(serial) if isinstance(serial, str) else None
        if serial_match is None:
            malformed = True
            continue
        if "User" not in device:
            unassigned = True
            continue
        owner = device["User"]
        arn = owner.get("Arn") if isinstance(owner, Mapping) else None
        owner_match = _IAM_OWNER.fullmatch(arn) if isinstance(arn, str) else None
        if owner_match is None or owner_match[1] != serial_match[1]:
            malformed = True
        elif owner_match[2] == "root":
            root_match = True
    if malformed:
        gaps.append("Malformed virtual MFA device serial number or assignment.")
    if unassigned and not root_match:
        gaps.append("Unassigned virtual MFA devices do not establish the root MFA type.")
    return root_match, not gaps


def _last_use(row: Mapping, slot: str, collected_at: datetime, gaps: list[str]) -> dict:
    field = f"access_key_{slot}_last_used_date"
    try:
        date = credential_last_used_date(row.get(field), field)
        if date is None:
            return {"status": "no recorded use"}
        days = age_in_days(collected_at, date)
    except (ValueError, OverflowError):
        gaps.append(
            f"Missing or malformed {field}: expected N/A or a date at or before collection."
        )
        return {"status": "unknown"}
    return {
        "status": "recorded",
        "date": date.isoformat(),
        "days_ago": days,
        "over_age_threshold": days > DEFAULT_INACTIVITY_DAYS,
    }


def _read_entries(entries: Mapping[str, EvidenceEntry], gaps: _Gaps) -> dict[str, EvidenceEntry]:
    collected = {}
    for key in (_REPORT, _SUMMARY, _DEVICES):
        entry = entries.get(key)
        if entry is None:
            gaps[key].append("Evidence not collected.")
        elif entry.status is not CollectionStatus.collected:
            gaps[key].append(f"Evidence unavailable: {entry.status.value}.")
        else:
            collected[key] = entry
    return collected


def _mfa(
    row: Mapping | None, collected: Mapping[str, EvidenceEntry], gaps: _Gaps
) -> tuple[str, str | None, dict[str, str]]:
    signals = {}
    if row is not None:
        try:
            signals[_REPORT] = report_bool(row, "mfa_active")
        except ValueError as exc:
            gaps[_REPORT].append(f"Malformed {exc}.")
    if _SUMMARY in collected:
        flag = _summary_mfa(collected[_SUMMARY].data, gaps[_SUMMARY])
        if flag is not None:
            signals[_SUMMARY] = flag
    root_virtual = complete = False
    if _DEVICES in collected:
        root_virtual, complete = _virtual_assignment(collected[_DEVICES].data, gaps[_DEVICES])
        if root_virtual:
            signals[_DEVICES] = True

    states = {key: "enabled" if flag else "disabled" for key, flag in signals.items()}
    distinct = set(states.values())
    if len(distinct) > 1:
        for key in states:
            gaps[key].append("Stored root MFA observations disagree.")
    status = next(iter(distinct)) if len(distinct) == 1 else "unknown"
    inference = None
    if status == "enabled":
        if root_virtual:
            inference = "virtual"
        elif complete:
            inference = "not virtual: hardware or passkey"
    return status, inference, states


def root_account(entries: Mapping[str, EvidenceEntry]) -> dict:
    """Summarize root MFA and access-key slots without making an audit decision."""
    gaps: _Gaps = {key: [] for key in (_REPORT, _SUMMARY, _DEVICES)}
    collected = _read_entries(entries, gaps)
    report = collected.get(_REPORT)
    row = _root_row(report.data, gaps[_REPORT]) if report is not None else None
    mfa_status, inference, states = _mfa(row, collected, gaps)

    slots: dict[str, dict[str, Any]] = {slot: {"status": "unknown"} for slot in KEY_SLOTS}
    if report is not None and row is not None:
        for slot, result in slots.items():
            try:
                active = report_bool(row, f"access_key_{slot}_active")
            except ValueError as exc:
                gaps[_REPORT].append(f"Malformed {exc}.")
                continue
            result["status"] = "active" if active else "inactive"
            if active:
                result["last_use"] = _last_use(row, slot, report.collected_at, gaps[_REPORT])

    return {
        "mfa_status": mfa_status,
        "mfa_status_by_source": states,
        "mfa_type_inference": inference,
        "access_key_slots": slots,
        "credential_report_collected_at": report.collected_at.isoformat() if report else None,
        "age_threshold_days": DEFAULT_INACTIVITY_DAYS,
        "evidence_keys": [key for key in gaps if key in entries],
        "gaps": {key: reasons for key, reasons in gaps.items() if reasons},
    }
