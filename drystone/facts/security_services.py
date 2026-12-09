"""Pure regional security-service presence facts from snapshot evidence."""

from collections.abc import Iterable, Mapping
from typing import Any

from drystone.core.evidence import CollectionStatus, EvidenceEntry

_SERVICE_KEYS = {
    "guardduty": "guardduty/detectors",
    "securityhub": "securityhub/hub",
    "config": "config/recorders",
    "inspector": "inspector2/account_status",
    "macie": "macie2/session",
}
_CLOUDTRAIL = "cloudtrail/management_event_coverage"
_ANALYZER = "accessanalyzer/analyzers"


def _unknown(reason: str) -> dict[str, str]:
    return {"status": "unknown", "reason": reason}


def _presence(data: Any, service: str) -> dict[str, str]:
    if not isinstance(data, Mapping):
        return _unknown("invalid collected data")
    if service == "securityhub":
        if "hub" not in data:
            return _unknown("hub status missing")
        hub = data["hub"]
        if hub is not None and not isinstance(hub, Mapping):
            return _unknown("invalid hub status")
        enabled = hub is not None
    elif service == "macie":
        if "session" not in data:
            return _unknown("session status missing")
        session = data["session"]
        if session is None:
            enabled = False
        elif isinstance(session, Mapping):
            if session.get("status") not in ("ENABLED", "PAUSED", "DISABLED"):
                return _unknown("session status missing or unrecognized")
            enabled = session["status"] == "ENABLED"
        else:
            return _unknown("invalid session status")
    elif service == "guardduty":
        detectors = data.get("detectors")
        if not isinstance(detectors, (tuple, list)):
            return _unknown("detector list missing")
        if not all(isinstance(item, Mapping) for item in detectors):
            return _unknown("invalid detector")
        statuses = [item.get("Status") for item in detectors]
        enabled = "ENABLED" in statuses
        if not enabled and any(status not in ("DISABLED", "SUSPENDED") for status in statuses):
            return _unknown("detector status missing or unrecognized")
    elif service == "config":
        recorders = data.get("recorders")
        statuses = data.get("recorder_status")
        if not isinstance(recorders, (tuple, list)) or not isinstance(statuses, (tuple, list)):
            return _unknown("recorder list or status missing")
        if not all(isinstance(item, Mapping) for item in [*recorders, *statuses]):
            return _unknown("invalid recorder data")
        if not recorders:
            if statuses:
                return _unknown("recorder status without a configured recorder")
            enabled = False
        else:
            names = [recorder.get("name") for recorder in recorders]
            if any(not isinstance(name, str) or not name for name in names):
                return _unknown("recorder name missing")
            if len(names) != len(set(names)):
                return _unknown("duplicate recorder name")
            status_by_name = {}
            for item in statuses:
                name = item.get("name")
                recording = item.get("recording")
                if not isinstance(name, str) or not isinstance(recording, bool):
                    return _unknown("recorder status incomplete")
                if name in status_by_name:
                    return _unknown("duplicate recorder status")
                status_by_name[name] = recording
            if any(status_by_name.get(name) is True for name in names):
                enabled = True
            elif all(status_by_name.get(name) is False for name in names):
                enabled = False
            else:
                return _unknown("recorder status missing")
    else:
        accounts = data.get("accounts")
        if not isinstance(accounts, (tuple, list)):
            return _unknown("account status list missing")
        statuses = []
        for account in accounts:
            if not isinstance(account, Mapping) or not isinstance(
                account.get("resourceState"), Mapping
            ):
                return _unknown("resource type status missing")
            for state in account["resourceState"].values():
                if isinstance(state, Mapping):
                    statuses.append(state.get("status"))
        enabled = "ENABLED" in statuses
        if not enabled and (not statuses or any(status != "DISABLED" for status in statuses)):
            return _unknown("resource type status missing or transitioning")
    return {"status": "enabled" if enabled else "not_enabled"}


def _management_events_selected(trail: Mapping[str, Any]) -> bool | None:
    advanced = trail.get("AdvancedEventSelectors", [])
    if not isinstance(advanced, (tuple, list)):
        return None
    if advanced:
        saw_unknown = False
        for selector in advanced:
            if not isinstance(selector, Mapping):
                saw_unknown = True
                continue
            fields = selector.get("FieldSelectors")
            if not isinstance(fields, (tuple, list)):
                saw_unknown = True
                continue
            categories = [
                field
                for field in fields
                if isinstance(field, Mapping) and field.get("Field") == "eventCategory"
            ]
            if not categories:
                saw_unknown = True
                continue
            for category in categories:
                equals = category.get("Equals", [])
                starts_with = category.get("StartsWith", [])
                if not isinstance(equals, (tuple, list)) or not isinstance(
                    starts_with, (tuple, list)
                ):
                    saw_unknown = True
                    continue
                if "Management" in equals or any(
                    "Management".startswith(prefix)
                    for prefix in starts_with
                    if isinstance(prefix, str)
                ):
                    return True
        return None if saw_unknown else False

    selectors = trail.get("EventSelectors", [])
    if not isinstance(selectors, (tuple, list)):
        return None
    if not selectors:
        # CloudTrail defaults a trail without selectors to all management events.
        return True
    saw_unknown = False
    for selector in selectors:
        if not isinstance(selector, Mapping):
            saw_unknown = True
            continue
        include = selector.get("IncludeManagementEvents", True)
        if include is True:
            return True
        if include is not False:
            saw_unknown = True
    return None if saw_unknown else False


def _trail_covers_management_events(trail: Any, region: str) -> bool | None:
    if not isinstance(trail, Mapping):
        return None
    if trail.get("IsLogging") is False:
        return False
    if trail.get("IsLogging") is not True:
        return None
    multi_region = trail.get("IsMultiRegionTrail")
    home_region = trail.get("HomeRegion")
    if multi_region is True or home_region == region:
        in_region = True
    elif multi_region is False and isinstance(home_region, str):
        in_region = False
    else:
        return None
    if not in_region:
        return False
    return _management_events_selected(trail)


def _cloudtrail_coverage(
    indexed: dict[tuple[str, str], EvidenceEntry], region: str
) -> dict[str, Any]:
    current = indexed.get((region, _CLOUDTRAIL))
    for (source_region, key), entry in indexed.items():
        if (
            key != _CLOUDTRAIL
            or source_region == region
            or entry.status != CollectionStatus.collected
            or not isinstance(entry.data, (tuple, list))
        ):
            continue
        if any(_trail_covers_management_events(trail, region) is True for trail in entry.data):
            return {"covered": True}
    if current is None or current.status != CollectionStatus.collected:
        return {"covered": None, "reason": f"{_CLOUDTRAIL}: missing or not collected"}
    if not isinstance(current.data, (tuple, list)):
        return {"covered": None, "reason": "invalid trail list"}
    results = [_trail_covers_management_events(trail, region) for trail in current.data]
    if any(result is True for result in results):
        return {"covered": True}
    if any(result is None for result in results):
        return {"covered": None, "reason": "trail activity or management coverage unknown"}
    return {"covered": False}


def summarize_security_services(
    entries: Iterable[EvidenceEntry],
) -> dict[str, dict[str, dict]]:
    """Summarize the regions present in snapshot entries, in sorted region order.

    Return ``{region: {guardduty|securityhub|config|inspector|macie:
    {status: enabled|not_enabled|unknown, reason?: str}, cloudtrail:
    {covered: bool|None, reason?: str}, access_analyzer:
    {exists: bool|None, reason?: str}}}``. Only unknown results carry a reason.
    Missing/non-collected records and incomplete collected shapes are unknown;
    an empty collected inventory is negative. An empty input returns ``{}``.
    """
    indexed = {(entry.region, entry.key): entry for entry in entries}
    regions = sorted({region for region, _ in indexed if region != "global"})
    result: dict[str, dict[str, dict]] = {}
    for region in regions:
        summary: dict[str, dict] = {}
        for service, key in _SERVICE_KEYS.items():
            entry = indexed.get((region, key))
            if entry is None or entry.status != CollectionStatus.collected:
                summary[service] = _unknown(f"{key}: missing or not collected")
            else:
                summary[service] = _presence(entry.data, service)

        summary["cloudtrail"] = _cloudtrail_coverage(indexed, region)

        analyzer = indexed.get((region, _ANALYZER))
        if analyzer is None or analyzer.status != CollectionStatus.collected:
            summary["access_analyzer"] = {
                "exists": None,
                "reason": f"{_ANALYZER}: missing or not collected",
            }
        elif isinstance(analyzer.data, (tuple, list)):
            summary["access_analyzer"] = {"exists": bool(analyzer.data)}
        else:
            summary["access_analyzer"] = {"exists": None, "reason": "invalid analyzer list"}
        result[region] = summary
    return result
