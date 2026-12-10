"""Regional presence evidence for AWS security services."""

import re
from collections.abc import Iterable
from dataclasses import replace
from typing import Any

from drystone.collect.aws.inspector_coverage import (
    COVERAGE_KEY,
    LIST_ACTION,
    STATUS_ACTION,
    collect_coverage,
    recording_context,
)
from drystone.collect.aws.inspector_findings import (
    FINDINGS_KEY,
    collect_findings,
    wrap_recorder,
)
from drystone.collect.aws.inspector_findings import (
    LIST_ACTION as FINDINGS_LIST_ACTION,
)
from drystone.collect.base import CollectionContext, Collector, _build_entry
from drystone.collect.errors import classify_error, error_code, error_message
from drystone.core.evidence import CollectionStatus, EvidenceEntry

_GUARDDUTY = "guardduty/detectors"
_SECURITYHUB = "securityhub/hub"
_CONFIG = "config/recorders"
_INSPECTOR = "inspector2/account_status"
_MACIE = "macie2/session"

_PERMISSION = re.compile(
    r"not authori[sz]ed|access denied|permission denied|insufficient privilege", re.I
)
_HUB_DISABLED = re.compile(
    r"(?:(?:aws\s+)?security[\s-]?hub.{0,80}(?:not subscribed|not enabled)"
    r"|(?:not subscribed|not enabled).{0,80}(?:aws\s+)?security[\s-]?hub)",
    re.I,
)
_MACIE_DISABLED = re.compile(r"macie.*not enabled|not enabled.*macie", re.I)
# Only this short whole message is accepted as "not enabled"; the live text is unvalidated.
_MACIE_NOT_ENABLED = re.compile(r"Macie is not enabled( for this (account|region))?\.?", re.I)


def macie_not_enabled(message):
    return _MACIE_NOT_ENABLED.fullmatch(str(message).strip()) is not None


def _without_response_metadata(response: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in response.items() if key != "ResponseMetadata"}


class SecurityServicesCollector(Collector):
    """Collect presence evidence without turning missing permissions into absence."""

    service = "security-services"
    scope = "regional"
    produces = {
        _GUARDDUTY: ("guardduty:ListDetectors", "guardduty:GetDetector"),
        _SECURITYHUB: ("securityhub:DescribeHub", "securityhub:GetEnabledStandards"),
        _CONFIG: (
            "config:DescribeConfigurationRecorders",
            "config:DescribeConfigurationRecorderStatus",
        ),
        _INSPECTOR: ("inspector2:BatchGetAccountStatus",),
        COVERAGE_KEY: (STATUS_ACTION, LIST_ACTION),
        FINDINGS_KEY: (STATUS_ACTION, FINDINGS_LIST_ACTION),
        _MACIE: ("macie2:GetMacieSession",),
    }

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        for region in ctx.regions:
            yield self._collect_one(ctx, region, _GUARDDUTY, "guardduty", self._detectors)
            yield self._collect_one(ctx, region, _SECURITYHUB, "securityhub", self._hub)
            yield self._collect_one(ctx, region, _CONFIG, "config", self._recorders)
            yield from self._inspector_entries(ctx, region)
            yield self._collect_one(ctx, region, _MACIE, "macie2", self._session)

    def _inspector_entries(self, ctx, region):
        client = None

        def account_status(inspector, context):
            nonlocal client
            client = inspector
            return self._account_status(inspector, context)

        # One client per region carries both page projections, so the account
        # status is read once and reused by coverage and findings.
        ctx = recording_context(ctx)
        if ctx.raw_recorder is not None:
            ctx = replace(ctx, raw_recorder=wrap_recorder(ctx.raw_recorder))
        account = self._collect_one(ctx, region, _INSPECTOR, "inspector2", account_status)
        yield account
        yield collect_coverage(ctx, account, client)
        yield collect_findings(ctx, account, client)

    def _collect_one(
        self, ctx: CollectionContext, region: str, key: str, service: str, fetch: Any
    ) -> EvidenceEntry:
        try:
            data = fetch(ctx.client(service, region), ctx)
        except Exception as exc:  # noqa: BLE001 - a failed API never produces an empty fact
            code = error_code(exc)
            message = error_message(exc)
            if key == _SECURITYHUB:
                if code == "OptInRequired":
                    return self._entry(ctx, region, key, {"hub": None, "enabled_standards": []})
                if code == "InvalidAccessException":
                    disabled = _HUB_DISABLED.search(message) is not None
                    permission = _PERMISSION.search(message) is not None
                    if disabled and permission:
                        status = CollectionStatus.error
                    elif disabled:
                        return self._entry(ctx, region, key, {"hub": None, "enabled_standards": []})
                    elif permission:
                        status = CollectionStatus.access_denied
                    else:
                        status = CollectionStatus.error
                else:
                    status = classify_error(exc)
            elif key == _MACIE and code == "AccessDeniedException":
                mentions = _MACIE_DISABLED.search(message) is not None
                permission = _PERMISSION.search(message) is not None
                raw = (
                    exc.response.get("Error", {}).get("Message", "")
                    if hasattr(exc, "response")
                    else ""
                )
                if macie_not_enabled(raw):
                    return self._entry(ctx, region, key, {"session": None})
                elif mentions and permission:
                    status = CollectionStatus.error
                elif mentions or permission:
                    status = CollectionStatus.access_denied
                else:
                    status = CollectionStatus.error
            else:
                status = classify_error(exc)
            # These services do not declare any other disabled-error codes.
            if status is CollectionStatus.service_disabled:
                status = CollectionStatus.error
            return _build_entry(
                ctx,
                key=key,
                region=region,
                status=status,
                data=None,
                api_calls=self.produces[key],
                exc=exc,
            )
        return self._entry(ctx, region, key, data)

    def _entry(self, ctx: CollectionContext, region: str, key: str, data: Any) -> EvidenceEntry:
        return _build_entry(
            ctx,
            key=key,
            region=region,
            status=CollectionStatus.collected,
            data=data,
            api_calls=self.produces[key],
        )

    @staticmethod
    def _detectors(client: Any, ctx: CollectionContext) -> dict[str, Any]:
        detectors = []
        for page in client.get_paginator("list_detectors").paginate():
            for detector_id in page.get("DetectorIds", []):
                detector = _without_response_metadata(client.get_detector(DetectorId=detector_id))
                detectors.append({**detector, "DetectorId": detector_id})
        return {"detectors": detectors}

    @staticmethod
    def _hub(client: Any, ctx: CollectionContext) -> dict[str, Any]:
        hub = _without_response_metadata(client.describe_hub())
        standards = []
        for page in client.get_paginator("get_enabled_standards").paginate():
            standards.extend(page.get("StandardsSubscriptions", []))
        return {"hub": hub, "enabled_standards": standards}

    @staticmethod
    def _recorders(client: Any, ctx: CollectionContext) -> dict[str, Any]:
        return {
            "recorders": client.describe_configuration_recorders().get(
                "ConfigurationRecorders", []
            ),
            "recorder_status": client.describe_configuration_recorder_status().get(
                "ConfigurationRecordersStatus", []
            ),
        }

    @staticmethod
    def _account_status(client: Any, ctx: CollectionContext) -> dict[str, Any]:
        return {
            "accounts": client.batch_get_account_status(accountIds=[ctx.account_id]).get(
                "accounts", []
            )
        }

    @staticmethod
    def _session(client: Any, ctx: CollectionContext) -> dict[str, Any]:
        return {"session": _without_response_metadata(client.get_macie_session())}
