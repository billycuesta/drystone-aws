"""Open Inspector findings retained with the closed field list only.

Only region, resource (type and id), severity, status and the package name or
vulnerability identifier are retained.  Descriptions, remediation text, tags
and payloads never leave the collector.  Inspector findings state no internet
exposure field, so no such field is retained.  Any failed or invalid page
invalidates the whole region; a disabled account makes no read calls.
"""

import re
from collections.abc import Mapping

from drystone.collect.aws.inspector_coverage import (
    STATUS_ACTION,
    account_settings,
)
from drystone.collect.base import CollectionContext, _build_entry
from drystone.core.evidence import CollectionStatus

FINDINGS_KEY = "inspector2/findings"
LIST_ACTION = "inspector2:ListFindings"
MAX_FINDINGS = 100
MAX_PAGES = 10000
SEVERITIES = frozenset({"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNTRIAGED"})
RESOURCE_TYPES = frozenset(
    {
        "AWS_EC2_INSTANCE",
        "AWS_ECR_CONTAINER_IMAGE",
        "AWS_ECR_REPOSITORY",
        "AWS_LAMBDA_FUNCTION",
        "CODE_REPOSITORY",
        "Microsoft.Compute/virtualMachines",
        "Microsoft.ContainerRegistry/registry/containerImage",
        "Microsoft.Web/sites",
    }
)
ROW_FIELDS = (
    "region",
    "resource_type",
    "resource_id",
    "severity",
    "package",
    "vulnerability_id",
)
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}")


def _identifier(value):
    return value if isinstance(value, str) and _IDENTIFIER.fullmatch(value) else None


def _finding_rows(finding):
    """Project one finding onto its resources; optional fields are omitted, never null."""
    if not isinstance(finding, Mapping):
        raise ValueError("Invalid Inspector finding")
    severity = finding.get("severity")
    status = finding.get("status")
    resources = finding.get("resources")
    if not isinstance(severity, str) or severity not in SEVERITIES:
        raise ValueError("Invalid Inspector finding severity")
    if status != "ACTIVE":
        raise ValueError("Unexpected Inspector finding status")
    if not isinstance(resources, list) or not resources:
        raise ValueError("Invalid Inspector finding resources")
    details = finding.get("packageVulnerabilityDetails")
    if not isinstance(details, Mapping):
        details = {}
    vulnerability_id = _identifier(details.get("vulnerabilityId"))
    package = None
    packages = details.get("vulnerablePackages")
    if isinstance(packages, list):
        for entry in packages:
            if isinstance(entry, Mapping) and (name := _identifier(entry.get("name"))):
                package = name
                break
    rows = []
    for resource in resources:
        if not isinstance(resource, Mapping):
            raise ValueError("Invalid Inspector finding resource")
        resource_type = resource.get("type")
        resource_id = _identifier(resource.get("id"))
        if not isinstance(resource_type, str) or resource_type not in RESOURCE_TYPES:
            raise ValueError("Invalid Inspector finding resource type")
        if resource_id is None:
            raise ValueError("Invalid Inspector finding resource id")
        row = {"resource_type": resource_type, "resource_id": resource_id, "severity": severity}
        if (region := _identifier(resource.get("region"))) is not None:
            row["region"] = region
        if package is not None:
            row["package"] = package
        if vulnerability_id is not None:
            row["vulnerability_id"] = vulnerability_id
        rows.append(row)
    return rows


def _page_rows(page):
    if not isinstance(page, Mapping) or "Error" in page:
        raise ValueError("Invalid Inspector findings response")
    findings = page.get("findings")
    if not isinstance(findings, list) or (
        "nextToken" in page and not isinstance(page["nextToken"], str)
    ):
        raise ValueError("Invalid Inspector findings page")
    rows = []
    for finding in findings:
        rows.extend(_finding_rows(finding))
    return rows


def _sorted(rows):
    unique = {tuple(row.get(field, "") for field in ROW_FIELDS): row for row in rows}
    return [unique[key] for key in sorted(unique)]


class _FindingsArchive:
    """Project Inspector finding pages before the normal raw recorder sees them."""

    def __init__(self, recorder):
        self.recorder = recorder

    def capture(self, **record):
        if record["operation"] != "ListFindings":
            self.recorder.capture(**record)
            return
        record.update(params={}, response_metadata={})
        try:
            if record.get("error"):
                raise ValueError("Inspector findings request failed")
            record["response"] = {"rows": _page_rows(record["response"])}
        except ValueError:
            record.update(response=None, error={"code": "InspectorFindingsUnavailable"})
        self.recorder.capture(**record)


def wrap_recorder(recorder):
    """Project finding pages when wrapped over another raw recorder."""
    return _FindingsArchive(recorder)


def collect_findings(ctx: CollectionContext, account, client):
    region = account.region
    state, _ = account_settings(account.data, ctx.account_id)
    actions = (STATUS_ACTION,)
    if state is not None:
        rows = []
        try:
            if state != "DISABLED":
                actions += (LIST_ACTION,)
                # Scope the paginated read to ACTIVE findings of this account only.
                filters = {
                    "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
                    "awsAccountId": [{"comparison": "EQUALS", "value": ctx.account_id}],
                }
                token = None
                for _ in range(MAX_PAGES):
                    arguments = {"filterCriteria": filters, "maxResults": MAX_FINDINGS}
                    if token is not None:
                        arguments["nextToken"] = token
                    page = client.list_findings(**arguments)
                    rows.extend(_page_rows(page))
                    token = page.get("nextToken")
                    if token is None:
                        break
                else:
                    raise ValueError("Inspector findings pagination exceeded")
        except Exception:  # noqa: BLE001 - any failed or invalid page invalidates the region
            pass
        else:
            return _build_entry(
                ctx,
                key=FINDINGS_KEY,
                region=region,
                status=CollectionStatus.collected,
                data={"rows": _sorted(rows)},
                api_calls=actions,
            )
    return _build_entry(
        ctx,
        key=FINDINGS_KEY,
        region=region,
        status=CollectionStatus.error,
        data=None,
        api_calls=actions,
        code="InspectorFindingsUnavailable",
        message="Inspector findings could not be established for this region.",
    )
