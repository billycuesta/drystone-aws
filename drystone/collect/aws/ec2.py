"""Regional, fully paginated EC2 launch-template/version evidence.

A failed or incomplete page invalidates the whole regional inventory.
"""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from drystone.collect.base import CollectionContext, Collector, _build_entry
from drystone.collect.errors import classify_error, error_code
from drystone.core.evidence import CollectionStatus, EvidenceEntry

_KEY = "ec2/launch_templates"
_RESULT_KEYS = {
    "DescribeLaunchTemplates": "LaunchTemplates",
    "DescribeLaunchTemplateVersions": "LaunchTemplateVersions",
}


class Ec2Collector(Collector):
    service = "ec2"
    scope = "regional"
    produces = {_KEY: ("ec2:DescribeLaunchTemplates", "ec2:DescribeLaunchTemplateVersions")}

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        if ctx.raw_recorder is not None:
            ctx = replace(ctx, raw_recorder=_TemplateArchive(ctx.raw_recorder))
        for region in ctx.regions:
            try:
                templates = _read_templates(ctx.client("ec2", region))
            except Exception as exc:  # noqa: BLE001 - discard partial inventory on any page error
                yield _build_entry(
                    ctx,
                    key=_KEY,
                    region=region,
                    status=classify_error(exc),
                    data=None,
                    api_calls=self.produces[_KEY],
                    code=_safe_code(error_code(exc)),
                    message="Launch template enumeration could not be completed.",
                )
                continue
            yield _build_entry(
                ctx,
                key=_KEY,
                region=region,
                status=CollectionStatus.collected,
                data=templates,
                api_calls=self.produces[_KEY],
            )


def _strings(row, *fields):
    return {key: row[key] for key in fields if isinstance(row.get(key), str) and row[key]}


def _integers(row, *fields):
    return {key: row[key] for key in fields if type(row.get(key)) is int}


def _template(row):
    return {
        **_strings(row, "LaunchTemplateId", "LaunchTemplateName"),
        **_integers(row, "DefaultVersionNumber", "LatestVersionNumber"),
    }


def _version(row):
    result = _integers(row, "VersionNumber")
    if isinstance(data := row.get("LaunchTemplateData"), Mapping):
        result["LaunchTemplateData"] = {}
        if isinstance(options := data.get("MetadataOptions"), Mapping):
            selected = {
                **_strings(options, "HttpTokens", "HttpEndpoint"),
                **_integers(options, "HttpPutResponseHopLimit"),
            }
            if selected:
                result["LaunchTemplateData"]["MetadataOptions"] = selected
    return result


def _read_templates(client):
    templates = {}
    paginator = client.get_paginator("describe_launch_templates")
    for row in _items(paginator.paginate(), "LaunchTemplates"):
        template = _template(row)
        template_id = template.get("LaunchTemplateId")
        if not template_id or "LaunchTemplateName" not in template or template_id in templates:
            raise ValueError("Invalid or duplicate launch template")
        versions = {}
        paginator = client.get_paginator("describe_launch_template_versions")
        pages = paginator.paginate(LaunchTemplateId=template_id)
        for version in _items(pages, "LaunchTemplateVersions"):
            projected = _version(version)
            number = projected.get("VersionNumber", 0)
            if number <= 0 or number in versions or "LaunchTemplateData" not in projected:
                raise ValueError("Invalid or duplicate launch template version")
            versions[number] = projected
        if not versions:
            raise ValueError("Launch template has no enumerated versions")
        templates[template_id] = dict(template, Versions=list(versions.values()))
    return list(templates.values())


def _items(pages, key):
    tokens = set()
    for page in pages:
        if not isinstance(page, Mapping) or not isinstance(page.get(key), list) or "Error" in page:
            raise ValueError(f"EC2 paginator page lacks valid {key}")
        if "NextToken" in page:
            token = page["NextToken"]
            if not isinstance(token, str) or not token or token in tokens:
                raise ValueError("Invalid launch template page token")
            tokens.add(token)
        for row in page[key]:
            if not isinstance(row, Mapping):
                raise ValueError(f"Invalid row in {key}")
            yield row


def _safe_code(value):
    return (
        value
        if re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]{0,79}", value or "")
        else "TemplateReadFailed"
    )


@dataclass(frozen=True)
class _TemplateArchive:
    recorder: Any

    def capture(self, **record):
        if record["service"] == "ec2" and (key := _RESULT_KEYS.get(record["operation"])):
            response = record["response"]
            record["response_metadata"] = {}
            if record["error"] is not None:
                record["error"] = {"code": _safe_code(record["error"].get("code"))}
            if isinstance(response, Mapping):
                page = _strings(response, "NextToken")
                if isinstance(rows := response.get(key), list):
                    project = _template if key == "LaunchTemplates" else _version
                    page[key] = [project(row) if isinstance(row, Mapping) else {} for row in rows]
                record["response"] = page
        self.recorder.capture(**record)
