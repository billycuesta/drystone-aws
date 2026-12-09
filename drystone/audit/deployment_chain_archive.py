"""Closed projections shared by the deployment collector and raw archives."""

import re
from collections.abc import Mapping

from drystone.audit.network_path_archive import MalformedNetworkListing, aws_error_code

COLLECTOR = "deployment_chain"
PIPELINES = "codepipeline/pipelines"
PROJECTS = "codebuild/projects"
LIST_PIPELINES, GET_PIPELINE = "ListPipelines", "GetPipeline"
LIST_PROJECTS, GET_PROJECTS = "ListProjects", "BatchGetProjects"
ACTIONS = {
    PIPELINES: ("codepipeline:ListPipelines", "codepipeline:GetPipeline"),
    PROJECTS: ("codebuild:ListProjects", "codebuild:BatchGetProjects"),
}
OPERATIONS = frozenset(
    tuple(action.split(":")) for actions in ACTIONS.values() for action in actions
)
_NAMES = {
    PIPELINES: re.compile(r"[A-Za-z0-9.@_-]{1,100}"),
    PROJECTS: re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{1,149}"),
}
_PROVIDER = re.compile(r"[A-Za-z0-9_-]{1,35}")
_BUILD_TYPES = (
    "CODECOMMIT",
    "CODEPIPELINE",
    "GITHUB",
    "GITLAB",
    "GITLAB_SELF_MANAGED",
    "S3",
    "BITBUCKET",
    "GITHUB_ENTERPRISE",
    "NO_SOURCE",
)
_CATEGORIES = ("Source", "Build", "Deploy", "Test", "Invoke", "Approval", "Compute")
_OWNERS = ("AWS", "ThirdParty", "Custom")
_SEQUENCE = (list, tuple)


def valid_name(key, value):
    return isinstance(value, str) and bool(_NAMES[key].fullmatch(value))


def source_value(key, row):
    if key == PIPELINES:
        value = row.get("provider")
        return value if isinstance(value, str) and _PROVIDER.fullmatch(value) else None
    value = row.get("type")
    return value if isinstance(value, str) and value in _BUILD_TYPES else None


def _get(row, key):
    return row.get(key) if isinstance(row, Mapping) else None


def project_listing(operation, response):
    """Check the page and return the cursor separately; never archive it."""
    _check(response)
    pipeline = operation == LIST_PIPELINES
    key, member = (PIPELINES, "pipelines") if pipeline else (PROJECTS, "projects")
    rows = response.get(member)
    token = response.get("nextToken")
    if not isinstance(rows, _SEQUENCE) or (
        "nextToken" in response and (not isinstance(token, str) or not token)
    ):
        raise MalformedNetworkListing
    names = [_get(row, "name") for row in rows] if pipeline else list(rows)
    if not all(valid_name(key, name) for name in names):
        raise MalformedNetworkListing
    return member, names, token


def _check(response):
    if not isinstance(response, Mapping) or "Error" in response:
        raise MalformedNetworkListing


def _pipeline(row, name):
    stages = row.get("stages")
    approval, approval_complete, sources = False, True, []
    if not isinstance(stages, _SEQUENCE) or not stages:
        stages, approval_complete = (), False
    for stage in stages:
        actions = _get(stage, "actions")
        if not isinstance(actions, _SEQUENCE) or not actions:
            approval_complete = False
            sources.append({})
            continue
        for action in actions:
            kind = _get(action, "actionTypeId")
            category = _get(kind, "category")
            if category not in _CATEGORIES:
                approval_complete = False
                sources.append({})
            elif category == "Source":
                provider = source_value(PIPELINES, kind)
                sources.append({"provider": provider} if provider is not None else {})
            elif category == "Approval":
                provider = _get(kind, "provider")
                owner = _get(kind, "owner")
                if (
                    owner not in _OWNERS
                    or not isinstance(provider, str)
                    or not _PROVIDER.fullmatch(provider)
                ):
                    approval_complete = False
                elif owner == "AWS" and provider == "Manual":
                    approval = True
    result = {"name": name}
    if sources:
        result["sources"] = sources
    if approval or approval_complete:
        result["manualApproval"] = approval
    return result


def project_pipeline(response, name):
    _check(response)
    row = response.get("pipeline")
    if not valid_name(PIPELINES, name) or _get(row, "name") != name:
        raise MalformedNetworkListing
    return _pipeline(row, name)


def _build(row):
    primary = row.get("source")
    secondary = row.get("secondarySources", ())
    # Keep an empty source projection for a missing/malformed type so it cannot
    # be mistaken for NO_SOURCE or for a full list of the configured sources.
    source_rows = [primary, *(secondary if isinstance(secondary, _SEQUENCE) else [None])]
    result = {
        "name": row["name"],
        "sources": [
            {"type": value}
            if isinstance(source, Mapping) and (value := source_value(PROJECTS, source)) is not None
            else {}
            for source in source_rows
        ],
    }
    privileged = _get(row.get("environment"), "privilegedMode")
    if type(privileged) is bool:
        result["privilegedMode"] = privileged
    return result


def project_projects(response, names):
    _check(response)
    rows = response.get("projects")
    not_found = response.get("projectsNotFound", ())
    if (
        not isinstance(names, _SEQUENCE)
        or not names
        or not all(valid_name(PROJECTS, name) for name in names)
        or not isinstance(rows, _SEQUENCE)
        or not isinstance(not_found, _SEQUENCE)
        or not_found
    ):
        raise MalformedNetworkListing
    indexed = {}
    for row in rows:
        name = _get(row, "name")
        if not valid_name(PROJECTS, name) or name in indexed:
            raise MalformedNetworkListing
        indexed[name] = row
    if indexed.keys() != set(names):
        raise MalformedNetworkListing
    return [_build(indexed[name]) for name in sorted(indexed)]


def project_archive(operation, *, params, response, error, http_status):
    name = _get(params, "name")
    names = _get(params, "names")
    retained = {}
    if operation == GET_PIPELINE and valid_name(PIPELINES, name):
        retained = {"name": name}
    elif (
        operation == GET_PROJECTS
        and isinstance(names, _SEQUENCE)
        and all(valid_name(PROJECTS, item) for item in names)
    ):
        retained = {"names": list(names)}
    inline = _get(response, "Error")
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = _get(error, "code") or _get(inline, "Code")
        return retained, None, {"code": aws_error_code(code)}, "error"
    try:
        if operation in (LIST_PIPELINES, LIST_PROJECTS):
            member, rows, _ = project_listing(operation, response)
        elif operation == GET_PIPELINE:
            member, rows = "pipeline", project_pipeline(response, name)
        else:
            member, rows = "projects", project_projects(response, names)
    except MalformedNetworkListing:
        return retained, None, None, "partial"
    return retained, {member: rows}, None, "success"
