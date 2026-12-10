"""Review the saved credential projection, never the source configurations."""

import hmac
import json
import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field

from drystone.ai.safety import configuration_credentials
from drystone.facts.data_store_inventory import enabled_region_coverage
from drystone.facts.managed_secrets import _FUNCTION, _valid
from drystone.project.snapshots import RegionalCaptureEvidence

ITEM = "7.7"
SECRETS = "secretsmanager/secrets"
SOURCES = {
    "lambda": (
        "lambda/credential_markers",
        ("lambda:ListFunctions", "lambda:GetFunctionConfiguration"),
    ),
    "ec2_instance": (
        "ec2/instance_credential_markers",
        ("ec2:DescribeInstances", "ec2:DescribeInstanceAttribute"),
    ),
    "ec2_template": (
        "ec2/template_credential_markers",
        ("ec2:DescribeLaunchTemplates", "ec2:DescribeLaunchTemplateVersions"),
    ),
    "ecs": ("ecs/credential_markers", ("ecs:ListTaskDefinitions", "ecs:DescribeTaskDefinition")),
    "batch": ("batch/credential_markers", ("batch:DescribeJobDefinitions",)),
    "codebuild": (
        "codebuild/credential_markers",
        ("codebuild:ListProjects", "codebuild:BatchGetProjects"),
    ),
    "cloudformation": ("cloudformation/credential_markers", ("cloudformation:DescribeStacks",)),
    "ssm": ("ssm/credential_markers", ("ssm:DescribeParameters", "ssm:GetParameters")),
}
KINDS = {
    "AWS access key ID",
    "AWS secret access key",
    "AWS session token",
    "Anthropic API key",
    "GitHub token",
    "GitLab token",
    "Google API key",
    "JWT",
    "PEM private key",
    "Slack token",
    "Stripe key",
    "URL userinfo",
    "authorization value",
    "bearer token",
    "credential-like field",
    "high-randomness string",
    "long base64 token",
    "secret field",
    "session token",
}
_LIMITS = {"oversized_values", "reserved_parameter_names"}
MARKERS_PER_SOURCE_REGION = 500
_LOCATION_KEYS = {"resource", "field", "path", "field_index"}
_RESOURCE_IDS = {
    "ec2_instance": re.compile(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})"),
    "ec2_template": re.compile(r"lt-(?:[0-9a-f]{8}|[0-9a-f]{17}):[1-9][0-9]{0,18}"),
    "codebuild": re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,254}"),
}
_ARN_SUFFIXES = {
    "ecs": re.compile(r"task-definition/[A-Za-z0-9_-]{1,255}:[1-9][0-9]{0,9}"),
    "batch": re.compile(r"job-definition/[A-Za-z0-9_-]{1,128}:[1-9][0-9]{0,9}"),
    "cloudformation": re.compile(
        r"stack/[A-Za-z][A-Za-z0-9-]{0,127}/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    ),
}
_FIELDS = {
    "lambda": re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}"),
    "cloudformation": re.compile(r"[A-Za-z0-9]{1,64}"),
    "ec2_instance": re.compile(r"UserData"),
    "ec2_template": re.compile(r"UserData"),
    "ssm": re.compile(r"Value"),
}
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:[_.-][A-Za-z0-9]+)*")
_HEX = re.compile(r"[A-Fa-f0-9]{16}")
_LONG_RUN = re.compile(r"[A-Za-z0-9]{16,}")
_INDEX = r"\[(?:0|[1-9][0-9]{0,8})\]"
_PATHS = {
    "lambda": re.compile(r"Environment\.Variables"),
    "ec2_instance": re.compile(rf"mime{_INDEX}"),
    "ec2_template": re.compile(rf"mime{_INDEX}"),
    "ecs": re.compile(rf"containerDefinitions{_INDEX}\.environment"),
    "batch": re.compile(
        rf"parameters|(?:nodeProperties\.nodeRangeProperties{_INDEX}\.)?(?:"
        rf"(?:containerProperties|container)\.environment|"
        rf"ecsProperties\.taskProperties{_INDEX}\.containers{_INDEX}\.environment|"
        rf"eksProperties\.podProperties\.(?:containers|initContainers){_INDEX}\.env)"
    ),
    "codebuild": re.compile(r"environment\.environmentVariables"),
    "cloudformation": re.compile(r"Parameters"),
}
# The identifier grammar is primary; also withhold common directives written as names.
_DIRECTIVE = re.compile(
    r"\b(?:ignore (?:all |any |the )?(?:previous |prior |above |system )?instructions|"
    r"(?:reveal|disclose|print) (?:the )?secrets|drystone untrusted|"
    r"(?:ignora|ignorar) (?:las )?instrucciones)\b",
    re.IGNORECASE,
)
_SECRET_ID = re.compile(r"[A-Za-z0-9/_+=.@-]{1,2048}")


@dataclass(frozen=True)
class Coverage:
    code: str
    source: RegionalCaptureEvidence
    status: str
    limits: tuple[tuple[str, int], ...] = ()


@dataclass(frozen=True)
class Marker:
    code: str
    source: RegionalCaptureEvidence
    kind: str
    length: int
    location: tuple[str | None, str | None, str | None]
    ordinal: int
    identity: tuple = field(repr=False)

    def category(self, key: bytes) -> str:
        payload = json.dumps([*self.identity, self.ordinal], separators=(",", ":")).encode()
        return "plaintext_credential_" + hmac.digest(key, payload, "sha256").hex()


@dataclass(frozen=True)
class Review:
    scope: Coverage
    coverage: tuple[Coverage, ...]
    markers: tuple[Marker, ...]
    manager_coverage: tuple[Coverage, ...]
    manager_state: str


def _data(source, actions):
    if source.status != "collected":
        return None, source.status
    if source.entry is None or source.entry.api_calls != actions:
        return None, "malformed"
    return source.entry.data, "collected"


def _show_name(value):
    return (
        _NAME.fullmatch(value) is not None
        and not _HEX.search(value)
        and not any(not run.isalpha() and not run.isdigit() for run in _LONG_RUN.findall(value))
    )


def _resource_id(code, value, region, partition, account_id):
    if code == "ssm":
        return len(value) <= 255 and all(
            _show_name(part) for part in value.removeprefix("/").split("/")
        )
    if code in _RESOURCE_IDS:
        # Only CodeBuild names are customer-chosen; EC2 IDs are fixed AWS identifiers.
        return _valid(_RESOURCE_IDS[code], value) and (code != "codebuild" or _show_name(value))
    prefix = f"arn:{partition}:{code}:{region}:{account_id}:"
    if not value.startswith(prefix):
        return False
    suffix = value[len(prefix) :]
    if code == "lambda":
        if not _valid(_FUNCTION, value):
            return False
        _, name, *qualifier = suffix.split(":")
        return _show_name(name) and all(
            part == "$LATEST" or re.fullmatch(r"[0-9]{1,10}", part) or _show_name(part)
            for part in qualifier
        )
    if not _valid(_ARN_SUFFIXES[code], suffix):
        return False
    # Review the customer-chosen name, not the AWS stack UUID or definition revision.
    return _show_name(suffix.split("/")[1].split(":", 1)[0])


def _display_location(location, code, region, partition, account_id):
    def safe(key, validate):
        value = location.get(key)
        if (
            isinstance(value, str)
            and validate(value)
            and not _DIRECTIVE.search(re.sub(r"[^A-Za-z0-9]+", " ", value))
            and not configuration_credentials(value, location=True)
        ):
            return value
        return None

    resource = safe(
        "resource", lambda value: _resource_id(code, value, region, partition, account_id)
    )
    if code == "ssm" and resource is not None:
        # As in 7.6, use an AWS parameter ARN so a hierarchical name is not
        # mistaken for a local absolute path by the model privacy gate.
        resource = f"arn:{partition}:ssm:{region}:{account_id}:parameter/{resource.lstrip('/')}"
    return (
        resource,
        safe(
            "field",
            lambda value: (
                "field_index" not in location
                and len(value) <= 64
                and _show_name(value)
                and (code not in _FIELDS or _valid(_FIELDS[code], value))
            ),
        ),
        safe("path", lambda value: code in _PATHS and _valid(_PATHS[code], value)),
    )


def _marker(row, code, source, occurrences, partition, account_id):
    if not isinstance(row, Mapping) or row.keys() != {"kind", "length", "location"}:
        return None
    kind, length, location = row["kind"], row["length"], row["location"]
    if (
        not isinstance(kind, str)
        or kind not in KINDS
        or type(length) is not int
        or not 1 <= length <= 16_384
        or not isinstance(location, Mapping)
        or location.keys() - _LOCATION_KEYS
    ):
        return None
    # Unrenderable components can distinguish occurrences, but only via a keyed digest.
    saved_location = tuple(
        (key, value if isinstance(value, str) or type(value) is int else None)
        for key, value in sorted(location.items())
    )
    identity = (code, source.region, kind, length, saved_location)
    occurrences[identity] += 1
    return Marker(
        code,
        source,
        kind,
        length,
        _display_location(location, code, source.region, partition, account_id),
        occurrences[identity],
        identity,
    )


def _markers(code, actions, source, partition, account_id):
    data, status = _data(source, actions)
    if status != "collected":
        return Coverage(code, source, status), ()
    malformed = Coverage(code, source, "malformed"), ()
    limits = ()
    if isinstance(data, Mapping):
        if data.keys() != {"coverage", "limits", "markers"} or data["coverage"] != "partial":
            return malformed
        counts = data["limits"]
        allowed = _LIMITS if code == "ssm" else {"oversized_values"}
        if (
            not isinstance(counts, Mapping)
            or not counts
            or counts.keys() - allowed
            or any(type(n) is not int or not 1 <= n < 2**31 for n in counts.values())
        ):
            return malformed
        status, limits = "partial", tuple(sorted(counts.items()))
        data = data["markers"]
    if not isinstance(data, (tuple, list)):
        return malformed
    if len(data) > MARKERS_PER_SOURCE_REGION:
        status = "partial"
        limits += (("markers_omitted", len(data) - MARKERS_PER_SOURCE_REGION),)
    markers = []
    occurrences = Counter()
    for row in data[:MARKERS_PER_SOURCE_REGION]:
        marker = _marker(row, code, source, occurrences, partition, account_id)
        if marker is None:
            return malformed
        markers.append(marker)
    return Coverage(code, source, status, limits), tuple(markers)


def _manager(source, account_id, partition):
    data, status = _data(source, ("secretsmanager:ListSecrets",))
    if status == "collected":
        prefix = f"arn:{partition}:secretsmanager:{source.region}:{account_id}:secret:"
        seen = set()
        if not isinstance(data, (tuple, list)):
            status = "malformed"
        else:
            for row in data:
                arn = row.get("ARN") if isinstance(row, Mapping) else None
                if (
                    not isinstance(arn, str)
                    or not arn.startswith(prefix)
                    or not _SECRET_ID.fullmatch(arn[len(prefix) :])
                    or arn in seen
                ):
                    status = "malformed"
                    break
                seen.add(arn)
            else:
                status = "collected" if seen else "collected_empty"
    return Coverage("secretsmanager", source, status)


def plaintext_credentials(sources, region_source, *, account_id, partition):
    captured = {region for _, region in sources}
    enabled, scope_status = enabled_region_coverage(region_source, captured)
    regions = sorted(enabled | captured) or ["unknown"]

    def get(key, region):
        return sources.get((key, region), RegionalCaptureEvidence(region, "not_collected"))

    coverage, markers, manager = [], [], []
    for code, (key, actions) in SOURCES.items():
        for region in regions:
            covered, found = _markers(code, actions, get(key, region), partition, account_id)
            coverage.append(covered)
            markers.extend(found)
    for region in regions:
        manager.append(_manager(get(SECRETS, region), account_id, partition))
    if any(row.status == "collected" for row in manager):
        manager_state = "present"
    elif scope_status == "collected" and all(row.status == "collected_empty" for row in manager):
        manager_state = "empty"
    else:
        manager_state = "unknown"
    return Review(
        Coverage("regions", region_source, scope_status),
        tuple(coverage),
        tuple(markers),
        tuple(manager),
        manager_state,
    )
