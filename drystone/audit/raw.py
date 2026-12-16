"""Raw botocore API-call recorder for audit-grade evidence."""

from __future__ import annotations

import base64
import gzip
import json
from collections import defaultdict
from collections.abc import Callable, Mapping
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from drystone.audit import access_point_sharing_archive as access_point_sharing
from drystone.audit import accessanalyzer_findings_archive as analyzer_findings
from drystone.audit import api_exposure_archive as apis
from drystone.audit import bucket_replication_archive as replication
from drystone.audit import certificate_archive as certificates
from drystone.audit import data_access_archive as data_access
from drystone.audit import deployment_chain_archive as deployment
from drystone.audit import edge_archive as edge
from drystone.audit import eks_clusters_archive as eks_clusters
from drystone.audit import events_rules_archive as events_rules
from drystone.audit import iam_archive as iam
from drystone.audit import instance_access_archive as instance_access
from drystone.audit import inventory_archive as inventory
from drystone.audit import kms_aliases_archive as aliases
from drystone.audit import load_balancer_archive as balancers
from drystone.audit import log_retention_archive as log_retention
from drystone.audit import macie_archive as macie
from drystone.audit import managed_exposure_archive as managed
from drystone.audit import network_archive as topology
from drystone.audit import network_connections_archive as connections
from drystone.audit import network_inspection_archive as inspection
from drystone.audit import network_path_archive as network_path
from drystone.audit import phase9_archive as phase9
from drystone.audit import public_storage_archive as storage
from drystone.audit import route53_archive as dns
from drystone.audit import s3_destination_archive as s3_destination
from drystone.audit import secrets_kms_archive as secrets_kms
from drystone.audit import services_archive as services
from drystone.audit import ssm_patch_states_archive as patch_states
from drystone.audit import store_settings_archive as store_settings
from drystone.audit.ecs_archive import (
    DESCRIBE_DEFINITION,
    archive_metadata,
    archive_params,
    archive_response,
    aws_error_code,
    definition_read_status,
)

#: API members that hold secret material (no Drystone collector asks for them). They are
#: never written to disk, so a future operation that returns one cannot leak it into the
#: evidence perimeter, which is meant to be shared with auditors.
SECRET_FIELD_NAMES = frozenset(
    name.lower()
    for name in (
        "SecretString",
        "SecretBinary",
        "SecretAccessKey",
        "SecretKey",
        "SessionToken",
        "AccessToken",
        "RefreshToken",
        "IdToken",
        "Password",
        "ServicePassword",
        "PrivateKey",
        "ClientSecret",
        "AuthorizationData",
        "AuthorizationToken",
        "Token",
        "BearerToken",
        "ApiKey",
        "SecretValue",
        "PreSharedKey",
        "CustomerGatewayConfiguration",
        "Base32StringSeed",
        "QRCodePNG",
    )
)
SECRET_FIELD_PLACEHOLDER = "<redacted: secret-bearing field not persisted>"


def _format_utc(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        value = value.replace(tzinfo=UTC)
    else:
        value = value.astimezone(UTC)
    return value.isoformat().replace("+00:00", "Z")


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, float):
        return value
    if isinstance(value, bytes):
        return {"__bytes_b64__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return _format_utc(value)
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, Mapping):
        return {
            str(key): SECRET_FIELD_PLACEHOLDER
            if str(key).lower() in SECRET_FIELD_NAMES
            else _jsonable(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(item) for item in value]
    return str(value)


class RawApiRecorder:
    """Write one deterministic gzip JSON record per botocore API response/page."""

    def __init__(self, root: Path, *, clock: Callable[[], datetime], version: str) -> None:
        self.root = Path(root)
        self.clock = clock
        self.version = version
        self.collector: str | None = None
        self.account_id: str | None = None
        self._phase9 = phase9.Phase9Archive()
        self._seq: defaultdict[tuple[str, str, str], int] = defaultdict(int)
        self._index: list[dict[str, Any]] = []

    def current_collector(self) -> str | None:
        return self.collector

    def capture(
        self,
        *,
        service: str,
        operation: str,
        region: str,
        client_region: str | None,
        endpoint_url: str | None,
        params: Mapping[str, Any] | None,
        started_at: datetime,
        finished_at: datetime,
        http_status: int | None,
        response_metadata: Mapping[str, Any] | None,
        response: Mapping[str, Any] | None,
        error: Mapping[str, Any] | None,
        attempts: int | None = None,
    ) -> None:
        status = "error" if error else "success"
        if service == "ecs" and self.collector != "ecs_credential_markers":
            # Apply the ECS allowlist before serializing or indexing anything.
            params = archive_params(operation, params)
            response_metadata = archive_metadata(response_metadata)
            if operation == DESCRIBE_DEFINITION:
                # A partial fixture may supply metadata or an error outside the HTTP path.
                attempts = attempts if type(attempts) is int else None
                http_status = http_status if type(http_status) is int else None
                if error is None and isinstance(response, Mapping) and "Error" in response:
                    details = response["Error"]
                    error = {"code": details.get("Code") if isinstance(details, Mapping) else None}
            response = archive_response(operation, response)
            if error is not None or (http_status is not None and http_status >= 400):
                error = {"code": aws_error_code((error or {}).get("code"))}
                status = "error"
            elif operation == DESCRIBE_DEFINITION:
                if (
                    definition_read_status(
                        params.get("taskDefinition"), (response or {}).get("taskDefinition", {})
                    )
                    != "collected"
                ):
                    status = "partial"
            elif response and response.get("failures"):
                status = "partial"
        coverage = None
        if service == "s3" and (
            (self.collector == "s3" and operation in s3_destination.OPERATIONS)
            or (
                self.collector == s3_destination.BUCKET_POLICIES_COLLECTOR
                and operation in s3_destination.BUCKET_POLICY_OPERATIONS
            )
        ):
            params = (
                {}
                if operation == s3_destination.LIST_BUCKETS
                else s3_destination.archive_params(params)
            )
            response_metadata = {}
            attempts = attempts if type(attempts) is int else None
            http_status = http_status if type(http_status) is int else None
            inline_code = s3_destination.response_error(response)
            if error is not None or inline_code or (http_status is not None and http_status >= 400):
                code = s3_destination.aws_error_code((error or {}).get("code") or inline_code)
                coverage = s3_destination.read_error(operation, code, http_status)
                error, response, status = {"code": code}, None, "error"
            else:
                coverage, response = s3_destination.project_read(operation, response)
                if coverage != "readable":
                    status = "partial"
        if self.collector == service and operation in data_access.OPERATIONS.get(service, ()):
            params = data_access.archive_params(operation, params)
            response_metadata = {}
            attempts = attempts if type(attempts) is int else None
            http_status = http_status if type(http_status) is int else None
            inline = response.get("Error") if isinstance(response, Mapping) else None
            if (
                error is not None
                or inline is not None
                or (http_status is not None and http_status >= 400)
            ):
                inline_code = inline.get("Code") if isinstance(inline, Mapping) else None
                code = data_access.aws_error_code((error or {}).get("code") or inline_code)
                coverage = (
                    data_access.policy_error(code)["status"]
                    if operation == data_access.POLICY
                    else "unreadable"
                )
                error, response, status = {"code": code}, None, "error"
            else:
                coverage, response = data_access.project_read(operation, response)
                if coverage != "readable":
                    status = "partial"
        if self.collector == apis.COLLECTOR and (service, operation) in apis.OPERATIONS:
            params, response, error, status = apis.project_archive(
                service,
                operation,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
            )
            response_metadata = {}
        elif self.collector == managed.COLLECTOR and (service, operation) in managed.OPERATIONS:
            params, response, error, status = managed.project_archive(
                service,
                operation,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
            )
            response_metadata = {}
        elif (
            self.collector == eks_clusters.COLLECTOR
            and service == "eks"
            and operation in (eks_clusters.OPERATIONS)
        ):
            params, response, error, status = eks_clusters.project_archive(
                operation, params=params, response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        elif (
            self.collector == instance_access.COLLECTOR
            and (service, operation) in instance_access.OPERATIONS
        ):
            params, response, error, status = instance_access.project_archive(
                operation, response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        elif (
            self.collector == patch_states.COLLECTOR
            and (service, operation) in patch_states.OPERATIONS
        ):
            params, response, error, status = patch_states.project_archive(
                service,
                operation,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
            )
            response_metadata = {}
        elif (
            self.collector == events_rules.COLLECTOR
            and (service, operation) in events_rules.OPERATIONS
        ):
            params, response, error, status = events_rules.project_archive(
                service,
                operation,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
            )
            response_metadata = {}
        elif (
            self.collector not in ("lambda_credential_markers", phase9.FUNCTIONS)
            and (service, operation) in network_path.OPERATIONS
        ):
            params, response, error, status = network_path.project_archive(
                service,
                operation,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
            )
            response_metadata = {}
        if (
            (
                self.collector == "network_connections"
                and service == "ec2"
                and operation in connections.EC2_OPERATIONS
            )
            or (
                self.collector in ("direct_connect", "direct_connect_gateways")
                and service == "directconnect"
                and operation in connections.DX_OPERATIONS
            )
            or (
                service == "elbv2"
                and operation == "DescribeLoadBalancers"
                and self.collector == "network_connections"
            )
        ):
            params, response, error, status = connections.project_archive(
                operation,
                region=region,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
            )
            response_metadata = {}
        if self.collector == "load_balancers" and (service, operation) in balancers.OPERATIONS:
            params, response, error, status = balancers.project_archive(
                service,
                operation,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
            )
            response_metadata = {}
        if (self.collector, service, operation) in certificates.OPERATIONS:
            params, response, error, status = certificates.project_archive(
                operation, params=params, response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        if (self.collector, service, operation) in edge.OPERATIONS:
            params, response, error, status = edge.project_archive(
                service,
                operation,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
            )
            response_metadata = {}
        if (self.collector, service, operation) in analyzer_findings.OPERATIONS:
            params, response, error, status = analyzer_findings.project_archive(
                operation, params=params, response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        if (self.collector, service, operation) in dns.OPERATIONS:
            params, response, error, status = dns.project_archive(
                operation, params=params, response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        if (self.collector, service, operation) in storage.OPERATIONS:
            params, response, error, status = storage.project_archive(
                service,
                operation,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
            )
            response_metadata = {}
        if (self.collector, service, operation) in inspection.OPERATIONS:
            params, response, error, status = inspection.project_archive(
                operation, params=params, response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        if self.collector == deployment.COLLECTOR and (service, operation) in deployment.OPERATIONS:
            params, response, error, status = deployment.project_archive(
                operation, params=params, response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        if (self.collector, service, operation) in store_settings.OPERATIONS:
            params, response, error, status = store_settings.project_archive(
                operation, params=params, response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        if (self.collector, service, operation) in store_settings.REGIONAL_OPERATIONS:
            params, response, error, status = store_settings.project_regional_archive(
                operation, params=params, response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        if self.collector == aliases.COLLECTOR and (service, operation) == (
            "kms",
            aliases.OPERATION,
        ):
            params, response, error, status = aliases.project_archive(
                response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        if (
            self.collector == replication.COLLECTOR
            and service == "s3"
            and operation in replication.OPERATIONS
        ):
            params, response, error, status = replication.project_archive(
                operation, params=params, response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        if self.collector == access_point_sharing.COLLECTOR and service == "s3control":
            params, response, error, status = access_point_sharing.project_archive(
                operation, params=params, response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        if self.collector == log_retention.COLLECTOR and (service, operation) == (
            "logs",
            log_retention.OPERATION,
        ):
            params, response, error, status = log_retention.project_archive(
                response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        if (
            self.collector == macie.COLLECTOR
            and service == "macie2"
            and operation in macie.OPERATIONS
        ):
            params, response, error, status = macie.project_archive(
                operation, params=params, response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        if self.collector == iam.COLLECTOR and (service, operation) in iam.OPERATIONS:
            params, response, error, status = iam.project_archive(
                operation, params=params, response=response, error=error, http_status=http_status
            )
            response_metadata = {}
        if (self.collector, service, operation) in secrets_kms.OPERATIONS:
            params, response, error, status = secrets_kms.project_archive(
                self.collector,
                operation,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
            )
            response_metadata = {}
        if (self.collector, service, operation) in topology.OPERATIONS:
            params, response, error, status = topology.project_archive(
                self.collector,
                operation,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
            )
            response_metadata = {}
        if (self.collector, service, operation) in inventory.OPERATIONS:
            params, response, error, status = inventory.project_archive(
                self.collector,
                service,
                operation,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
            )
            response_metadata = {}
        if (self.collector, service, operation) in services.OPERATIONS:
            params, response, error, status = services.project_archive(
                self.collector,
                service,
                operation,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
                region=region,
                account_id=self.account_id,
            )
            response_metadata = {}
        if (self.collector, service, operation) in phase9.OPERATIONS:
            params, response, error, status = self._phase9.project(
                self.collector,
                service,
                operation,
                params=params,
                response=response,
                error=error,
                http_status=http_status,
                account_id=self.account_id,
            )
            response_metadata = {}
        key = (service, operation, region)
        self._seq[key] += 1
        relative = Path("raw") / service / operation / f"{region}-{self._seq[key]:04d}.json.gz"
        record = {
            "service": service,
            "operation": operation,
            "region": region,
            "client_region": client_region,
            "endpoint_url": endpoint_url,
            "params": _jsonable(dict(params or {})),
            "started_at": _format_utc(started_at),
            "finished_at": _format_utc(finished_at),
            "attempts": attempts,
            "http_status": http_status,
            "response_metadata": _jsonable(dict(response_metadata or {})),
            "response": _jsonable(dict(response or {})) if response is not None else None,
            "error": _jsonable(dict(error)) if error is not None else None,
            "status": status,
            "drystone_version": self.version,
            "collector": self.collector,
        }
        if coverage is not None:
            record["coverage"] = coverage
        data = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as raw_file:
            with gzip.GzipFile(fileobj=raw_file, mode="wb", mtime=0, filename="") as gz:
                gz.write(data)
        self._index.append(
            {
                "path": relative.as_posix(),
                "service": service,
                "operation": operation,
                "region": region,
                "collector": self.collector,
                "started_at": _format_utc(started_at),
                "status": status,
            }
        )

    def write_index(self) -> None:
        path = self.root / "raw" / "index.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(self._index, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
