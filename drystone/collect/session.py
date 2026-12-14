"""boto3 session/client plumbing for the collectors.

Every client is created with adaptive retries and a Drystone user-agent tag.
The literal region ``"global"`` maps to the partition endpoint region used by
global services (IAM, STS global endpoints, Organizations, ...).
"""

import importlib.metadata
import json
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from botocore.config import Config

# Region of the global-service endpoints per AWS partition.
GLOBAL_REGION_BY_PARTITION: dict[str, str] = {
    "aws": "us-east-1",
    "aws-us-gov": "us-gov-west-1",
    "aws-cn": "cn-north-1",
}


def drystone_version() -> str:
    """Installed Drystone version, or "0.0.0" when metadata is unavailable."""
    try:
        return importlib.metadata.version("drystone")
    except importlib.metadata.PackageNotFoundError:
        return "0.0.0"


_COMMIT_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_GIT_TIMEOUT_SECONDS = 5


def _checkout_root() -> Path | None:
    """Root of the git checkout Drystone is running from, if any."""
    root = Path(__file__).resolve().parents[2]
    return root if (root / ".git").exists() else None


def _git(root: Path, *args: str) -> str | None:
    try:
        result = subprocess.run(
            ["git", *args],  # noqa: S607 - fixed argv, no shell, no user input
            cwd=root,
            capture_output=True,
            text=True,
            timeout=_GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def drystone_commit() -> str | None:
    """Commit this Drystone build comes from, or None when it cannot be established.

    Installation metadata wins (``uv tool install git+...`` records it); otherwise a git
    checkout is asked, with ``+dirty`` appended for uncommitted changes inside the
    ``drystone`` package. Never raises.
    """
    try:
        raw = importlib.metadata.distribution("drystone").read_text("direct_url.json")
        commit = json.loads(raw)["vcs_info"]["commit_id"] if raw else None
        if isinstance(commit, str) and _COMMIT_ID.fullmatch(commit):
            return commit
    except Exception:  # noqa: BLE001 - provenance is best effort and must not fail a run
        pass
    try:
        root = _checkout_root()
        head = _git(root, "rev-parse", "HEAD") if root else None
        commit = head.strip() if head else ""
        if root is None or not _COMMIT_ID.fullmatch(commit):
            return None
        # Only the package itself counts: untracked notes or lock files next to it do not
        # change the code that ran.
        status = _git(root, "status", "--porcelain", "--", "drystone")
        if status is None:
            return None
        return commit + ("+dirty" if status.strip() else "")
    except Exception:  # noqa: BLE001
        return None


def resolve_region(region: str, partition: str = "aws") -> str:
    """Map the logical ``"global"`` region to the partition's global endpoint region."""
    if region != "global":
        return region
    try:
        return GLOBAL_REGION_BY_PARTITION[partition]
    except KeyError as exc:
        raise ValueError(f"unknown AWS partition: {partition!r}") from exc


def retry_config() -> Config:
    """Botocore config shared by every client: adaptive retries + user agent."""
    return Config(
        retries={"mode": "adaptive", "max_attempts": 10},
        user_agent_extra=f"drystone/{drystone_version()}",
    )


def _operation_name(model: Any) -> str:
    return str(getattr(model, "name", model))


def _service_name(model: Any, fallback: str) -> str:
    try:
        return str(model.service_model.service_name)
    except AttributeError:
        return fallback


def _register_raw_recorder(client: Any, logical_region: str, recorder: Any, clock: Any) -> None:
    # Register once per client object: a second registration would record every call twice.
    registered = getattr(client, "_drystone_raw_registration", None)
    if (
        isinstance(registered, tuple)
        and registered[0] is recorder
        and registered[1] == logical_region
    ):
        return
    client._drystone_raw_registration = (recorder, logical_region)

    def provide_params(
        params: dict[str, Any], model: Any, context: dict[str, Any], **_: Any
    ) -> None:
        context["drystone_raw_started_at"] = clock()
        context["drystone_raw_params"] = dict(params)
        context["drystone_raw_operation"] = _operation_name(model)

    def after_call(
        http_response: Any, parsed: dict[str, Any], model: Any, context: dict[str, Any], **_: Any
    ) -> None:
        operation = _operation_name(model)
        service = _service_name(model, client.meta.service_model.service_name)
        metadata = dict((parsed or {}).get("ResponseMetadata") or {})
        status_code = getattr(http_response, "status_code", None)
        error = None
        response = parsed
        if status_code is not None and status_code >= 400:
            parsed_error = dict((parsed or {}).get("Error") or {})
            error = {"code": parsed_error.get("Code"), "message": parsed_error.get("Message")}
            # ECS errors can carry partial batch results; the recorder projects them.
            response = parsed if service == "ecs" else None
        recorder.capture(
            service=service,
            operation=operation,
            region=logical_region,
            client_region=client.meta.region_name,
            endpoint_url=client.meta.endpoint_url,
            params=context.get("drystone_raw_params", {}),
            started_at=context.get("drystone_raw_started_at", clock()),
            finished_at=clock(),
            http_status=status_code,
            response_metadata=metadata,
            response=response,
            error=error,
            attempts=metadata.get("RetryAttempts"),
        )

    def after_error(exception: BaseException, context: dict[str, Any], **kwargs: Any) -> None:
        model = kwargs.get("model") or kwargs.get("operation_model")
        operation = (
            _operation_name(model) if model is not None else context.get("drystone_raw_operation")
        )
        if operation is None:
            event_name = str(kwargs.get("event_name") or "")
            operation = event_name.rsplit(".", maxsplit=1)[-1] if "." in event_name else "Unknown"
        service = client.meta.service_model.service_name
        response = getattr(exception, "response", {}) or {}
        error = dict(response.get("Error") or {})
        if not error:
            error = {"Code": type(exception).__name__, "Message": str(exception)}
        metadata = dict(response.get("ResponseMetadata") or {})
        recorder.capture(
            service=service,
            operation=operation,
            region=logical_region,
            client_region=client.meta.region_name,
            endpoint_url=client.meta.endpoint_url,
            params=context.get("drystone_raw_params", {}),
            started_at=context.get("drystone_raw_started_at", clock()),
            finished_at=clock(),
            http_status=metadata.get("HTTPStatusCode"),
            response_metadata=metadata,
            response=(response or None) if service == "ecs" else None,
            error={"code": error.get("Code"), "message": error.get("Message")},
            attempts=metadata.get("RetryAttempts"),
        )

    client.meta.events.register("provide-client-params.*.*", provide_params)
    service_model = getattr(client.meta, "service_model", None)
    if getattr(service_model, "service_name", None) == "s3":
        location_event = "after-call.s3.GetBucketLocation"

        def after_other_s3_call(event_name: str, **kwargs: Any) -> None:
            if event_name != location_event:
                after_call(**kwargs)

        # The wildcard runs before botocore's operation-specific XML handler,
        # which adds LocationConstraint (including None for the default region).
        client.meta.events.register_last(location_event, after_call)
        client.meta.events.register("after-call.*.*", after_other_s3_call)
    else:
        client.meta.events.register("after-call.*.*", after_call)
    client.meta.events.register("after-call-error.*.*", after_error)


def make_client(
    session: Any,
    service: str,
    region: str,
    partition: str = "aws",
    *,
    raw_recorder: Any | None = None,
    clock: Any | None = None,
    **kwargs: Any,
) -> Any:
    """Create a boto3 client with Drystone retry settings and region mapping.

    ``session`` is a ``boto3.session.Session``. Extra ``kwargs`` (e.g.
    ``endpoint_url``) are forwarded to ``session.client``.
    """
    client = session.client(
        service_name=service,
        region_name=resolve_region(region, partition),
        config=retry_config(),
        **kwargs,
    )
    if raw_recorder is not None:
        _register_raw_recorder(client, region, raw_recorder, clock or (lambda: datetime.now(UTC)))
    return client
