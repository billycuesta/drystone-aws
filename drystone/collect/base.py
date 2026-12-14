"""Collector framework: context, protocol, entry builders and the run loop.

The only output of a collector is ``EvidenceEntry`` objects (one per evidence
key and region); ``run_collectors`` assembles them into an ``EvidenceSnapshot``.

Design rules enforced here (see PLAN.md, Fase 2 — Colector):

- One entry per (key, region); a full paginator run produces one entry even
  across many pages. An empty list is a VALID ``collected`` result.
- Errors never become empty data: a failed call yields a non-collected entry
  with the classified status and the original error code/message, and a
  paginator failure on any page discards all partial data (status ``error``).
- Collectors declare ``produces`` (evidence key -> IAM actions used). Producing
  an undeclared key or undeclared action is a collector bug and raises.
"""

import abc
import platform
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import TypeAdapter

from drystone.audit.raw import _format_utc
from drystone.collect.errors import classify_error, error_code, error_message
from drystone.collect.session import drystone_commit, drystone_version, make_client
from drystone.core.evidence import (
    CollectionStatus,
    EvidenceEntry,
    EvidenceSnapshot,
    SnapshotManifest,
)
from drystone.core.runlog import current_runlog

GLOBAL_REGION = "global"

Scope = Literal["global", "regional"]

_JSON_ADAPTER: TypeAdapter[Any] = TypeAdapter(Any)


def _normalize_datetimes(data: Any) -> Any:
    """Normalize datetimes recursively using the raw recorder's UTC formatter."""
    if isinstance(data, datetime):
        return _format_utc(data)
    if isinstance(data, Mapping):
        return {key: _normalize_datetimes(value) for key, value in data.items()}
    if isinstance(data, (list, tuple)):
        return [_normalize_datetimes(value) for value in data]
    return data


def _jsonify(data: Any) -> Any:
    """Convert boto3 payloads (datetimes, Decimals, ...) to JSON-native values."""
    if data is None or isinstance(data, (str, int, float, bool)):
        return data
    return _JSON_ADAPTER.dump_python(_normalize_datetimes(data), mode="json")


class CollectorContractError(RuntimeError):
    """A collector produced data outside its declared contract (collector bug)."""


class MissingResultKey(RuntimeError):
    """A paginator result key is absent from the modeled operation output."""


@dataclass(frozen=True, slots=True)
class CollectionProgress:
    """Progress for one completed collector-region unit."""

    completed: int
    total: int
    collector: str
    region: str


ProgressCallback = Callable[[CollectionProgress], None]


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class CollectionContext:
    """Everything a collector needs: session, identity, scope and clock.

    ``clock`` is injectable so tests (and the snapshot manifest) are
    deterministic. For regional collectors the runner calls ``collect`` once
    per region with ``regions`` narrowed to that single region.
    """

    session: Any  # boto3.session.Session
    account_id: str
    partition: str = "aws"
    regions: tuple[str, ...] = ()
    clock: Callable[[], datetime] = field(default=_utc_now)
    raw_recorder: Any | None = None
    profile: str | None = None
    output_name: str | None = None
    collected_by: str | None = None
    redact_host: bool = False

    def client(self, service: str, region: str) -> Any:
        """Create a client honouring retry config and global/partition mapping."""
        return make_client(
            self.session,
            service,
            region,
            self.partition,
            raw_recorder=self.raw_recorder,
            clock=self.clock,
        )


class Collector(abc.ABC):
    """Base class for per-service collectors."""

    #: Service name, e.g. "iam". Used only for diagnostics.
    service: str
    #: Declared contract: evidence key -> tuple of IAM actions used to produce it.
    produces: dict[str, tuple[str, ...]] = {}
    #: "global" collectors run once with region "global"; regional ones run per region.
    scope: Scope = "regional"

    def applies_to_region(self, region: str) -> bool:
        """Whether the collector is in scope, before enforcing output completeness."""
        return True

    @abc.abstractmethod
    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        """Yield one EvidenceEntry per declared key (per region for regional scope)."""


def enforce_contract(collector: Collector, entry: EvidenceEntry) -> None:
    """Raise if ``entry`` violates the collector's declared ``produces`` mapping."""
    if entry.key not in collector.produces:
        raise CollectorContractError(
            f"collector {collector.service!r} produced undeclared key {entry.key!r}"
        )
    declared = set(collector.produces[entry.key])
    undeclared = [call for call in entry.api_calls if call not in declared]
    if undeclared:
        raise CollectorContractError(
            f"collector {collector.service!r} used undeclared actions "
            f"{undeclared} for key {entry.key!r}"
        )


def _build_entry(
    ctx: CollectionContext,
    *,
    key: str,
    region: str,
    status: CollectionStatus,
    data: Any,
    api_calls: tuple[str, ...],
    exc: BaseException | None = None,
    code: str | None = None,
    message: str | None = None,
) -> EvidenceEntry:
    """Create an EvidenceEntry, attaching error details when the call failed."""
    kwargs: dict[str, Any] = {
        "key": key,
        "region": region,
        "status": status,
        "data": _jsonify(data) if status is CollectionStatus.collected else data,
        "api_calls": api_calls,
        "collected_at": ctx.clock(),
    }
    if exc is not None:
        # Never swallow: keep code and message alongside the classified status.
        code = error_code(exc)
        message = error_message(exc)
    if code is not None:
        kwargs["error_code"] = code
        kwargs["error_message"] = message
    return EvidenceEntry(**kwargs)


def _declared_output_members(client: Any, operation: str) -> set[str] | None:
    """Return an operation's modeled output members, if a botocore model exists."""
    try:
        api_operation = client.meta.method_to_api_mapping[operation]
        output_shape = client.meta.service_model.operation_model(api_operation).output_shape
        return set(output_shape.members) if output_shape is not None else set()
    except (AttributeError, KeyError, TypeError):
        # Lightweight test doubles and custom clients may not expose botocore models.
        return None


def _validate_paginated_result_keys(
    client: Any, operation: str, result_keys: Iterable[str]
) -> None:
    members = _declared_output_members(client, operation)
    if members is None:
        return
    for result_key in result_keys:
        if result_key not in members:
            raise MissingResultKey(
                f"result key {result_key!r} is not declared in the {operation}() output shape"
            )


def _client_service(client: Any) -> str:
    try:
        return str(client.meta.service_model.service_name)
    except AttributeError:
        return "unknown"


def _log_aws_call(
    client: Any,
    *,
    region: str,
    operation: str,
    status: str,
    started: float,
    error: BaseException | None = None,
) -> None:
    current_runlog().aws_call(
        service=_client_service(client),
        region=region,
        action=operation,
        status=status,
        error_code=error_code(error) if error is not None else None,
        duration_ms=max(0, int((time.monotonic() - started) * 1000)),
        attempt=None,
    )


def _log_transform_error(*, key: str, region: str, exc: BaseException) -> None:
    current_runlog().event(
        "collector",
        level="error",
        key=key,
        region=region,
        status="error",
        stage="transform",
        exception_type=type(exc).__name__,
    )


def _failure_entry(
    ctx: CollectionContext,
    *,
    key: str,
    region: str,
    api_calls: tuple[str, ...],
    exc: BaseException,
    service_disabled: Iterable[str],
) -> EvidenceEntry:
    return _build_entry(
        ctx,
        key=key,
        region=region,
        status=classify_error(exc, service_disabled=service_disabled),
        data=None,
        api_calls=api_calls,
        exc=exc,
    )


def collect_paginated(
    ctx: CollectionContext,
    *,
    key: str,
    region: str,
    client: Any,
    operation: str,
    result_key: str,
    api_calls: tuple[str, ...],
    service_disabled: Iterable[str] = (),
    **params: Any,
) -> EvidenceEntry:
    """Run a full paginator for ``operation`` and return ONE entry for ``key``.

    Success -> ``collected`` with the concatenated pages (``[]`` is valid).
    Any error on any page -> a non-collected entry with classified status and
    error details; partial page data is DISCARDED, never stored as collected.
    """
    items: list[Any] = []
    started = time.monotonic()
    try:
        _validate_paginated_result_keys(client, operation, (result_key,))
        paginator = client.get_paginator(operation)
        for page in paginator.paginate(**params):
            if not isinstance(page, Mapping):
                raise TypeError(f"{operation}() paginator page must be a mapping")
            if result_key in page and not isinstance(page[result_key], list):
                raise TypeError(f"{operation}() result {result_key!r} must be a list")
            items.extend(page.get(result_key) or [])
            _log_aws_call(
                client, region=region, operation=operation, status="success", started=started
            )
            started = time.monotonic()
    except Exception as exc:  # noqa: BLE001 - classified and recorded, never swallowed
        _log_aws_call(
            client, region=region, operation=operation, status="error", started=started, error=exc
        )
        return _failure_entry(
            ctx,
            key=key,
            region=region,
            api_calls=api_calls,
            exc=exc,
            service_disabled=service_disabled,
        )
    return _build_entry(
        ctx,
        key=key,
        region=region,
        status=CollectionStatus.collected,
        data=items,
        api_calls=api_calls,
    )


def collect_paginated_multi(
    ctx: CollectionContext,
    *,
    key: str,
    region: str,
    client: Any,
    operation: str,
    result_keys: tuple[str, ...],
    api_calls: tuple[str, ...],
    transform: Callable[[dict[str, Any]], Any] | None = None,
    service_disabled: Iterable[str] = (),
    **params: Any,
) -> EvidenceEntry:
    """Paginate an operation whose response carries SEVERAL list keys.

    Pages are merged per ``result_key`` into one dict; ``transform`` may then
    post-process the merged dict (e.g. decode URL-encoded policy documents).
    Same rules as :func:`collect_paginated`: one entry for the whole run, an
    empty result is valid ``collected`` data, and any failure on any page (or
    inside ``transform``) discards ALL partial data and yields the classified
    non-collected status with the original error details.
    """
    merged: dict[str, list[Any]] = {result_key: [] for result_key in result_keys}
    started = time.monotonic()
    try:
        _validate_paginated_result_keys(client, operation, result_keys)
        paginator = client.get_paginator(operation)
        for page in paginator.paginate(**params):
            if not isinstance(page, Mapping):
                raise TypeError(f"{operation}() paginator page must be a mapping")
            for result_key in result_keys:
                if result_key in page and not isinstance(page[result_key], list):
                    raise TypeError(f"{operation}() result {result_key!r} must be a list")
                merged[result_key].extend(page.get(result_key) or [])
            _log_aws_call(
                client, region=region, operation=operation, status="success", started=started
            )
            started = time.monotonic()
    except Exception as exc:  # noqa: BLE001 - classified and recorded, never swallowed
        _log_aws_call(
            client, region=region, operation=operation, status="error", started=started, error=exc
        )
        return _failure_entry(
            ctx,
            key=key,
            region=region,
            api_calls=api_calls,
            exc=exc,
            service_disabled=service_disabled,
        )
    data: Any = merged
    if transform is not None:
        try:
            data = transform(data)
        except Exception as exc:  # noqa: BLE001 - local transform failure becomes evidence error
            _log_transform_error(key=key, region=region, exc=exc)
            return _failure_entry(
                ctx,
                key=key,
                region=region,
                api_calls=api_calls,
                exc=exc,
                service_disabled=service_disabled,
            )
    return _build_entry(
        ctx,
        key=key,
        region=region,
        status=CollectionStatus.collected,
        data=data,
        api_calls=api_calls,
    )


def collect_call(
    ctx: CollectionContext,
    *,
    key: str,
    region: str,
    client: Any,
    operation: str,
    api_calls: tuple[str, ...],
    result_key: str | None = None,
    transform: Callable[[Any], Any] | None = None,
    service_disabled: Iterable[str] = (),
    **params: Any,
) -> EvidenceEntry:
    """Run one non-paginated API call (snake_case ``operation`` method name).

    ``result_key`` extracts one field from the response (the whole response is
    kept when None); a missing ``result_key`` yields an explicit ``error``
    entry, never ``collected`` with null data. ``transform`` is applied to the
    extracted payload before it is stored (e.g. CSV -> dict).
    """
    started = time.monotonic()
    try:
        response = getattr(client, operation)(**params)
        _log_aws_call(client, region=region, operation=operation, status="success", started=started)
    except Exception as exc:  # noqa: BLE001 - classified and recorded, never swallowed
        _log_aws_call(
            client, region=region, operation=operation, status="error", started=started, error=exc
        )
        return _failure_entry(
            ctx,
            key=key,
            region=region,
            api_calls=api_calls,
            exc=exc,
            service_disabled=service_disabled,
        )
    if result_key is None:
        data: Any = response
    elif result_key in response:
        data = response[result_key]
    else:
        return _build_entry(
            ctx,
            key=key,
            region=region,
            status=CollectionStatus.error,
            data=None,
            api_calls=api_calls,
            code="MissingResultKey",
            message=f"result key {result_key!r} missing in response of {operation}()",
        )
    if transform is not None:
        try:
            data = transform(data)
        except Exception as exc:  # noqa: BLE001 - local transform failure becomes evidence error
            _log_transform_error(key=key, region=region, exc=exc)
            return _failure_entry(
                ctx,
                key=key,
                region=region,
                api_calls=api_calls,
                exc=exc,
                service_disabled=service_disabled,
            )
    return _build_entry(
        ctx,
        key=key,
        region=region,
        status=CollectionStatus.collected,
        data=data,
        api_calls=api_calls,
    )


def _failure_entries(
    ctx: CollectionContext,
    collector: Collector,
    region: str,
    exc: BaseException,
    produced: set[str],
) -> Iterator[EvidenceEntry]:
    """One non-collected entry per declared key NOT already produced for this region.

    Keeps partial successes and closes the completeness gap without creating
    duplicate (key, region) pairs.
    """
    for key, actions in collector.produces.items():
        if key in produced:
            continue
        yield _build_entry(
            ctx,
            key=key,
            region=region,
            status=classify_error(exc),
            data=None,
            api_calls=tuple(actions),
            exc=exc,
        )


def _did_not_produce_entries(
    ctx: CollectionContext,
    collector: Collector,
    region: str,
    produced: set[str],
) -> Iterator[EvidenceEntry]:
    """Completeness contract: an absent declared key must never be a silent hole."""
    for key, actions in collector.produces.items():
        if key in produced:
            continue
        yield _build_entry(
            ctx,
            key=key,
            region=region,
            status=CollectionStatus.error,
            data=None,
            api_calls=tuple(actions),
            code="CollectorDidNotProduceKey",
            message=(
                f"collector {collector.service!r} did not produce declared "
                f"key {key!r} for region {region!r}"
            ),
        )


def run_collectors(
    ctx: CollectionContext,
    collectors: Iterable[Collector],
    *,
    progress: ProgressCallback | None = None,
    only: frozenset[tuple[Collector, str]] | None = None,
) -> EvidenceSnapshot:
    """Run every collector and assemble a validated ``EvidenceSnapshot``.

    - Global collectors run once with region ``"global"``.
    - Regional collectors run once per region of ``ctx.regions``; for each run
      ``ctx.regions`` is narrowed to that single region so a plain
      ``for region in ctx.regions`` loop in the collector stays correct.
    - An exception inside a collector keeps the entries already produced for
      the region and adds a classified error entry ONLY for the remaining
      declared keys; the run is never aborted.
    - Completeness: after a collector run, every declared key still missing
      gets an ``error`` entry with code ``CollectorDidNotProduceKey``.
    - Contract violations (undeclared key/action, duplicate or foreign-region
      entry within one region, empty action lists) raise
      ``CollectorContractError``: they are bugs, not AWS conditions.
    """
    started_at = ctx.clock()
    entries: list[EvidenceEntry] = []
    collector_list = tuple(collectors)
    selected_regions: dict[int, set[str]] = {}
    if only is not None:
        for collector, region in only:
            selected_regions.setdefault(id(collector), set()).add(region)
        collector_list = tuple(c for c in collector_list if id(c) in selected_regions)

    def scoped_regions(collector):
        regions = (GLOBAL_REGION,) if collector.scope == "global" else ctx.regions
        applies = getattr(collector, "applies_to_region", None)
        return tuple(
            region
            for region in regions
            if (only is None or region in selected_regions.get(id(collector), set()))
            and (applies is None or applies(region))
        )

    plan = tuple((collector, scoped_regions(collector)) for collector in collector_list)
    total_units = sum(len(regions) for _, regions in plan)
    completed_units = 0
    if progress is not None:
        # Report 0/N up front: the first unit (IAM) can take over a minute.
        progress(CollectionProgress(completed=0, total=total_units, collector="", region=""))
    for collector, regions in plan:
        if collector.scope not in ("global", "regional"):
            raise CollectorContractError(f"invalid scope {collector.scope!r}")
        for key, actions in collector.produces.items():
            if not tuple(actions):
                raise CollectorContractError(
                    f"collector {collector.service!r} declares no IAM actions for {key!r}"
                )
        for region in regions:
            run_ctx = ctx if collector.scope == "global" else replace(ctx, regions=(region,))
            produced: set[str] = set()
            try:
                if run_ctx.raw_recorder is not None:
                    run_ctx.raw_recorder.collector = collector.service
                    run_ctx.raw_recorder.account_id = run_ctx.account_id
                for entry in collector.collect(run_ctx):
                    enforce_contract(collector, entry)
                    if entry.region != region:
                        raise CollectorContractError(
                            f"collector {collector.service!r} produced {entry.key!r} for "
                            f"region {entry.region!r} during a {region!r} run"
                        )
                    if entry.key in produced:
                        raise CollectorContractError(
                            f"collector {collector.service!r} produced {entry.key!r} "
                            f"twice for region {region!r}"
                        )
                    produced.add(entry.key)
                    entries.append(entry)
                    current_runlog().collector(
                        key=entry.key,
                        region=entry.region,
                        status=entry.status.value,
                        entries=1,
                    )
            except CollectorContractError:
                raise
            except Exception as exc:  # noqa: BLE001 - recorded per key, run continues
                failures = list(_failure_entries(ctx, collector, region, exc, produced))
                produced.update(collector.produces)  # remaining keys are covered
                entries.extend(failures)
                for entry in failures:
                    current_runlog().collector(
                        key=entry.key,
                        region=entry.region,
                        status=entry.status.value,
                        entries=1,
                    )
            finally:
                if run_ctx.raw_recorder is not None:
                    run_ctx.raw_recorder.collector = None
            missing_entries = list(_did_not_produce_entries(ctx, collector, region, produced))
            entries.extend(missing_entries)
            for entry in missing_entries:
                current_runlog().collector(
                    key=entry.key,
                    region=entry.region,
                    status=entry.status.value,
                    entries=1,
                )
            completed_units += 1
            if progress is not None:
                progress(
                    CollectionProgress(
                        completed=completed_units,
                        total=total_units,
                        collector=collector.service,
                        region=region,
                    )
                )
    finished_at = ctx.clock()

    manifest = SnapshotManifest(
        account_id=ctx.account_id,
        partition=ctx.partition,
        regions=tuple(ctx.regions),
        started_at=started_at,
        finished_at=finished_at,
        drystone_version=drystone_version(),
        collected_by=ctx.collected_by,
        schema_version=2,
        drystone_commit=drystone_commit(),
        host="<redacted>" if ctx.redact_host else platform.node(),
        profile=ctx.profile,
        parameters={"regions": list(ctx.regions), "output": ctx.output_name},
    )
    return EvidenceSnapshot(manifest=manifest, entries=tuple(entries))
