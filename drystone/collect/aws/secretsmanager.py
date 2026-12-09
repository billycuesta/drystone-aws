"""SecretsManager collector: regional secret inventory, details and policies.

Evidence keys follow ``audit/secretsmanager-catalog.md`` ("Catálogo de
evidencia"): ``secretsmanager/secrets``, ``secretsmanager/secret_details``
and ``secretsmanager/resource_policies``, one entry per key and region.
``secretsmanager/secret_versions`` is F3 and intentionally NOT produced;
``cloudwatch/alarms`` and ``events/rules`` are not produced here either
(their check SM-012 is blocked pending product decisions).

Error and privacy rules (catalog, cross-cutting contract):

- A ``ListSecrets`` page failure classifies the whole regional entry via the
  framework mapping (partial pages are discarded, never stored as collected);
  dependent keys become ``DependencyNotCollected`` errors.
- Per-ARN enrichment (``DescribeSecret``) and ``GetResourcePolicy`` failures
  are recorded per ARN inside the regional entry with the classified status
  (``access_denied`` / ``service_disabled`` / ``error``) plus code and
  message: never a silent None, never an empty map, never dropping other
  secrets. ``ResourceNotFoundException`` is the legitimate ``not_found``
  state (secret deleted mid-run).
- A ``GetResourcePolicy`` response WITHOUT ``ResourcePolicy`` is the
  confirmed-absent state (``absent``), distinct from an API error. An
  unparsable policy document is kept as ``parse_error`` with its raw text.
- AWS dates are normalized to ISO 8601 UTC strings before building entries;
  absent optional fields stay absent (no sentinels, no invented defaults
  like "Default AWS managed key" or ``[]`` for ReplicationStatus).
- Secret VALUES are never collected: this module must not call
  ``GetSecretValue``/``BatchGetSecretValue`` anywhere.
- An empty ``collected`` inventory is a real empty list.
"""

import json
from collections.abc import Iterable, Mapping
from typing import Any

from botocore.exceptions import ClientError

from drystone.collect.base import (
    CollectionContext,
    Collector,
    _build_entry,
    collect_paginated,
)
from drystone.collect.errors import classify_error, error_code, error_message
from drystone.core.evidence import CollectionStatus, EvidenceEntry

_KEY_SECRETS = "secretsmanager/secrets"
_KEY_DETAILS = "secretsmanager/secret_details"
_KEY_POLICIES = "secretsmanager/resource_policies"

#: Item-level states that are not API failures (see module docstring).
STATUS_NOT_FOUND = "not_found"
STATUS_ABSENT = "absent"
STATUS_PARSE_ERROR = "parse_error"
#: GetResourcePolicy rejected for a secret scheduled for deletion (DeletedDate set).
STATUS_PENDING_DELETION = "pending_deletion"

#: Error code Secrets Manager returns when an operation targets a secret that
#: is marked for deletion.
_PENDING_DELETION_CODES = frozenset({"InvalidRequestException"})

#: Legitimate absence of the sub-resource itself (deleted mid-run).
_NOT_FOUND_CODES = frozenset({"ResourceNotFoundException"})

#: Inventory fields kept per the catalog, besides ARN and Name.
_INVENTORY_FIELDS = (
    "Description",
    "KmsKeyId",
    "CreatedDate",
    "DeletedDate",
    "OwningService",
    "RotationEnabled",
    "RotationRules",
    "RotationLambdaARN",
    "LastRotatedDate",
    "LastChangedDate",
    "LastAccessedDate",
    "Tags",
    "PrimaryRegion",
    "SecretVersionsToStages",
)

#: A missing one of these inventory fields requires DescribeSecret confirmation:
#: "la mera omisión no es default seguro" (catalog, cross-cutting contract).
_CONFIRM_FIELDS = ("Description", "KmsKeyId", "RotationRules", "RotationLambdaARN")

#: DescribeSecret fields kept in the per-ARN detail record.
_DETAIL_FIELDS = (
    "Description",
    "KmsKeyId",
    "CreatedDate",
    "DeletedDate",
    "OwningService",
    "RotationEnabled",
    "RotationRules",
    "RotationLambdaARN",
    "LastRotatedDate",
    "LastChangedDate",
    "LastAccessedDate",
    "NextRotationDate",
    "PrimaryRegion",
    "ReplicationStatus",
)


def _needs_details(record: Mapping[str, Any]) -> bool:
    """DescribeSecret is called only for replica involvement or to confirm a
    check-relevant field the inventory entry does not carry (catalog: "por ARN
    que requiera réplica o completar metadatos ausentes, no por todos sin
    necesidad"). Primary secrets are not enriched solely to discover their
    ReplicationStatus; their replica destinations may therefore be absent from
    ``secret_details`` unless another field requires enrichment."""
    return "PrimaryRegion" in record or any(field not in record for field in _CONFIRM_FIELDS)


def _parse_document(raw: Any) -> tuple[Any, str | None]:
    """Parse a ResourcePolicy document; returns (document, parse_error)."""
    if not isinstance(raw, str):
        return None, "ResourcePolicy is not a string"
    try:
        document = json.loads(raw)
    except ValueError as exc:
        return None, str(exc)
    if not isinstance(document, dict):
        return None, "ResourcePolicy is not a JSON object"
    return document, None


def _item_error(exc: BaseException) -> dict[str, Any]:
    """Per-ARN error fields: classified status plus the original error."""
    if isinstance(exc, ClientError) and error_code(exc) in _NOT_FOUND_CODES:
        return {
            "Status": STATUS_NOT_FOUND,
            "ErrorCode": error_code(exc),
            "ErrorMessage": error_message(exc),
        }
    return {
        "Status": classify_error(exc).value,
        "ErrorCode": error_code(exc),
        "ErrorMessage": error_message(exc),
    }


def _policy_error(exc: BaseException, record: Mapping[str, Any]) -> dict[str, Any]:
    """Per-ARN GetResourcePolicy error; a rejection for a secret scheduled for
    deletion keeps its code/message under a dedicated status."""
    if (
        isinstance(exc, ClientError)
        and "DeletedDate" in record
        and error_code(exc) in _PENDING_DELETION_CODES
    ):
        return {
            "Status": STATUS_PENDING_DELETION,
            "ErrorCode": error_code(exc),
            "ErrorMessage": error_message(exc),
        }
    return _item_error(exc)


class SecretsManagerCollector(Collector):
    """Collect the regional SecretsManager evidence keys from the catalog."""

    service = "secretsmanager"
    scope = "regional"
    produces = {
        _KEY_SECRETS: ("secretsmanager:ListSecrets",),
        _KEY_DETAILS: ("secretsmanager:DescribeSecret",),
        _KEY_POLICIES: ("secretsmanager:GetResourcePolicy",),
    }

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        for region in ctx.regions:
            client = ctx.client("secretsmanager", region)
            inventory = self._secrets(ctx, client, region)
            yield inventory
            yield self._secret_details(ctx, client, region, inventory)
            yield self._resource_policies(ctx, client, region, inventory)

    def _dependency_error(
        self,
        ctx: CollectionContext,
        *,
        key: str,
        region: str,
        api_calls: tuple[str, ...],
        dependency: EvidenceEntry,
    ) -> EvidenceEntry | None:
        """Error entry when a derived key cannot be computed from the inventory."""
        if dependency.status is CollectionStatus.collected:
            return None
        return _build_entry(
            ctx,
            key=key,
            region=region,
            status=CollectionStatus.error,
            data=None,
            api_calls=api_calls,
            code="DependencyNotCollected",
            message=(
                f"{key!r} depends on {_KEY_SECRETS!r} which was not collected "
                f"(status {dependency.status.value})"
            ),
        )

    # -- secretsmanager/secrets ----------------------------------------------

    def _secrets(self, ctx: CollectionContext, client: Any, region: str) -> EvidenceEntry:
        """Fully paginated ListSecrets (NextToken to exhaustion), normalized.

        Only the catalog fields present in the response are kept; absent
        optional fields stay absent instead of becoming sentinels.
        """
        api_calls = self.produces[_KEY_SECRETS]
        entry = collect_paginated(
            ctx,
            key=_KEY_SECRETS,
            region=region,
            client=client,
            operation="list_secrets",
            result_key="SecretList",
            api_calls=api_calls,
            IncludePlannedDeletion=True,
        )
        if entry.status is not CollectionStatus.collected:
            return entry
        records: list[dict[str, Any]] = []
        for item in entry.data:
            record: dict[str, Any] = {"ARN": item.get("ARN"), "Name": item.get("Name")}
            for field in _INVENTORY_FIELDS:
                if field in item:
                    record[field] = item[field]
            records.append(record)
        return _build_entry(
            ctx,
            key=_KEY_SECRETS,
            region=region,
            status=CollectionStatus.collected,
            data=records,
            api_calls=api_calls,
        )

    # -- secretsmanager/secret_details ---------------------------------------

    def _secret_details(
        self, ctx: CollectionContext, client: Any, region: str, inventory: EvidenceEntry
    ) -> EvidenceEntry:
        """DescribeSecret per ARN that needs enrichment (see _needs_details).

        The regional data is a map ``{ARN: {Status, Data? | ErrorCode, ...}}``
        (catalog: enrichment stored per ARN inside the regional entry) so a
        denial for one ARN never discards the evidence for the others. Absent
        fields stay absent; a missing response is never replaced by an invented
        default or an empty ReplicationStatus list.
        """
        api_calls = self.produces[_KEY_DETAILS]
        dependency = self._dependency_error(
            ctx, key=_KEY_DETAILS, region=region, api_calls=api_calls, dependency=inventory
        )
        if dependency is not None:
            return dependency
        details: dict[str, Any] = {}
        for record in inventory.data:
            arn = str(record["ARN"])
            if not _needs_details(record):
                continue
            try:
                response = client.describe_secret(SecretId=arn)
            except Exception as exc:  # noqa: BLE001 - per-ARN status, other ARNs kept
                details[arn] = _item_error(exc)
                continue
            details[arn] = {
                "Status": CollectionStatus.collected.value,
                "Data": {field: response[field] for field in _DETAIL_FIELDS if field in response},
            }
        return _build_entry(
            ctx,
            key=_KEY_DETAILS,
            region=region,
            status=CollectionStatus.collected,
            data=details,
            api_calls=api_calls,
        )

    # -- secretsmanager/resource_policies --------------------------------------

    def _resource_policies(
        self, ctx: CollectionContext, client: Any, region: str, inventory: EvidenceEntry
    ) -> EvidenceEntry:
        """GetResourcePolicy per ARN, parsed, with confirmed absence kept apart.

        A response WITHOUT ``ResourcePolicy`` is the confirmed-absent state
        (``absent``); an API error keeps its classified status per ARN (never
        a silent None like v1); an unparsable document stays as ``parse_error``
        with its raw text.
        """
        api_calls = self.produces[_KEY_POLICIES]
        dependency = self._dependency_error(
            ctx, key=_KEY_POLICIES, region=region, api_calls=api_calls, dependency=inventory
        )
        if dependency is not None:
            return dependency
        policies: dict[str, Any] = {}
        for record in inventory.data:
            arn = str(record["ARN"])
            try:
                response = client.get_resource_policy(SecretId=arn)
            except Exception as exc:  # noqa: BLE001 - per-ARN status, other ARNs kept
                policies[arn] = _policy_error(exc, record)
                continue
            raw = response.get("ResourcePolicy")
            if raw is None:
                policies[arn] = {"Status": STATUS_ABSENT}
                continue
            document, parse_error = _parse_document(raw)
            if parse_error is not None:
                policies[arn] = {
                    "Status": STATUS_PARSE_ERROR,
                    "Raw": raw,
                    "ParseError": parse_error,
                }
            else:
                policies[arn] = {
                    "Status": CollectionStatus.collected.value,
                    "Document": document,
                }
        return _build_entry(
            ctx,
            key=_KEY_POLICIES,
            region=region,
            status=CollectionStatus.collected,
            data=policies,
            api_calls=api_calls,
        )
