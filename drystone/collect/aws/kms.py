"""KMS collector: regional key inventory, rotation status, policies and grants.

Evidence keys follow ``audit/kms-catalog.md`` ("Catálogo de evidencia"):
``kms/keys``, ``kms/key_rotation_status``, ``kms/key_policies`` and
``kms/grants``, one entry per key and region.

Error rules (catalog, applied decisions):

- A ``ListKeys`` failure classifies the whole ``kms/keys`` entry via the
  framework mapping; dependent keys become ``DependencyNotCollected`` errors.
- A failure of a PER-KEY sub-call (``DescribeKey``, ``GetKeyRotationStatus``,
  ``ListKeyPolicies``, ``GetKeyPolicy``, ``ListGrants``) is recorded inside the
  entry data with the classified status (``access_denied`` / ``service_disabled``
  / ``error``) plus the original error code and message. It never drops the
  other keys and never becomes an empty list.
- ``NotFoundException`` on a per-key/per-policy sub-call is the legitimate
  absence state ``not_found``, not an error. An unparsable policy document is
  kept as ``parse_error`` with its raw text (never silently dropped).
- An empty ``collected`` list is a real empty list.
"""

import json
from collections.abc import Iterable, Mapping
from typing import Any

from botocore.exceptions import ClientError

from drystone.collect.base import (
    CollectionContext,
    Collector,
    _build_entry,
    _failure_entry,
)
from drystone.collect.errors import classify_error, error_code, error_message
from drystone.core.evidence import CollectionStatus, EvidenceEntry

_KEY_KEYS = "kms/keys"
_KEY_ROTATION = "kms/key_rotation_status"
_KEY_POLICIES = "kms/key_policies"
_KEY_GRANTS = "kms/grants"

#: Item-level states that are not API failures (see module docstring).
STATUS_NOT_FOUND = "not_found"
STATUS_PARSE_ERROR = "parse_error"


def _item_error(exc: BaseException) -> dict[str, Any]:
    """Per-item error fields: classified status plus the original error.

    ``NotFoundException`` means the sub-resource legitimately does not exist
    (a key deleted mid-run, a policy removed between list and get); it is
    recorded as ``not_found`` instead of an error.
    """
    if isinstance(exc, ClientError) and error_code(exc) == "NotFoundException":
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


def _parse_policy(raw: Any) -> tuple[Any, str | None]:
    """Parse a GetKeyPolicy document; returns (document, parse_error)."""
    if not isinstance(raw, str):
        return None, "Policy field is not a string"
    try:
        document = json.loads(raw)
    except ValueError as exc:
        return None, str(exc)
    if not isinstance(document, dict):
        return None, "policy document is not a JSON object"
    return document, None


def _rotation_eligible(record: Mapping[str, Any]) -> bool:
    """Determine whether a collected key has metadata for rotation-status lookup.

    Only customer-managed, enabled, symmetric keys of non-external origin are
    queried. Ineligible keys get NO call and NO rotation record; their metadata
    remains available in the ``kms/keys`` evidence entry.
    """
    if record.get("Status") != CollectionStatus.collected.value:
        return False
    origin = str(record.get("Origin") or "")
    return (
        record.get("KeyManager") == "CUSTOMER"
        and record.get("KeyState") == "Enabled"
        and "SYMMETRIC" in str(record.get("KeySpec") or "")
        and origin != ""
        and "EXTERNAL" not in origin
    )


class KmsCollector(Collector):
    """Collect the regional KMS evidence keys from the catalog."""

    service = "kms"
    scope = "regional"
    produces = {
        _KEY_KEYS: ("kms:ListKeys", "kms:DescribeKey"),
        _KEY_ROTATION: ("kms:GetKeyRotationStatus",),
        _KEY_POLICIES: ("kms:ListKeyPolicies", "kms:GetKeyPolicy"),
        _KEY_GRANTS: ("kms:ListGrants",),
    }

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        for region in ctx.regions:
            client = ctx.client("kms", region)
            keys_entry = self._keys(ctx, client, region)
            yield keys_entry
            yield self._rotation_status(ctx, client, region, keys_entry)
            yield self._key_policies(ctx, client, region, keys_entry)
            yield self._grants(ctx, client, region, keys_entry)

    def _dependency_error(
        self,
        ctx: CollectionContext,
        *,
        key: str,
        region: str,
        api_calls: tuple[str, ...],
        dependency: EvidenceEntry,
    ) -> EvidenceEntry | None:
        """Error entry when a derived key cannot be computed from kms/keys."""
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
                f"{key!r} depends on {_KEY_KEYS!r} which was not collected "
                f"(status {dependency.status.value})"
            ),
        )

    # -- kms/keys ----------------------------------------------------------

    def _keys(self, ctx: CollectionContext, client: Any, region: str) -> EvidenceEntry:
        """Fully paginated ListKeys plus DescribeKey per key.

        One DescribeKey failure is recorded on that key's record only; the
        remaining keys keep their metadata.
        """
        api_calls = self.produces[_KEY_KEYS]
        listed: list[Any] = []
        try:
            paginator = client.get_paginator("list_keys")
            for page in paginator.paginate():
                listed.extend(page.get("Keys") or [])
        except Exception as exc:  # noqa: BLE001 - classified entry, never empty data
            return _failure_entry(
                ctx,
                key=_KEY_KEYS,
                region=region,
                api_calls=api_calls,
                exc=exc,
                service_disabled=(),
            )
        records: list[dict[str, Any]] = []
        for item in listed:
            key_id = str(item.get("KeyId"))
            try:
                metadata = client.describe_key(KeyId=key_id).get("KeyMetadata") or {}
            except Exception as exc:  # noqa: BLE001 - per-key status, other keys kept
                records.append({"KeyId": key_id, "Arn": item.get("KeyArn"), **_item_error(exc)})
                continue
            records.append(
                {
                    "KeyId": key_id,
                    "Arn": metadata.get("Arn") or item.get("KeyArn"),
                    "Status": CollectionStatus.collected.value,
                    "KeyManager": metadata.get("KeyManager"),
                    "KeyState": metadata.get("KeyState"),
                    "Origin": metadata.get("Origin"),
                    "KeySpec": metadata.get("KeySpec"),
                    "CreationDate": metadata.get("CreationDate"),
                    "ExpirationModel": metadata.get("ExpirationModel"),
                    "ValidTo": metadata.get("ValidTo"),
                    "MultiRegion": metadata.get("MultiRegion"),
                    "Description": metadata.get("Description"),
                }
            )
        return _build_entry(
            ctx,
            key=_KEY_KEYS,
            region=region,
            status=CollectionStatus.collected,
            data=records,
            api_calls=api_calls,
        )

    # -- kms/key_rotation_status -------------------------------------------

    def _rotation_status(
        self, ctx: CollectionContext, client: Any, region: str, keys_entry: EvidenceEntry
    ) -> EvidenceEntry:
        """GetKeyRotationStatus for eligible keys only (see _rotation_eligible).

        Ineligible keys are absent from this entry on purpose; a failed call is
        recorded per key with its classified status, never as a silent None.
        """
        api_calls = self.produces[_KEY_ROTATION]
        dependency = self._dependency_error(
            ctx, key=_KEY_ROTATION, region=region, api_calls=api_calls, dependency=keys_entry
        )
        if dependency is not None:
            return dependency
        records: list[dict[str, Any]] = []
        for record in keys_entry.data:
            if not _rotation_eligible(record):
                continue
            key_id = str(record["KeyId"])
            try:
                response = client.get_key_rotation_status(KeyId=key_id)
            except Exception as exc:  # noqa: BLE001 - per-key status, other keys kept
                records.append({"KeyId": key_id, **_item_error(exc)})
                continue
            records.append(
                {
                    "KeyId": key_id,
                    "Status": CollectionStatus.collected.value,
                    "KeyRotationEnabled": response.get("KeyRotationEnabled"),
                    "RotationPeriodInDays": response.get("RotationPeriodInDays"),
                }
            )
        return _build_entry(
            ctx,
            key=_KEY_ROTATION,
            region=region,
            status=CollectionStatus.collected,
            data=records,
            api_calls=api_calls,
        )

    # -- kms/key_policies ----------------------------------------------------

    def _key_policies(
        self, ctx: CollectionContext, client: Any, region: str, keys_entry: EvidenceEntry
    ) -> EvidenceEntry:
        """Paginated ListKeyPolicies + GetKeyPolicy per name, per key.

        ListKeyPolicies is fully paginated (v1 made a single call and could
        drop policy names). A key whose DescribeKey failed is still attempted
        here: only its KeyId is needed. Unparsable documents are kept as
        ``parse_error`` with their raw text instead of being dropped.
        """
        api_calls = self.produces[_KEY_POLICIES]
        dependency = self._dependency_error(
            ctx, key=_KEY_POLICIES, region=region, api_calls=api_calls, dependency=keys_entry
        )
        if dependency is not None:
            return dependency
        per_key: list[dict[str, Any]] = []
        for record in keys_entry.data:
            key_id = str(record["KeyId"])
            names: list[Any] = []
            try:
                paginator = client.get_paginator("list_key_policies")
                for page in paginator.paginate(KeyId=key_id):
                    names.extend(page.get("PolicyNames") or [])
            except Exception as exc:  # noqa: BLE001 - per-key status, other keys kept
                per_key.append({"KeyId": key_id, **_item_error(exc)})
                continue
            policies: list[dict[str, Any]] = []
            for name in names:
                policy_name = str(name)
                try:
                    raw = client.get_key_policy(KeyId=key_id, PolicyName=policy_name).get("Policy")
                except Exception as exc:  # noqa: BLE001 - per-policy status, others kept
                    policies.append({"PolicyName": policy_name, **_item_error(exc)})
                    continue
                document, parse_error = _parse_policy(raw)
                if parse_error is not None:
                    policies.append(
                        {
                            "PolicyName": policy_name,
                            "Status": STATUS_PARSE_ERROR,
                            "Raw": raw,
                            "ParseError": parse_error,
                        }
                    )
                else:
                    policies.append(
                        {
                            "PolicyName": policy_name,
                            "Status": CollectionStatus.collected.value,
                            "Document": document,
                        }
                    )
            per_key.append(
                {"KeyId": key_id, "Status": CollectionStatus.collected.value, "Policies": policies}
            )
        return _build_entry(
            ctx,
            key=_KEY_POLICIES,
            region=region,
            status=CollectionStatus.collected,
            data=per_key,
            api_calls=api_calls,
        )

    # -- kms/grants ----------------------------------------------------------

    def _grants(
        self, ctx: CollectionContext, client: Any, region: str, keys_entry: EvidenceEntry
    ) -> EvidenceEntry:
        """ListGrants paginated per key, keeping full GrantId and Constraints.

        Every grant record carries its ``KeyId`` (ListGrants items omit it).
        Keys whose DescribeKey failed are still enumerated: only the KeyId is
        needed. A denied or failed ListGrants is recorded per key and never
        becomes an empty grant list.
        """
        api_calls = self.produces[_KEY_GRANTS]
        dependency = self._dependency_error(
            ctx, key=_KEY_GRANTS, region=region, api_calls=api_calls, dependency=keys_entry
        )
        if dependency is not None:
            return dependency
        per_key: list[dict[str, Any]] = []
        for record in keys_entry.data:
            key_id = str(record["KeyId"])
            grants: list[Any] = []
            try:
                paginator = client.get_paginator("list_grants")
                for page in paginator.paginate(KeyId=key_id):
                    for grant in page.get("Grants") or []:
                        item = dict(grant)
                        item["KeyId"] = key_id
                        grants.append(item)
            except Exception as exc:  # noqa: BLE001 - per-key status, other keys kept
                per_key.append({"KeyId": key_id, **_item_error(exc)})
                continue
            per_key.append(
                {"KeyId": key_id, "Status": CollectionStatus.collected.value, "Grants": grants}
            )
        return _build_entry(
            ctx,
            key=_KEY_GRANTS,
            region=region,
            status=CollectionStatus.collected,
            data=per_key,
            api_calls=api_calls,
        )
