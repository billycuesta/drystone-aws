"""Closed raw-archive projections for Secrets Manager and KMS metadata and policy reads.

Each projection keeps only the members that the evidence in ``collect/aws/secretsmanager.py``,
``collect/aws/kms.py`` or the inventory secrets route is built from. The inventory route keeps
only the secret name and ARN. Secret values are never read by these collectors. Tokens, descriptions
of keys and secrets, and external key store configuration are never archived by the detail reads.
"""

from collections.abc import Callable, Mapping
from typing import Any

from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.network_path_archive import MalformedNetworkListing

SECRETSMANAGER = "secretsmanager"
INVENTORY = "inventory"
KMS = "kms"
SECRET_LIST_FIELDS = (
    "ARN",
    "Name",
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
INVENTORY_SECRET_FIELDS = ("Name", "ARN")
SECRET_DETAIL_FIELDS = (
    "DeletedDate",
    "ReplicationStatus",
    "RotationEnabled",
    "RotationRules",
    "RotationLambdaARN",
    "LastRotatedDate",
    "NextRotationDate",
)
KEY_FIELDS = (
    "KeyId",
    "Arn",
    "KeyManager",
    "KeyState",
    "Origin",
    "KeySpec",
    "CreationDate",
    "ExpirationModel",
    "ValidTo",
    "MultiRegion",
)
OPERATIONS = frozenset(
    {
        (SECRETSMANAGER, "secretsmanager", "ListSecrets"),
        (SECRETSMANAGER, "secretsmanager", "DescribeSecret"),
        (SECRETSMANAGER, "secretsmanager", "GetResourcePolicy"),
        (INVENTORY, "secretsmanager", "ListSecrets"),
        (KMS, "kms", "DescribeKey"),
        (KMS, "kms", "GetKeyPolicy"),
        (KMS, "kms", "ListGrants"),
    }
)


def _mapping(value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise MalformedNetworkListing
    return value


def _rows(response: Any, member: str) -> list[Mapping[str, Any]]:
    rows = _mapping(response).get(member) or []
    if not isinstance(rows, list) or not all(isinstance(row, Mapping) for row in rows):
        raise MalformedNetworkListing
    return rows


def _closed(row: Mapping[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    return {field: row[field] for field in fields if row.get(field) is not None}


def _identifiers(params: Any, *names: str) -> dict[str, str]:
    source = params if isinstance(params, Mapping) else {}
    return {name: source[name] for name in names if isinstance(source.get(name), str)}


def _secret_list(fields: tuple[str, ...]) -> Callable[[Any, Any], tuple[dict, dict]]:
    def project(params: Any, response: Any) -> tuple[dict, dict]:
        kept = [_closed(row, fields) for row in _rows(response, "SecretList")]
        return {}, {"SecretList": kept}

    return project


def _describe_secret(params: Any, response: Any) -> tuple[dict, dict]:
    detail = _closed(_mapping(response), SECRET_DETAIL_FIELDS)
    return _identifiers(params, "SecretId"), detail


def _resource_policy(params: Any, response: Any) -> tuple[dict, dict]:
    policy = _mapping(response).get("ResourcePolicy")
    kept = {} if policy is None else {"ResourcePolicy": policy}
    return _identifiers(params, "SecretId"), kept


def _describe_key(params: Any, response: Any) -> tuple[dict, dict]:
    metadata = _mapping(_mapping(response).get("KeyMetadata") or {})
    return _identifiers(params, "KeyId"), {"KeyMetadata": _closed(metadata, KEY_FIELDS)}


def _key_policy(params: Any, response: Any) -> tuple[dict, dict]:
    policy = _mapping(response).get("Policy")
    kept = {} if policy is None else {"Policy": policy}
    return _identifiers(params, "KeyId", "PolicyName"), kept


def _grants(params: Any, response: Any) -> tuple[dict, dict]:
    kept = [dict(row) for row in _rows(response, "Grants")]
    return _identifiers(params, "KeyId"), {"Grants": kept}


_PROJECTIONS: dict[tuple[str, str], Callable[[Any, Any], tuple[dict, dict]]] = {
    (SECRETSMANAGER, "ListSecrets"): _secret_list(SECRET_LIST_FIELDS),
    (SECRETSMANAGER, "DescribeSecret"): _describe_secret,
    (SECRETSMANAGER, "GetResourcePolicy"): _resource_policy,
    (INVENTORY, "ListSecrets"): _secret_list(INVENTORY_SECRET_FIELDS),
    (KMS, "DescribeKey"): _describe_key,
    (KMS, "GetKeyPolicy"): _key_policy,
    (KMS, "ListGrants"): _grants,
}


def project_archive(collector, operation, *, params, response, error, http_status):
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return {}, None, {"code": aws_error_code(code)}, "error"
    try:
        kept_params, kept = _PROJECTIONS[(collector, operation)](params, response)
    except MalformedNetworkListing:
        return {}, None, None, "partial"
    return kept_params, kept, None, "success"
