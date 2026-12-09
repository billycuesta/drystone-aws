"""Allowlist shared by normalized and raw S3 configuration evidence."""

import json
import re
from collections.abc import Mapping

TRAIL_BUCKETS_KEY = "s3/trail_destinations"
BUCKET_POLICIES_KEY = "s3/bucket_policies"
BUCKET_POLICIES_COLLECTOR = "s3_bucket_policies"
LIST_BUCKETS = "ListBuckets"
LOCATION = "GetBucketLocation"
POLICY = "GetBucketPolicy"
VERSIONING = "GetBucketVersioning"
OBJECT_LOCK = "GetObjectLockConfiguration"
OPERATIONS = (LOCATION, POLICY, VERSIONING, OBJECT_LOCK)
ACTIONS = (
    "s3:GetBucketLocation",
    "s3:GetBucketPolicy",
    "s3:GetBucketVersioning",
    "s3:GetBucketObjectLockConfiguration",
)
BUCKET_POLICY_OPERATIONS = (LIST_BUCKETS, LOCATION, POLICY)
BUCKET_POLICY_ACTIONS = ("s3:ListAllMyBuckets", *ACTIONS[:2])

_ABSENT = {POLICY: "NoSuchBucketPolicy", OBJECT_LOCK: "ObjectLockConfigurationNotFoundError"}
_DENIED = {"AccessDenied", "AccessDeniedException", "Forbidden", "403"}
_MISSING = {"NoSuchBucket", "NotFound", "404"}
_ERROR_CODES = (
    _DENIED
    | _MISSING
    | set(_ABSENT.values())
    | {
        "PermanentRedirect",
        "AuthorizationHeaderMalformed",
        "IllegalLocationConstraintException",
        "EndpointConnectionError",
        "SlowDown",
        "InternalError",
        "ServiceUnavailable",
    }
)
_REGION = re.compile(r"[a-z]{2,5}(?:-[a-z0-9]+)+-[0-9]+")
_BUCKET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,253}[A-Za-z0-9]")


def bucket_name(value):
    # Reject access-point ARNs, URLs and other non-bucket selectors.
    return value if isinstance(value, str) and _BUCKET.fullmatch(value) else None


def bucket_region(value):
    return value if isinstance(value, str) and _REGION.fullmatch(value) else None


def aws_error_code(value):
    return value if isinstance(value, str) and value in _ERROR_CODES else "S3RequestFailed"


def response_error(response):
    if isinstance(response, Mapping) and "Error" in response:
        details = response["Error"]
        return aws_error_code(details.get("Code") if isinstance(details, Mapping) else None)
    return None


def read_error(operation, code, http_status=None):
    code = aws_error_code(code)
    if operation == LOCATION:
        # Owner mismatch and denial are intentionally indistinguishable.
        return "not readable from the audited account"
    if _ABSENT.get(operation) == code:
        return "verified absence"
    if code in _DENIED or http_status == 403:
        return "denied"
    if code in _MISSING or http_status == 404:
        return "missing"
    return "not readable from the audited account"


def _enum(value, allowed):
    return isinstance(value, str) and value in allowed


def _lock(config):
    if not isinstance(config, Mapping) or config.get("ObjectLockEnabled") != "Enabled":
        return None
    result = {"ObjectLockEnabled": "Enabled"}
    if "Rule" in config:
        rule = config["Rule"]
        retention = rule.get("DefaultRetention") if isinstance(rule, Mapping) else None
        if not isinstance(retention, Mapping):
            return None
        mode = retention.get("Mode")
        duration = {key: retention[key] for key in ("Days", "Years") if key in retention}
        if (
            not _enum(mode, ("GOVERNANCE", "COMPLIANCE"))
            or len(duration) != 1
            or any(type(value) is not int or value <= 0 for value in duration.values())
        ):
            return None
        result["Rule"] = {"DefaultRetention": {"Mode": mode, **duration}}
    return result


def project_read(operation, response):
    """Return a coverage status and only the usable fields of a successful response."""
    if not isinstance(response, Mapping):
        return "malformed", {}
    if operation == LIST_BUCKETS:
        buckets = response.get("Buckets")
        if isinstance(buckets, list):
            names = []
            for row in buckets:
                name = bucket_name(row.get("Name")) if isinstance(row, Mapping) else None
                if name is None:
                    return "malformed", {}
                names.append({"Name": name})
            return "readable", {"Buckets": names}
    elif operation == LOCATION:
        if "LocationConstraint" not in response:
            return "missing", {}
        value = response["LocationConstraint"]
        if value is None or value == "":
            value = "us-east-1"
        elif value == "EU":
            value = "eu-west-1"
        if (region := bucket_region(value)) is not None:
            return "readable", {"LocationConstraint": region}
    elif operation == POLICY:
        if "Policy" not in response:
            return "missing", {}
        raw = response["Policy"]
        try:
            document = json.loads(raw) if isinstance(raw, str) else None
        except (ValueError, RecursionError):
            document = None
        # Keep the document, not an unparsable string or unrelated response fields.
        if isinstance(document, dict) and isinstance(document.get("Statement"), (dict, list)):
            return "readable", {"Policy": document}
    elif operation == VERSIONING:
        fields = {key: response[key] for key in ("Status", "MFADelete") if key in response}
        if all(
            _enum(value, ("Enabled", "Suspended" if key == "Status" else "Disabled"))
            for key, value in fields.items()
        ):
            # AWS may return no versioning status for a bucket never versioned.
            return "readable", fields
    elif operation == OBJECT_LOCK:
        if "ObjectLockConfiguration" not in response:
            return "missing", {}
        if (config := _lock(response["ObjectLockConfiguration"])) is not None:
            return "readable", {"ObjectLockConfiguration": config}
    return "malformed", {}


def archive_params(params):
    params = params or {}
    result = {}
    if (bucket := bucket_name(params.get("Bucket"))) is not None:
        result["Bucket"] = bucket
    owner = params.get("ExpectedBucketOwner")
    if isinstance(owner, str) and re.fullmatch(r"[0-9]{12}", owner):
        result["ExpectedBucketOwner"] = owner
    return result
