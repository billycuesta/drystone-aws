"""Allowlist ACM metadata; never archive certificate, chain or private key material."""

from collections.abc import Mapping
from datetime import datetime

from drystone.audit.network_path_archive import MalformedNetworkListing, aws_error_code

ACM = "acm/certificates"
CLOUDFRONT_ACM = "acm/cloudfront_region_certificates"
CLOUDFRONT_REGION = "us-east-1"
CLOUDFRONT_REF = (CLOUDFRONT_ACM, "global")
REGIONAL_COLLECTOR = "certificates"
FALLBACK_COLLECTOR = "cloudfront_certificates"
LIST = "ListCertificates"
DESCRIBE = "DescribeCertificate"
OPERATIONS = frozenset(
    (collector, "acm", operation)
    for collector in (REGIONAL_COLLECTOR, FALLBACK_COLLECTOR)
    for operation in (LIST, DESCRIBE)
)
KEY_TYPES = (
    "RSA_1024",
    "RSA_2048",
    "RSA_3072",
    "RSA_4096",
    "EC_prime256v1",
    "EC_secp384r1",
    "EC_secp521r1",
)
STATUSES = (
    "PENDING_VALIDATION",
    "ISSUED",
    "INACTIVE",
    "EXPIRED",
    "VALIDATION_TIMED_OUT",
    "REVOKED",
    "FAILED",
)


def _mapping(value):
    if not isinstance(value, Mapping) or "Error" in value:
        raise MalformedNetworkListing
    return value


def _arn(row):
    arn = _mapping(row).get("CertificateArn")
    if not isinstance(arn, str) or not arn:
        raise MalformedNetworkListing
    return arn


def list_page(response):
    response = _mapping(response)
    summaries = response.get("CertificateSummaryList")
    token = response.get("NextToken", "")
    if not isinstance(summaries, list) or not isinstance(token, str):
        raise MalformedNetworkListing
    return [_arn(row) for row in summaries], token


def certificate_metadata(response):
    row = _mapping(_mapping(response).get("Certificate"))
    result = {"CertificateArn": _arn(row)}
    for key in ("DomainName", "Type", "Status", "KeyAlgorithm", "RenewalEligibility"):
        if isinstance(row.get(key), str):
            result[key] = row[key]
    for key in ("SubjectAlternativeNames", "InUseBy"):
        value = row.get(key)
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            result[key] = value
    for key in ("NotBefore", "NotAfter"):
        if isinstance(row.get(key), datetime) and row[key].utcoffset() is not None:
            result[key] = row[key]
    return result


def project_archive(operation, *, params, response, error, http_status):
    params = params or {}
    if operation == LIST:
        includes = params.get("Includes")
        types = includes.get("keyTypes") if isinstance(includes, Mapping) else None
        statuses = params.get("CertificateStatuses")
        safe = {
            "Includes": {"keyTypes": [k for k in KEY_TYPES if k in types]}
            if isinstance(types, list)
            else {},
            "CertificateStatuses": [s for s in STATUSES if s in statuses]
            if isinstance(statuses, list)
            else [],
        }
        if isinstance(params.get("NextToken"), str):
            safe["NextToken"] = params["NextToken"]
    else:
        safe = (
            {"CertificateArn": params["CertificateArn"]}
            if isinstance(params.get("CertificateArn"), str)
            else {}
        )
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return safe, None, {"code": aws_error_code(code)}, "error"
    try:
        if operation == LIST:
            arns, token = list_page(response)
            result = {"CertificateSummaryList": [{"CertificateArn": arn} for arn in arns]}
            if token:
                result["NextToken"] = token
        else:
            result = {"Certificate": certificate_metadata(response)}
    except MalformedNetworkListing:
        return safe, None, None, "partial"
    return safe, result, None, "success"
