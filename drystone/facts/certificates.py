"""Evaluate saved ACM certificates at collection time and correlate saved references."""

import re
from collections import Counter, defaultdict
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

from drystone.audit.certificate_archive import (
    ACM,
    CLOUDFRONT_ACM,
    CLOUDFRONT_REF,
    CLOUDFRONT_REGION,
)
from drystone.audit.edge_archive import CF, DOMAINS, DOMAINS_V2
from drystone.core.evidence import CollectionStatus
from drystone.facts.api_exposure import listing
from drystone.facts.load_balancer_exposure import BALANCER_KEYS, listener_certificate_references
from drystone.facts.network_paths.endpoints import records, text
from drystone.facts.segmentation_services import observation

FACT = "drystone.facts.certificates:certificates"
SOURCE_KEYS = (ACM, CLOUDFRONT_ACM, *BALANCER_KEYS, CF, DOMAINS, DOMAINS_V2)
GLOBAL_KEYS = (CLOUDFRONT_ACM, CF)
_EXPIRY_ORDER = ("expired", "expiring", "valid", "unknown")
_EC_BITS = {"EC_prime256v1": 256, "EC_secp384r1": 384, "EC_secp521r1": 521}


def _get(row, key):
    return row.get(key) if isinstance(row, Mapping) else None


def _strings(value):
    if isinstance(value, (tuple, list)):
        return tuple(sorted({item for item in value if text(item)}))
    return ()


def _references(view, regions):
    for row in listing(view, "global", CF) or ():
        if (arn := text(_get(row.get("ViewerCertificate"), "ACMCertificateArn"))) and (
            distribution := text(row.get("Id"))
        ):
            yield arn, (CF, "global"), distribution
    for region in regions:
        yield from listener_certificate_references(view, region)
        for row in listing(view, region, DOMAINS) or ():
            if domain := text(row.get("domainName")):
                for field in ("certificateArn", "regionalCertificateArn"):
                    if arn := text(row.get(field)):
                        yield arn, (DOMAINS, region), domain
        for row in listing(view, region, DOMAINS_V2) or ():
            if domain := text(row.get("DomainName")):
                for config in records(row.get("DomainNameConfigurations")) or ():
                    if arn := text(config.get("CertificateArn")):
                        yield arn, (DOMAINS_V2, region), domain


def _instant(value):
    if stamp := text(value):
        try:
            parsed = datetime.fromisoformat(stamp)
            if parsed.utcoffset() is not None:
                return parsed.astimezone(UTC)
        except (ValueError, OverflowError):
            pass
    return None


def _row(cert, region, ref, capture, uses):
    arn = cert["CertificateArn"]
    expiry = "unknown"
    not_after = _instant(cert.get("NotAfter"))
    if not_after is not None:
        remaining = not_after - capture
        expiry = (
            "expired"
            if remaining < timedelta(0)
            else "expiring"
            if remaining <= timedelta(days=30)
            else "valid"
        )
    domain = text(cert.get("DomainName"))
    sans = _strings(cert.get("SubjectAlternativeNames"))
    algorithm = text(cert.get("KeyAlgorithm"))
    rsa = re.fullmatch(r"RSA_(\d{1,5})", algorithm)
    bits = int(rsa[1]) if rsa else _EC_BITS.get(algorithm)
    usage, refs = defaultdict(set), {ref}
    for source, resource in uses:
        refs.add(source)
        usage[source[0]].add(resource)
    if in_use_by := _strings(cert.get("InUseBy")):
        usage[ACM].update(in_use_by)
    gap = bool(cert.get("DescribeStatus"))
    return observation(
        "certificate",
        region,
        "",
        refs,
        resource=arn,
        domain=domain,
        sans=sans,
        wildcards=tuple(sorted({name for name in (domain, *sans) if "*" in name})),
        type=text(cert.get("Type")),
        status=text(cert.get("Status")),
        algorithm=algorithm,
        key_bits=bits,
        weak_rsa=rsa is not None and bits < 2048,
        renewal=text(cert.get("RenewalEligibility")),
        collected_at=capture.isoformat(),
        not_before=text(cert.get("NotBefore")),
        not_after=not_after.isoformat() if not_after else "",
        expiry=expiry,
        in_use=True if usage else None if gap else False,
        usage=tuple((key, tuple(sorted(items))) for key, items in sorted(usage.items())),
        acm_ref=ref,
    )


def _scope(view, confirmed):
    scans = {region: (ACM, region) for region in confirmed}
    if CLOUDFRONT_REGION not in scans:
        fallback = view.get(CLOUDFRONT_REF)
        if not (fallback and _get(fallback[0].data, "Skipped") == "not_in_partition"):
            scans[CLOUDFRONT_REGION] = CLOUDFRONT_REF
    return scans


def certificates(view, *, regions=None, region_filter=None):
    confirmed = sorted(
        set(regions) if regions is not None else {r for _, r in view if r != "global"}
    )
    scans = _scope(view, confirmed)
    usage = defaultdict(set)
    for arn, ref, resource in _references(view, confirmed):
        usage[arn].add((ref, resource))
    rows, coverage, empty = [], [], []
    for region, ref in scans.items():
        if region_filter is not None and region != region_filter:
            continue
        source = view.get(ref)
        unknown = []
        certs = (
            records(source[0].data)
            if source and source[0].status is CollectionStatus.collected
            else None
        )
        if certs is None or any(not text(cert.get("CertificateArn")) for cert in certs):
            unknown.append(ref[0])
        elif len({cert["CertificateArn"] for cert in certs}) != len(certs):
            unknown.append(ref[0])
        elif not certs:
            empty.append(ref)
        else:
            for cert in certs:
                arn = cert["CertificateArn"]
                rows.append(_row(cert, region, ref, source[0].collected_at, usage.get(arn, ())))
                if cert.get("DescribeStatus"):
                    unknown.append(arn)
        if unknown:
            coverage.append(
                observation(
                    "coverage", region, "", (ref,) if source else (), unknown=tuple(sorted(unknown))
                )
            )
    rows.sort(
        key=lambda r: (
            _EXPIRY_ORDER.index(r["values"]["expiry"]),
            r["region"],
            r["values"]["resource"],
        )
    )
    counts = Counter(row["values"]["expiry"] for row in rows)
    counts["total"] = len(rows)
    counts["orphaned"] = sum(row["values"]["in_use"] is False for row in rows)
    counts["weak_rsa"] = sum(row["values"]["weak_rsa"] for row in rows)
    return {
        "rows": rows,
        "coverage": coverage,
        "counts": dict(counts),
        "regions": tuple(region for region in scans if region_filter in (None, region)),
        "not_applicable": {"evidence_keys": tuple(empty)}
        if regions is not None and region_filter is None and empty and len(empty) == len(scans)
        else None,
    }
