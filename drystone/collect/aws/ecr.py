"""ECR collector: regional repository inventory, policies and scanning config.

Evidence covers private ECR, one entry per key and region. See ``EcrCollector.produces``
for the keys and API permissions. The conditional image keys are collected only for
repositories with their own scan-on-push setting enabled; their counts describe the
latest image, not registry-wide coverage or open Inspector findings. Registry replication
and repository tags are not collected.

Error rules (same shape as the KMS collector):

- A ``DescribeRepositories`` failure classifies the whole ``ecr/repositories``
  entry via the framework mapping; dependent keys become
  ``DependencyNotCollected`` errors.
- A failure of a PER-REPOSITORY sub-call (``GetRepositoryPolicy``,
  ``GetLifecyclePolicy``) is recorded inside the entry data with the
  classified status (``access_denied`` / ``service_disabled`` / ``error``)
  plus the original error code and message. It never drops the other
  repositories and never becomes an empty list.
- ``RepositoryPolicyNotFoundException`` / ``LifecyclePolicyNotFoundException``
  / ``RepositoryNotFoundException`` are the legitimate absence state
  ``not_found``, not an error. An unparsable policy document is kept as
  ``parse_error`` with its raw text (never silently dropped).
- A ``ValidationException`` "This feature is disabled" from
  ``GetRegistryScanningConfiguration`` means a BASIC registry with no rules:
  collected data, not an error (mirrors Prowler ``ecr_service.py:313-320``).
- An empty ``collected`` list is a real empty list.
"""

import json
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from botocore.exceptions import ClientError

from drystone.collect.base import (
    CollectionContext,
    Collector,
    _build_entry,
    _failure_entry,
    collect_paginated,
)
from drystone.collect.errors import classify_error, error_code, error_message
from drystone.core.evidence import CollectionStatus, EvidenceEntry

_KEY_REPOSITORIES = "ecr/repositories"
_KEY_REPOSITORY_POLICIES = "ecr/repository_policies"
_KEY_LIFECYCLE_POLICIES = "ecr/lifecycle_policies"
_KEY_REGISTRY_SCANNING = "ecr/registry_scanning_configuration"
_KEY_IMAGES = "ecr/images"
_KEY_IMAGE_FINDINGS = "ecr/image_scan_findings"

#: Item-level states that are not API failures (see module docstring).
STATUS_NOT_FOUND = "not_found"
STATUS_PARSE_ERROR = "parse_error"

#: Legitimate absence of the sub-resource (never an error, never empty data).
_NOT_FOUND_CODES = frozenset(
    {
        "RepositoryPolicyNotFoundException",
        "LifecyclePolicyNotFoundException",
        "RepositoryNotFoundException",
    }
)


def _item_error(exc: BaseException) -> dict[str, Any]:
    """Per-repository error fields: classified status plus the original error."""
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


def _is_feature_disabled(exc: BaseException) -> bool:
    """True for the ValidationException of a registry without scanning enabled."""
    return (
        isinstance(exc, ClientError)
        and error_code(exc) == "ValidationException"
        and "This feature is disabled" in error_message(exc)
    )


def _parse_document(raw: Any, field: str) -> tuple[Any, str | None]:
    """Parse a policyText/lifecyclePolicyText document.

    Returns ``(document, parse_error)``; the raw text is kept by the caller
    when parsing fails so nothing is silently dropped.
    """
    if not isinstance(raw, str):
        return None, f"{field} is not a string"
    try:
        document = json.loads(raw)
    except ValueError as exc:
        return None, str(exc)
    if not isinstance(document, dict):
        return None, f"{field} is not a JSON object"
    return document, None


class EcrCollector(Collector):
    """Collect regional evidence for private ECR."""

    service = "ecr"
    scope = "regional"
    produces = {
        _KEY_REPOSITORIES: ("ecr:DescribeRepositories",),
        _KEY_REPOSITORY_POLICIES: ("ecr:GetRepositoryPolicy",),
        _KEY_LIFECYCLE_POLICIES: ("ecr:GetLifecyclePolicy",),
        _KEY_REGISTRY_SCANNING: ("ecr:GetRegistryScanningConfiguration",),
        _KEY_IMAGES: ("ecr:DescribeImages",),
        _KEY_IMAGE_FINDINGS: ("ecr:DescribeImageScanFindings",),
    }

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        for region in ctx.regions:
            client = ctx.client("ecr", region)
            repos_entry = self._repositories(ctx, client, region)
            yield repos_entry
            yield self._repository_policies(ctx, client, region, repos_entry)
            yield self._lifecycle_policies(ctx, client, region, repos_entry)
            yield self._registry_scanning(ctx, client, region)
            images_entry = self._images(ctx, client, region, repos_entry)
            yield images_entry
            yield self._image_scan_findings(ctx, client, region, repos_entry, images_entry)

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
                f"{key!r} depends on {_KEY_REPOSITORIES!r} which was not collected "
                f"(status {dependency.status.value})"
            ),
        )

    # -- ecr/repositories ----------------------------------------------------

    def _repositories(self, ctx: CollectionContext, client: Any, region: str) -> EvidenceEntry:
        """Fully paginated DescribeRepositories normalized to the fields below.

        A missing ``imageTagMutability`` reads as ``MUTABLE`` (conservative
        default, like Prowler ``ecr_service.py:62-63``), never as immutable.
        """
        api_calls = self.produces[_KEY_REPOSITORIES]
        entry = collect_paginated(
            ctx,
            key=_KEY_REPOSITORIES,
            region=region,
            client=client,
            operation="describe_repositories",
            result_key="repositories",
            api_calls=api_calls,
        )
        if entry.status is not CollectionStatus.collected:
            return entry
        records: list[dict[str, Any]] = []
        for repo in entry.data:
            scanning = repo.get("imageScanningConfiguration") or {}
            encryption = repo.get("encryptionConfiguration") or {}
            records.append(
                {
                    "RepositoryName": repo.get("repositoryName"),
                    "RepositoryArn": repo.get("repositoryArn"),
                    "RegistryId": repo.get("registryId"),
                    "Status": CollectionStatus.collected.value,
                    "ImageTagMutability": repo.get("imageTagMutability") or "MUTABLE",
                    "ScanOnPush": scanning.get("scanOnPush"),
                    "EncryptionType": encryption.get("encryptionType"),
                    "KmsKey": encryption.get("kmsKey"),
                    "CreatedAt": repo.get("createdAt"),
                }
            )
        return _build_entry(
            ctx,
            key=_KEY_REPOSITORIES,
            region=region,
            status=CollectionStatus.collected,
            data=records,
            api_calls=api_calls,
        )

    # -- shared per-repository document collection ---------------------------

    def _per_repo_documents(
        self,
        ctx: CollectionContext,
        client: Any,
        region: str,
        key: str,
        repos_entry: EvidenceEntry,
        *,
        operation: str,
        text_field: str,
    ) -> EvidenceEntry:
        """Call one per-repository read (policy or lifecycle) for every repo.

        One repo's failure is recorded on that repo's record only; the others
        keep their parsed document. A ``*NotFoundException`` is the legitimate
        ``not_found`` state, an unparsable document is kept as ``parse_error``
        with its raw text.
        """
        api_calls = self.produces[key]
        dependency = self._dependency_error(
            ctx, key=key, region=region, api_calls=api_calls, dependency=repos_entry
        )
        if dependency is not None:
            return dependency
        records: list[dict[str, Any]] = []
        for repo in repos_entry.data:
            name = str(repo["RepositoryName"])
            try:
                response = getattr(client, operation)(repositoryName=name)
            except Exception as exc:  # noqa: BLE001 - per-repo status, other repos kept
                records.append({"RepositoryName": name, **_item_error(exc)})
                continue
            raw = response.get(text_field)
            document, parse_error = _parse_document(raw, text_field)
            if parse_error is not None:
                records.append(
                    {
                        "RepositoryName": name,
                        "Status": STATUS_PARSE_ERROR,
                        "Raw": raw,
                        "ParseError": parse_error,
                    }
                )
            else:
                records.append(
                    {
                        "RepositoryName": name,
                        "Status": CollectionStatus.collected.value,
                        "Document": document,
                    }
                )
        return _build_entry(
            ctx,
            key=key,
            region=region,
            status=CollectionStatus.collected,
            data=records,
            api_calls=api_calls,
        )

    # -- ecr/repository_policies ---------------------------------------------

    def _repository_policies(
        self, ctx: CollectionContext, client: Any, region: str, repos_entry: EvidenceEntry
    ) -> EvidenceEntry:
        """GetRepositoryPolicy per repository (single policy per repo)."""
        return self._per_repo_documents(
            ctx,
            client,
            region,
            _KEY_REPOSITORY_POLICIES,
            repos_entry,
            operation="get_repository_policy",
            text_field="policyText",
        )

    # -- ecr/lifecycle_policies ----------------------------------------------

    def _lifecycle_policies(
        self, ctx: CollectionContext, client: Any, region: str, repos_entry: EvidenceEntry
    ) -> EvidenceEntry:
        """GetLifecyclePolicy per repository (single policy document per repo)."""
        return self._per_repo_documents(
            ctx,
            client,
            region,
            _KEY_LIFECYCLE_POLICIES,
            repos_entry,
            operation="get_lifecycle_policy",
            text_field="lifecyclePolicyText",
        )

    # -- ecr/images and ecr/image_scan_findings ------------------------------

    def _images(
        self, ctx: CollectionContext, client: Any, region: str, repos_entry: EvidenceEntry
    ) -> EvidenceEntry:
        key = _KEY_IMAGES
        api_calls = self.produces[key]
        dependency = self._dependency_error(
            ctx, key=key, region=region, api_calls=api_calls, dependency=repos_entry
        )
        if dependency is not None:
            return dependency
        records: list[dict[str, Any]] = []
        for repo in repos_entry.data:
            if repo.get("ScanOnPush") is not True:
                continue
            name = repo["RepositoryName"]
            entry = collect_paginated(
                ctx,
                key=key,
                region=region,
                client=client,
                operation="describe_images",
                result_key="imageDetails",
                api_calls=api_calls,
                repositoryName=name,
            )
            if entry.status is not CollectionStatus.collected:
                records.append(
                    {
                        "RepositoryName": name,
                        "Status": entry.status.value,
                        "ErrorCode": entry.error_code,
                        "ErrorMessage": entry.error_message,
                    }
                )
                continue
            for image in entry.data:
                records.append(
                    {
                        "RepositoryName": name,
                        "Status": "collected",
                        "ImageDigest": image.get("imageDigest"),
                        "ImagePushedAt": image.get("imagePushedAt"),
                        "ScanStatus": (image.get("imageScanStatus") or {}).get("status"),
                    }
                )
        return _build_entry(
            ctx,
            key=key,
            region=region,
            status=CollectionStatus.collected,
            data=records,
            api_calls=api_calls,
        )

    def _image_scan_findings(
        self,
        ctx: CollectionContext,
        client: Any,
        region: str,
        repos_entry: EvidenceEntry,
        images_entry: EvidenceEntry,
    ) -> EvidenceEntry:
        key = _KEY_IMAGE_FINDINGS
        api_calls = self.produces[key]
        for dependency_entry in (repos_entry, images_entry):
            dependency = self._dependency_error(
                ctx, key=key, region=region, api_calls=api_calls, dependency=dependency_entry
            )
            if dependency is not None:
                return dependency
        records: list[dict[str, Any]] = []
        for repo in repos_entry.data:
            if repo.get("ScanOnPush") is not True:
                continue
            name = repo["RepositoryName"]
            candidates = [
                image
                for image in images_entry.data
                if image.get("RepositoryName") == name and image.get("Status") == "collected"
            ]
            if not candidates:
                continue
            # Missing timestamps/digests are incomplete evidence, not an empty scan.
            if any(
                not image.get("ImagePushedAt") or not image.get("ImageDigest")
                for image in candidates
            ):
                records.append(
                    {
                        "RepositoryName": name,
                        "Status": "error",
                        "ErrorCode": "IncompleteImage",
                        "ErrorMessage": "Image digest or push time missing",
                    }
                )
                continue
            latest = max(
                candidates,
                key=lambda image: datetime.fromisoformat(
                    image["ImagePushedAt"].replace("Z", "+00:00")
                ),
            )
            digest = latest["ImageDigest"]
            try:
                # Severity counts are summary totals carried by the first page, so
                # stop there instead of paginating the whole findings list.
                pages = client.get_paginator("describe_image_scan_findings").paginate(
                    repositoryName=name, imageId={"imageDigest": digest}
                )
                first = next(iter(pages), {})
                scan = first.get("imageScanFindings") or {}
                scan_status = (first.get("imageScanStatus") or {}).get("status") or latest.get(
                    "ScanStatus"
                )
                severity_counts = scan.get("findingSeverityCounts")
                if scan_status == "COMPLETE" and severity_counts is None:
                    severity_counts = {}
                records.append(
                    {
                        "RepositoryName": name,
                        "ImageDigest": digest,
                        "Status": "collected",
                        "ScanStatus": scan_status,
                        "SeverityCounts": severity_counts,
                    }
                )
            except Exception as exc:  # noqa: BLE001 - per-image failure, other repos kept
                if isinstance(exc, ClientError) and error_code(exc) == "ScanNotFoundException":
                    records.append(
                        {
                            "RepositoryName": name,
                            "ImageDigest": digest,
                            "Status": "collected",
                            "ScanStatus": "NOT_SCANNED",
                            "SeverityCounts": {},
                        }
                    )
                else:
                    records.append(
                        {"RepositoryName": name, "ImageDigest": digest, **_item_error(exc)}
                    )
        return _build_entry(
            ctx,
            key=key,
            region=region,
            status=CollectionStatus.collected,
            data=records,
            api_calls=api_calls,
        )

    # -- ecr/registry_scanning_configuration ---------------------------------

    def _registry_scanning(self, ctx: CollectionContext, client: Any, region: str) -> EvidenceEntry:
        """One GetRegistryScanningConfiguration per region, independent of repos.

        A "This feature is disabled" ValidationException means a BASIC registry
        with no rules: collected data, not an error (mirrors Prowler
        ``ecr_service.py:313-320``). A response without ``scanningConfiguration``
        is an explicit ``MissingResultKey`` error, never collected null data.
        """
        api_calls = self.produces[_KEY_REGISTRY_SCANNING]
        try:
            response = client.get_registry_scanning_configuration()
        except Exception as exc:  # noqa: BLE001 - classified entry, never empty data
            if _is_feature_disabled(exc):
                return _build_entry(
                    ctx,
                    key=_KEY_REGISTRY_SCANNING,
                    region=region,
                    status=CollectionStatus.collected,
                    data={"ScanType": "BASIC", "Rules": []},
                    api_calls=api_calls,
                )
            return _failure_entry(
                ctx,
                key=_KEY_REGISTRY_SCANNING,
                region=region,
                api_calls=api_calls,
                exc=exc,
                service_disabled=(),
            )
        config = response.get("scanningConfiguration")
        if not isinstance(config, dict):
            return _build_entry(
                ctx,
                key=_KEY_REGISTRY_SCANNING,
                region=region,
                status=CollectionStatus.error,
                data=None,
                api_calls=api_calls,
                code="MissingResultKey",
                message=(
                    "result key 'scanningConfiguration' missing in response of "
                    "get_registry_scanning_configuration()"
                ),
            )
        rules = [
            {
                "ScanFrequency": rule.get("scanFrequency"),
                "RepositoryFilters": list(rule.get("repositoryFilters") or []),
            }
            for rule in config.get("rules") or []
            if isinstance(rule, dict)
        ]
        return _build_entry(
            ctx,
            key=_KEY_REGISTRY_SCANNING,
            region=region,
            status=CollectionStatus.collected,
            data={"ScanType": config.get("scanType"), "Rules": rules},
            api_calls=api_calls,
        )
